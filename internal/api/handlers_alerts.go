// Copyright 2025 MCTL Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/mctlhq/mctl-api/internal/alerts"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/operations"
)

// incidentWriteRole is the tenant role needed to create or change an
// incident. Incidents are operational records, so the bar is the ordinary
// write role: a developer may acknowledge and resolve them, a read-only
// member may not (mctl-api#478).
const incidentWriteRole = operations.RoleDeveloper

// incidentChange is what a successful incident mutation records in the audit
// log: the exact incident and the status move, never the free text (analysis,
// resolution reason) the caller sent.
type incidentChange struct {
	ID, Tenant, Service    string
	PreviousStatus, Status string
}

// auditIncidentChange writes the success row for an incident mutation.
// requireTenantRole audits only refusals, so without this a change made by an
// allowed caller left no trace of who made it. The operation names match the
// refusal rows ("incident-update", "incident-ack", "incident-resolve"), and
// logAudit fills in the caller's principal and, for an agent run token, its
// execution id.
func (h *Handlers) auditIncidentChange(r *http.Request, user *auth.User, op string, c incidentChange, extra map[string]string) {
	params := map[string]string{
		"incident_id": c.ID,
		"tenant":      c.Tenant,
		"status":      c.Status,
		"actor":       principalOf(user),
	}
	if c.Service != "" {
		params["service"] = c.Service
	}
	if c.PreviousStatus != "" {
		params["previous_status"] = c.PreviousStatus
	}
	for k, v := range extra {
		params[k] = v
	}
	h.logAudit(r, audit.Entry{
		UserID:     user.ID,
		Operation:  op,
		Parameters: params,
		Status:     "succeeded",
		RiskLevel:  string(operations.RiskLow),
	})
}

// createStatuses are the statuses a caller may create an incident in: the
// working states a producer's own pipeline moves through (mctl-agent creates
// in `analyzing`). Acknowledged, resolved and suppressed are lifecycle states
// that only the acknowledge/resolve/update paths may set, because those paths
// record who made the move and when.
var createStatuses = map[string]bool{
	"":                       true,
	alerts.StatusOpen:        true,
	alerts.StatusAnalyzing:   true,
	alerts.StatusFixProposed: true,
}

// serverOwnedLifecycleOnCreate reports why a create request is refused for
// carrying server-owned lifecycle state, or "" when it carries none.
//
// The request is refused rather than silently corrected: an incident created
// as already resolved would never page anyone, and answering 201 with a
// different status than requested would let the caller believe it succeeded.
// No known producer sends these fields on create (mctl-agent sends
// resolved_at only when set, and it is never set before the first publish).
func serverOwnedLifecycleOnCreate(a *alerts.Alert) string {
	if !createStatuses[a.Status] {
		return fmt.Sprintf("status %q cannot be set on create; use the acknowledge, resolve or update endpoints", a.Status)
	}
	var fields []string
	if a.AcknowledgedBy != "" {
		fields = append(fields, "acknowledged_by")
	}
	if a.AcknowledgedAt != nil {
		fields = append(fields, "acknowledged_at")
	}
	if a.ResolvedBy != "" {
		fields = append(fields, "resolved_by")
	}
	if a.ResolvedAt != nil {
		fields = append(fields, "resolved_at")
	}
	if len(fields) > 0 {
		return "server-owned lifecycle fields cannot be set on create: " + strings.Join(fields, ", ")
	}
	return ""
}

// CreateIncident handles POST /api/v1/incidents.
func (h *Handlers) CreateIncident(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	if user == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	// The trace fields shadow Alert's so a wrong JSON type for them is
	// ignored instead of failing the whole request.
	var body struct {
		alerts.Alert
		TraceID          json.RawMessage `json:"trace_id"`
		WorkflowName     json.RawMessage `json:"workflow_name"`
		TraceSource      json.RawMessage `json:"trace_source"`
		TraceUnavailable json.RawMessage `json:"trace_unavailable"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	a := body.Alert
	a.TraceID = validIncidentTraceID(body.TraceID)
	a.WorkflowName = validIncidentWorkflowName(body.WorkflowName)
	// Argo producers send no workflow_name, only a summary link. Store the
	// name from it so a dedup hit, which keeps the first occurrence's
	// summary, still records the newest run and derivation follows it.
	if a.WorkflowName == "" && a.Source == incidentSourceArgo {
		a.WorkflowName = workflowNameFromSummary(a.Summary)
	}

	if a.ID == "" || a.Source == "" || a.Type == "" || a.Tenant == "" || a.Summary == "" || a.Severity == "" {
		writeError(w, http.StatusBadRequest, "missing required fields: id, source, type, tenant, summary, severity")
		return
	}

	producer := user.IsSupportIncidentProducer()
	if producer {
		if !h.confineSupportIncident(w, r, user, &a) {
			return
		}
	} else {
		if !user.IsAdmin() && !user.HasTenantAccess(a.Tenant) {
			writeError(w, http.StatusForbidden, "access denied to tenant: "+a.Tenant)
			return
		}
		if !h.requireTenantRole(w, r, user, a.Tenant, incidentWriteRole, "incident-create", operations.RiskLow) {
			return
		}
		// The support producer path above already forces these fields;
		// every other caller is refused rather than silently corrected.
		if msg := serverOwnedLifecycleOnCreate(&a); msg != "" {
			writeError(w, http.StatusBadRequest, msg)
			return
		}
	}

	if h.opts.AlertStore == nil {
		writeError(w, http.StatusServiceUnavailable, "alert store not configured")
		return
	}

	if a.Status == "" {
		a.Status = alerts.StatusOpen
	}

	// occurrence_count and last_seen_at are store-managed; ignore any
	// caller-supplied values so a POST can't seed or corrupt the dedup counter.
	a.OccurrenceCount = 0
	a.LastSeenAt = nil

	stored, err := h.opts.AlertStore.Create(r.Context(), &a)
	if err != nil {
		if errors.Is(err, alerts.ErrIDConflict) {
			writeError(w, http.StatusConflict, "incident id already in use")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create incident: "+err.Error())
		return
	}

	if producer {
		h.respondToSupportProducer(w, r, user, &a, stored)
		return
	}

	labelStoredTrace(stored, traceNotDerived)
	writeJSON(w, http.StatusCreated, stored)
}

// ResolveIncidentByFingerprint handles POST /api/v1/incidents/resolve-by-fingerprint.
func (h *Handlers) ResolveIncidentByFingerprint(w http.ResponseWriter, r *http.Request) {
	if h.opts.AlertStore == nil {
		writeError(w, http.StatusServiceUnavailable, "alert store not configured")
		return
	}

	user := auth.UserFromContext(r.Context())
	if user == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var body struct {
		Tenant      string `json:"tenant"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	if body.Tenant == "" || body.Fingerprint == "" {
		writeError(w, http.StatusBadRequest, "missing required fields: tenant, fingerprint")
		return
	}

	if !user.IsAdmin() && !user.HasTenantAccess(body.Tenant) {
		writeError(w, http.StatusForbidden, "access denied to tenant: "+body.Tenant)
		return
	}
	if !h.requireTenantRole(w, r, user, body.Tenant, incidentWriteRole, "incident-resolve", operations.RiskLow) {
		return
	}

	ids, err := h.opts.AlertStore.ResolveByFingerprint(r.Context(), body.Tenant, body.Fingerprint, principalOf(user))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to resolve incident: "+err.Error())
		return
	}
	for _, id := range ids {
		h.auditIncidentChange(r, user, "incident-resolve", incidentChange{
			ID: id, Tenant: body.Tenant, Status: alerts.StatusResolved,
		}, map[string]string{"fingerprint": body.Fingerprint})
	}

	writeJSON(w, http.StatusOK, map[string]bool{"resolved": len(ids) > 0})
}

// ListIncidents handles GET /api/v1/incidents.
func (h *Handlers) ListIncidents(w http.ResponseWriter, r *http.Request) {
	if h.opts.AlertStore == nil {
		writeError(w, http.StatusServiceUnavailable, "alert store not configured")
		return
	}

	user := auth.UserFromContext(r.Context())
	if user == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	q := r.URL.Query()
	f := alerts.ListFilter{
		Status:   q.Get("status"),
		Tenant:   q.Get("tenant"),
		Service:  q.Get("service"),
		Type:     q.Get("type"),
		Severity: q.Get("severity"),
	}

	// Non-admins requesting a specific tenant must have access to it.
	if !user.IsAdmin() && f.Tenant != "" && !user.HasTenantAccess(f.Tenant) {
		writeError(w, http.StatusForbidden, "access denied to tenant: "+f.Tenant)
		return
	}

	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			f.Limit = n
		}
	}
	if v := q.Get("since"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			f.Since = t
		}
	}

	// Scope in SQL, before LIMIT: filtering afterwards drops the caller's
	// rows whenever other tenants' newer rows fill the page.
	if tenants, all := user.TenantScope(); !all {
		f.Tenants = tenants
	}

	all, err := h.opts.AlertStore.List(r.Context(), f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list incidents: "+err.Error())
		return
	}

	// Defense in depth: the query is already scoped.
	var items []alerts.Alert
	for i := range all {
		if user.IsAdmin() || user.HasTenantAccess(all[i].Tenant) {
			items = append(items, all[i])
		}
	}
	if items == nil {
		items = []alerts.Alert{}
	}
	// The list does not run the audit derivation; mark the absence so it is
	// never read as "this incident has no trace".
	for i := range items {
		labelStoredTrace(&items[i], traceNotDerivedOnList)
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"items": items,
		"count": len(items),
	})
}

// GetIncident handles GET /api/v1/incidents/{id}.
func (h *Handlers) GetIncident(w http.ResponseWriter, r *http.Request) {
	if h.opts.AlertStore == nil {
		writeError(w, http.StatusServiceUnavailable, "alert store not configured")
		return
	}

	user := auth.UserFromContext(r.Context())
	if user == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	id := chi.URLParam(r, "id")
	a, err := h.opts.AlertStore.GetByPrefix(r.Context(), id)
	if err != nil {
		writeIncidentLookupError(w, id, err)
		return
	}

	if !user.IsAdmin() && !user.HasTenantAccess(a.Tenant) {
		writeError(w, http.StatusForbidden, "access denied")
		return
	}

	var lookup workflowAuditLookup
	if h.opts.AuditLog != nil {
		lookup = h.opts.AuditLog
	}
	deriveIncidentTrace(r.Context(), a, lookup, func(e *audit.Entry) bool {
		return canReadAuditEntry(user, e)
	})

	writeJSON(w, http.StatusOK, a)
}

// UpdateIncident handles PATCH /api/v1/incidents/{id}.
func (h *Handlers) UpdateIncident(w http.ResponseWriter, r *http.Request) {
	if h.opts.AlertStore == nil {
		writeError(w, http.StatusServiceUnavailable, "alert store not configured")
		return
	}

	user := auth.UserFromContext(r.Context())
	if user == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	id := chi.URLParam(r, "id")
	existing, err := h.opts.AlertStore.GetByPrefix(r.Context(), id)
	if err != nil {
		writeIncidentLookupError(w, id, err)
		return
	}

	if !user.IsAdmin() && !user.HasTenantAccess(existing.Tenant) {
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	if !h.requireTenantRole(w, r, user, existing.Tenant, incidentWriteRole, "incident-update", operations.RiskLow) {
		return
	}

	var patch struct {
		Status      *string         `json:"status"`
		Analysis    *string         `json:"analysis"`
		ProposedFix *string         `json:"proposed_fix"`
		PRURL       *string         `json:"pr_url"`
		PRNumber    *int            `json:"pr_number"`
		Confidence  *string         `json:"confidence"`
		TraceID     json.RawMessage `json:"trace_id"`
	}
	raw, err := readIncidentMetadata(r.Body, false)
	if err != nil || json.Unmarshal(raw, &patch) != nil {
		writeError(w, http.StatusBadRequest, "invalid incident patch")
		return
	}

	previousStatus := existing.Status
	delta := alerts.MetadataDelta{Status: patch.Status, Analysis: patch.Analysis, ProposedFix: patch.ProposedFix, PRURL: patch.PRURL, PRNumber: patch.PRNumber, Confidence: patch.Confidence, TraceID: validIncidentTraceID(patch.TraceID), Resolver: principalOf(user)}
	if patch.Status != nil && *patch.Status == alerts.StatusAcknowledged {
		actor := user.ID
		delta.AckBy = &actor
	}
	existing, err = h.opts.AlertStore.UpdateMetadata(r.Context(), existing.Tenant, existing.ID, existing.Revision, delta)
	if errors.Is(err, alerts.ErrTransition) {
		writeError(w, http.StatusConflict, "invalid incident status transition")
		return
	}
	if errors.Is(err, alerts.ErrMetadataConflict) {
		writeError(w, http.StatusConflict, "incident changed; reload before retrying")
		return
	}
	if err != nil {
		slog.Error("incident metadata update failed", "id", id, "error", err)
		writeError(w, http.StatusInternalServerError, "failed to update incident metadata")
		return
	}
	h.auditIncidentChange(r, user, "incident-update", incidentChange{
		ID: existing.ID, Tenant: existing.Tenant, Service: existing.Service,
		PreviousStatus: previousStatus, Status: existing.Status,
	}, nil)

	labelStoredTrace(existing, traceNotDerived)
	writeJSON(w, http.StatusOK, existing)
}

// AcknowledgeIncident handles POST /api/v1/incidents/{id}/ack.
func (h *Handlers) AcknowledgeIncident(w http.ResponseWriter, r *http.Request) {
	if h.opts.AlertStore == nil {
		writeError(w, http.StatusServiceUnavailable, "alert store not configured")
		return
	}

	user := auth.UserFromContext(r.Context())
	if user == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	id := chi.URLParam(r, "id")
	existing, err := h.opts.AlertStore.GetByPrefix(r.Context(), id)
	if err != nil {
		writeIncidentLookupError(w, id, err)
		return
	}

	if !user.IsAdmin() && !user.HasTenantAccess(existing.Tenant) {
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	if !h.requireTenantRole(w, r, user, existing.Tenant, incidentWriteRole, "incident-ack", operations.RiskLow) {
		return
	}

	userID := user.ID
	previousStatus := existing.Status

	delta := alerts.MetadataDelta{AckBy: &userID}
	existing, err = h.opts.AlertStore.UpdateMetadata(r.Context(), existing.Tenant, existing.ID, existing.Revision, delta)
	if errors.Is(err, alerts.ErrTransition) {
		writeError(w, http.StatusConflict, "invalid incident status transition")
		return
	}
	if errors.Is(err, alerts.ErrMetadataConflict) {
		writeError(w, http.StatusConflict, "incident changed; reload before retrying")
		return
	}
	if err != nil {
		slog.Error("incident metadata update failed", "id", id, "error", err)
		writeError(w, http.StatusInternalServerError, "failed to update incident metadata")
		return
	}
	h.auditIncidentChange(r, user, "incident-ack", incidentChange{
		ID: existing.ID, Tenant: existing.Tenant, Service: existing.Service,
		PreviousStatus: previousStatus, Status: existing.Status,
	}, nil)

	labelStoredTrace(existing, traceNotDerived)
	writeJSON(w, http.StatusOK, existing)
}

// Validate before encoding/json can replace invalid UTF-8 or unpaired
// surrogates with U+FFFD. PostgreSQL text cannot represent NUL.
func readIncidentMetadata(r io.Reader, optional bool) ([]byte, error) {
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(raw) > limit || !utf8.Valid(raw) || !validIncidentEscapes(raw) {
		return nil, errors.New("invalid incident metadata")
	}
	if optional && len(bytes.Trim(raw, " \t\r\n")) == 0 {
		return nil, nil
	}
	// encoding/json matches struct fields case-insensitively and lets the
	// last value win. Check the decoded keys before binding either request.
	dec := json.NewDecoder(bytes.NewReader(raw))
	if first, err := dec.Token(); err != nil || first != json.Delim('{') {
		return nil, errors.New("expected metadata object")
	}
	seen := make(map[string]bool)
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return nil, errors.New("invalid metadata field")
		}
		name = strings.ToUpper(name)
		if seen[name] {
			return nil, errors.New("duplicate metadata field")
		}
		seen[name] = true
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return nil, errors.New("invalid metadata object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected trailing data")
	}
	return raw, nil
}

// JSON syntax is checked by the caller. Skip escaped backslashes so a
// literal sequence such as "\\u0000" remains ordinary text.
func validIncidentEscapes(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) || raw[i] != 'u' {
			continue
		}
		if i+5 > len(raw) {
			return false
		}
		unit, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil || unit == 0 || (unit >= 0xdc00 && unit <= 0xdfff) {
			return false
		}
		i += 4
		if unit >= 0xd800 && unit <= 0xdbff {
			if i+7 > len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return true
}

// An empty body is valid. Otherwise accept one object with an optional
// string reason. Skip unknown fields for older clients.
func decodeResolveReason(r io.Reader) (string, error) {
	raw, err := readIncidentMetadata(r, true)
	if err != nil || raw == nil {
		return "", err
	}
	var body struct {
		Reason json.RawMessage `json:"reason"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return "", err
	}
	if body.Reason == nil {
		return "", nil
	}
	var reason *string
	if json.Unmarshal(body.Reason, &reason) != nil || reason == nil {
		return "", errors.New("expected string reason")
	}
	return *reason, nil
}

// ResolveIncident handles POST /api/v1/incidents/{id}/resolve.
func (h *Handlers) ResolveIncident(w http.ResponseWriter, r *http.Request) {
	if h.opts.AlertStore == nil {
		writeError(w, http.StatusServiceUnavailable, "alert store not configured")
		return
	}

	user := auth.UserFromContext(r.Context())
	if user == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	id := chi.URLParam(r, "id")
	existing, err := h.opts.AlertStore.GetByPrefix(r.Context(), id)
	if err != nil {
		writeIncidentLookupError(w, id, err)
		return
	}

	if !user.IsAdmin() && !user.HasTenantAccess(existing.Tenant) {
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	if !h.requireTenantRole(w, r, user, existing.Tenant, incidentWriteRole, "incident-resolve", operations.RiskLow) {
		return
	}

	reason, err := decodeResolveReason(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid resolve request")
		return
	}

	previousStatus := existing.Status
	if previousStatus == alerts.StatusResolved && reason == "" {
		labelStoredTrace(existing, traceNotDerived)
		writeJSON(w, http.StatusOK, existing)
		return
	}
	status := alerts.StatusResolved
	delta := alerts.MetadataDelta{Status: &status, Resolver: principalOf(user), Reason: reason}
	existing, err = h.opts.AlertStore.UpdateMetadata(r.Context(), existing.Tenant, existing.ID, existing.Revision, delta)
	if errors.Is(err, alerts.ErrTransition) {
		writeError(w, http.StatusConflict, "invalid incident status transition")
		return
	}
	if errors.Is(err, alerts.ErrMetadataConflict) {
		writeError(w, http.StatusConflict, "incident changed; reload before retrying")
		return
	}
	if err != nil {
		slog.Error("incident metadata update failed", "id", id, "error", err)
		writeError(w, http.StatusInternalServerError, "failed to update incident metadata")
		return
	}
	h.auditIncidentChange(r, user, "incident-resolve", incidentChange{
		ID: existing.ID, Tenant: existing.Tenant, Service: existing.Service,
		PreviousStatus: previousStatus, Status: existing.Status,
	}, nil)

	labelStoredTrace(existing, traceNotDerived)
	writeJSON(w, http.StatusOK, existing)
}

// IncidentSummary handles GET /api/v1/incidents/summary.
func (h *Handlers) IncidentSummary(w http.ResponseWriter, r *http.Request) {
	if h.opts.AlertStore == nil {
		writeError(w, http.StatusServiceUnavailable, "alert store not configured")
		return
	}

	user := auth.UserFromContext(r.Context())
	if user == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	// One aggregate over every row the caller may see. Counting a page of
	// List instead capped the total at 50 rows across all tenants.
	var scope []string
	if tenants, all := user.TenantScope(); !all {
		scope = tenants
	}
	sum, err := h.opts.AlertStore.Summary(r.Context(), scope)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get summary: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

// writeIncidentLookupError maps an AlertStore.GetByPrefix error to a stable
// HTTP status. A failed lookup never reaches Update.
func writeIncidentLookupError(w http.ResponseWriter, id string, err error) {
	switch {
	case errors.Is(err, alerts.ErrPrefixTooShort):
		writeError(w, http.StatusBadRequest, fmt.Sprintf("incident id prefix must be at least %d characters", alerts.MinPrefixLen))
	case errors.Is(err, alerts.ErrNotFound):
		writeError(w, http.StatusNotFound, "incident not found: "+id)
	case errors.Is(err, alerts.ErrAmbiguousPrefix):
		writeError(w, http.StatusConflict, "incident id prefix is ambiguous; use a longer prefix or the full id")
	default:
		slog.Error("incident lookup failed", "id", id, "error", err)
		writeError(w, http.StatusInternalServerError, "failed to look up incident")
	}
}
