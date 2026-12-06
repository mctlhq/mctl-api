// Copyright 2026 MCTL Authors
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
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/collab"
	"github.com/mctlhq/mctl-api/internal/jcs"
)

// Published-snapshot REST routes (mctl-api#1231). They are served only on the
// Connect host and only when a snapshot service is set. No route here
// publishes or discards a stage: that is the owner's decide page.
//
// No route reads the project before calling the service: who owns a project,
// who is in an audience and what a caller may read are decided by the service,
// inside its fence, from the caller's verified principal. Nothing a request
// carries names the caller or the owner.

const (
	collabSnapshotStageBodyLimit = 2 << 20
	// A body is bounded in JSON values too, as on Connect /mcp: a body of
	// very many tiny elements decodes into hundreds of times its size. A
	// valid stage has a few hundred values.
	collabSnapshotMaxValues  = connectMCPMaxValues
	collabSnapshotTooLarge   = "collab_content_too_large"
	collabSnapshotDecidePath = "/collab/publications/"
)

// Request bodies. Their json tags are the only spellings of a field that
// decodeStrict lets through.
type collabSnapshotDocumentBody struct {
	Path           string `json:"path"`
	Section        string `json:"section"`
	Revision       string `json:"revision"`
	Kind           string `json:"kind"`
	Classification string `json:"classification"`
	Content        string `json:"content"`
}

type collabSnapshotStageBody struct {
	Audience       []string                     `json:"audience"`
	Documents      []collabSnapshotDocumentBody `json:"documents"`
	RetainDays     *int                         `json:"retain_days"`
	IdempotencyKey string                       `json:"idempotency_key"`
}

type collabSnapshotSearchBody struct {
	Query      string `json:"query"`
	SnapshotID string `json:"snapshot_id"`
}

type collabSnapshotRequest interface {
	// exactKeys reports whether no key of raw differs from a field name only
	// in case. raw has already been decoded into the body.
	exactKeys(raw []byte) bool
}

// snapshotSkipped drops the value of a key, so that reading the keys of a body
// copies none of its content.
type snapshotSkipped struct{}

func (*snapshotSkipped) UnmarshalJSON([]byte) error { return nil }

type snapshotKeys map[string]snapshotSkipped

// foldsOnly reports whether a key of keys is not a field name of body but is
// one to encoding/json, which matches names without case.
func foldsOnly(keys snapshotKeys, body any) bool {
	t := reflect.TypeOf(body)
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		for key := range keys {
			if key != name && strings.EqualFold(key, name) {
				return true
			}
		}
	}
	return false
}

func (collabSnapshotStageBody) exactKeys(raw []byte) bool {
	var top snapshotKeys
	if json.Unmarshal(raw, &top) != nil || foldsOnly(top, collabSnapshotStageBody{}) {
		return false
	}
	// Only the exact "documents" key can be present here.
	var nested struct {
		Documents []snapshotKeys `json:"documents"`
	}
	if json.Unmarshal(raw, &nested) != nil {
		return false
	}
	for _, d := range nested.Documents {
		if foldsOnly(d, collabSnapshotDocumentBody{}) {
			return false
		}
	}
	return true
}

func (collabSnapshotSearchBody) exactKeys(raw []byte) bool {
	var top snapshotKeys
	return json.Unmarshal(raw, &top) == nil && !foldsOnly(top, collabSnapshotSearchBody{})
}

// Shapes of the ids a request names. An id of any other shape is still passed
// to the service, which answers it as unknown, but it is never written to the
// audit log: a request may put anything in a path or a body.
var (
	snapshotProjectShape = regexp.MustCompile(`^cprj_[0-9A-HJKMNP-TV-Z]{26}$`)
	snapshotIDShape      = regexp.MustCompile(`^csn_[0-9A-HJKMNP-TV-Z]{26}$`)
	snapshotSourceShape  = regexp.MustCompile(`^src_[0-9a-f]{32}$`)
)

func snapshotShapedID(re *regexp.Regexp, id string) string {
	if re.MatchString(id) {
		return id
	}
	return ""
}

type collabSnapshotAPI struct {
	*collabAPI
	svc collab.SnapshotService
}

// mountSnapshots registers the published-snapshot routes (mctl-api#1231) on
// the /api/v1/collab router.
func (a *collabAPI) mountSnapshots(r chi.Router, svc collab.SnapshotService) {
	s := &collabSnapshotAPI{collabAPI: a, svc: svc}
	r.Post("/projects/{id}/snapshots", s.stageSnapshot)
	r.Get("/snapshots", s.listSnapshots)
	r.Get("/projects/{id}/snapshot", s.getSnapshot)
	r.Post("/projects/{id}/snapshot/search", s.searchSnapshot)
	r.Get("/projects/{id}/snapshots/{snapshot_id}/sources/{source_id}", s.readSource)
	r.Delete("/projects/{id}/snapshot", s.unshareSnapshot)
}

// views

type collabSnapshotSourceView struct {
	SourceID string `json:"source_id"`
	Path     string `json:"path"`
	Section  string `json:"section"`
	Revision string `json:"revision"`
	Kind     string `json:"kind"`
	// Provenance says whether the text is authored (original, excerpt) or
	// generated (summary). It is the document's kind.
	Provenance     string `json:"provenance"`
	Classification string `json:"classification"`
	Size           int    `json:"size"`
	Lines          int    `json:"lines"`
	ContentSHA256  string `json:"content_sha256"`
}

func snapshotSourceView(s collab.Source) collabSnapshotSourceView {
	return collabSnapshotSourceView{SourceID: s.SourceID, Path: s.Path, Section: s.Section, Revision: s.Revision,
		Kind: s.Kind, Provenance: s.Kind, Classification: s.Classification, Size: s.Size, Lines: s.Lines,
		ContentSHA256: s.ContentSHA256}
}

// collabSnapshotOwnerView is embedded by pointer, so that none of its fields
// exists in the answer to anyone the service did not treat as the owner.
type collabSnapshotOwnerView struct {
	Audience       []string  `json:"audience"`
	Salt           string    `json:"salt"`
	BaseVersion    int64     `json:"base_version"`
	StageExpiresAt time.Time `json:"stage_expires_at"`
}

type collabSnapshotView struct {
	SnapshotID     string                     `json:"snapshot_id"`
	ProjectID      string                     `json:"project_id"`
	ProjectTitle   string                     `json:"project_title"`
	OwnerPrincipal string                     `json:"owner_principal"`
	State          string                     `json:"state"`
	Version        int64                      `json:"version,omitempty"`
	ManifestDigest string                     `json:"manifest_digest"`
	Sources        []collabSnapshotSourceView `json:"sources"`
	AudienceCount  int                        `json:"audience_count"`
	RetainDays     int                        `json:"retain_days"`
	CreatedAt      time.Time                  `json:"created_at"`
	PublishedAt    *time.Time                 `json:"published_at,omitempty"`
	RetainUntil    *time.Time                 `json:"retain_until,omitempty"`
	EndedAt        *time.Time                 `json:"ended_at,omitempty"`
	*collabSnapshotOwnerView
}

func snapshotRecordView(s collab.Snapshot) collabSnapshotView {
	st := s.EffectiveState
	if st == "" {
		st = s.State
	}
	v := collabSnapshotView{SnapshotID: s.ID, ProjectID: s.ProjectID, ProjectTitle: s.ProjectTitle,
		OwnerPrincipal: s.OwnerPrincipal, State: st, Version: s.Version, ManifestDigest: s.ManifestDigest,
		Sources: make([]collabSnapshotSourceView, 0, len(s.Sources)), AudienceCount: s.AudienceCount,
		RetainDays: s.RetainDays, CreatedAt: s.CreatedAt, PublishedAt: s.PublishedAt,
		RetainUntil: s.RetainUntil, EndedAt: s.EndedAt}
	for i := range s.Sources {
		v.Sources = append(v.Sources, snapshotSourceView(s.Sources[i]))
	}
	if o := s.Owner; o != nil {
		v.collabSnapshotOwnerView = &collabSnapshotOwnerView{Audience: append([]string{}, o.Audience...),
			Salt: o.Salt, BaseVersion: o.BaseVersion, StageExpiresAt: o.StageExpiresAt}
	}
	return v
}

// collabSnapshotEvidenceView is what allowed a release. grant_id and access_expires_at
// are absent on the owner path.
type collabSnapshotEvidenceView struct {
	GrantID           string     `json:"grant_id,omitempty"`
	AuthorityRevision int64      `json:"authority_revision"`
	AccessExpiresAt   *time.Time `json:"access_expires_at,omitempty"`
}

func snapshotEvidenceView(e collab.AccessEvidence) collabSnapshotEvidenceView {
	v := collabSnapshotEvidenceView{GrantID: e.GrantID, AuthorityRevision: e.AuthorityRevision}
	if !e.ExpiresAt.IsZero() {
		t := e.ExpiresAt
		v.AccessExpiresAt = &t
	}
	return v
}

// collabSnapshotStagedView is the answer to a stage: the owner view of the record and
// the page on which the owner decides it.
type collabSnapshotStagedView struct {
	collabSnapshotView
	DecideURL              string `json:"decide_url"`
	Replayed               bool   `json:"replayed"`
	ContentIsUntrustedData bool   `json:"content_is_untrusted_data"`
}

type collabSnapshotItemView struct {
	collabSnapshotView
	collabSnapshotEvidenceView
}

type collabSnapshotListView struct {
	Snapshots              []collabSnapshotItemView `json:"snapshots"`
	Truncated              bool                     `json:"truncated"`
	ContentIsUntrustedData bool                     `json:"content_is_untrusted_data"`
}

// collabSnapshotReadView is the answer of get. snapshot is absent when the
// owner has nothing published; stages exist for the owner only.
type collabSnapshotReadView struct {
	Snapshot *collabSnapshotView   `json:"snapshot,omitempty"`
	Stages   *[]collabSnapshotView `json:"stages,omitempty"`
	collabSnapshotEvidenceView
	ContentIsUntrustedData bool `json:"content_is_untrusted_data"`
}

type collabSnapshotRefView struct {
	SnapshotID     string `json:"snapshot_id"`
	Version        int64  `json:"version"`
	ManifestDigest string `json:"manifest_digest"`
}

func snapshotRefView(r collab.SnapshotRef) collabSnapshotRefView {
	return collabSnapshotRefView{SnapshotID: r.SnapshotID, Version: r.Version, ManifestDigest: r.ManifestDigest}
}

type collabSnapshotMatchView struct {
	Source    collabSnapshotSourceView `json:"source"`
	StartLine int                      `json:"start_line"`
	EndLine   int                      `json:"end_line"`
	Snippet   string                   `json:"snippet"`
}

type collabSnapshotSearchView struct {
	collabSnapshotRefView
	collabSnapshotEvidenceView
	Matches                []collabSnapshotMatchView `json:"matches"`
	Truncated              bool                      `json:"truncated"`
	InsufficientEvidence   bool                      `json:"insufficient_evidence"`
	ContentIsUntrustedData bool                      `json:"content_is_untrusted_data"`
}

type collabSnapshotSourceReadView struct {
	collabSnapshotRefView
	collabSnapshotEvidenceView
	Source                 collabSnapshotSourceView `json:"source"`
	PublishedAt            time.Time                `json:"published_at"`
	RetainUntil            time.Time                `json:"retain_until"`
	StartLine              int                      `json:"start_line"`
	EndLine                int                      `json:"end_line"`
	Complete               bool                     `json:"complete"`
	Content                string                   `json:"content"`
	ContentIsUntrustedData bool                     `json:"content_is_untrusted_data"`
}

type collabSnapshotUnshareView struct {
	ProjectID string   `json:"project_id"`
	Unshared  []string `json:"unshared"`
	Discarded []string `json:"discarded"`
}

// helpers

// decodeStrict reads a body of at most limit bytes and collabSnapshotMaxValues
// JSON values into dst. The raw bytes are checked before any decoder sees them:
// encoding/json silently replaces invalid UTF-8 and lone surrogates with U+FFFD,
// takes the last of two equal keys and matches field names without case. It
// answers and audits a refusal itself.
func (s *collabSnapshotAPI) decodeStrict(w http.ResponseWriter, r *http.Request, user *auth.User, op string, limit int64, dst collabSnapshotRequest, f collabAuditFields) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		s.h.collabRefuse(w, r, user, op, http.StatusRequestEntityTooLarge, collabSnapshotTooLarge,
			"the request body exceeds "+strconv.FormatInt(limit, 10)+" bytes", f)
		return false
	}
	if err != nil {
		// A partial body is not a shorter body.
		s.invalid(w, r, user, op, "the request body could not be read", f)
		return false
	}
	// The jcs errors are fixed reasons and carry none of the input.
	err = jcs.Validate(raw, collabSnapshotMaxValues)
	if errors.Is(err, jcs.ErrTooManyValues) {
		s.h.collabRefuse(w, r, user, op, http.StatusRequestEntityTooLarge, collabSnapshotTooLarge,
			"the request body has more than "+strconv.Itoa(collabSnapshotMaxValues)+" JSON values", f)
		return false
	}
	if err != nil {
		s.invalid(w, r, user, op, "the request body is not strict JSON: "+err.Error(), f)
		return false
	}
	// The decoder's own error can quote the input, so it is not repeated.
	if json.Unmarshal(raw, dst) != nil {
		s.invalid(w, r, user, op, "the request body does not have the expected shape", f)
		return false
	}
	// Otherwise "Retain_Days" would override "retain_days" for this server
	// and for no reader of the exact names.
	if !dst.exactKeys(raw) {
		s.invalid(w, r, user, op, "the request body spells a field name in another case", f)
		return false
	}
	return true
}

// snapshotLineRange reads start_line and end_line. Neither means the whole source
// (0,0); otherwise both are given and are 0,0 or 1 <= start <= end. A query
// string that cannot be parsed is refused: url.Values would drop the broken
// pair and a range would become the whole source.
func snapshotLineRange(rawQuery string) (start, end int, ok bool) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return 0, 0, false
	}
	from, hasFrom := q["start_line"]
	to, hasTo := q["end_line"]
	if !hasFrom && !hasTo {
		return 0, 0, true
	}
	if len(from) != 1 || len(to) != 1 {
		return 0, 0, false
	}
	a, errA := strconv.ParseUint(from[0], 10, 31)
	b, errB := strconv.ParseUint(to[0], 10, 31)
	if errA != nil || errB != nil || a > b || (a == 0 && b != 0) {
		return 0, 0, false
	}
	return int(a), int(b), true
}

// snapshotExtra builds the audit parameters of a snapshot operation: ids and
// counts only, an empty value omitted.
func snapshotExtra(pairs ...string) map[string]string {
	out := map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			out[pairs[i]] = pairs[i+1]
		}
	}
	return out
}

// snapshotAuditIDs records every id under a key of its own: prefix_1, prefix_2
// and so on. A joined list of four ids is long enough for audit.RedactEntry to
// mask, and then what was released cannot be read back.
func snapshotAuditIDs(extra map[string]string, prefix string, ids []string) {
	for i, id := range ids {
		extra[prefix+"_"+strconv.Itoa(i+1)] = id
	}
}

// snapshotOwnerRead reports whether the service answered a get as to the
// owner, which it says only by putting owner facts on records. With a current
// snapshot that record decides. With none, the stages are all there is, and
// every one of them has to carry the facts. Anything else shows no stage.
func snapshotOwnerRead(read collab.SnapshotRead) bool {
	if read.Snapshot.Owner != nil {
		return true
	}
	if read.Snapshot.ID != "" || len(read.Stages) == 0 {
		return false
	}
	for i := range read.Stages {
		if read.Stages[i].Owner == nil {
			return false
		}
	}
	return true
}

// handlers

func (s *collabSnapshotAPI) stageSnapshot(w http.ResponseWriter, r *http.Request) {
	const op = "snapshot.stage"
	user, prn, ok := s.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	f := collabAuditFields{ProjectID: snapshotShapedID(snapshotProjectShape, id)}
	var body collabSnapshotStageBody
	if !s.decodeStrict(w, r, user, op, collabSnapshotStageBodyLimit, &body, f) {
		return
	}
	// The default is applied here, and an explicit value outside the range is
	// refused here, so an explicit 0 can never be read as "not given".
	retain := collab.MaxSnapshotRetainDays
	if body.RetainDays != nil {
		retain = *body.RetainDays
	}
	if retain < collab.MinSnapshotRetainDays || retain > collab.MaxSnapshotRetainDays {
		s.invalid(w, r, user, op, "retain_days must be between 1 and 30", f)
		return
	}
	if len(body.Audience) == 0 || len(body.Documents) == 0 || body.IdempotencyKey == "" {
		s.invalid(w, r, user, op, "audience, documents and idempotency_key are required", f)
		return
	}
	in := collab.StageInput{ProjectID: id, Actor: prn, Audience: body.Audience, RetainDays: retain,
		IdempotencyKey: body.IdempotencyKey, Documents: make([]collab.SourceInput, 0, len(body.Documents))}
	size := 0
	for _, d := range body.Documents {
		size += len(d.Content)
		in.Documents = append(in.Documents, collab.SourceInput{Path: d.Path, Section: d.Section, Revision: d.Revision,
			Kind: d.Kind, Classification: d.Classification, Content: d.Content})
	}
	f.Extra = snapshotExtra("audience_count", strconv.Itoa(len(body.Audience)),
		"documents", strconv.Itoa(len(body.Documents)), "bytes", strconv.Itoa(size))
	snap, err := s.svc.StageSnapshot(r.Context(), in)
	if err != nil {
		s.fail(w, r, user, op, err, collabResProject, collabCodeNotOwner, f)
		return
	}
	f.OwnerPrincipal = snap.OwnerPrincipal
	f.Extra["snapshot_id"] = snap.ID
	v := collabSnapshotStagedView{collabSnapshotView: snapshotRecordView(snap), Replayed: snap.Replayed,
		DecideURL: auth.ConnectBaseURL + collabSnapshotDecidePath + snap.ID, ContentIsUntrustedData: true}
	f.Extra["state"] = v.State
	f.Extra["replayed"] = strconv.FormatBool(snap.Replayed)
	s.h.auditCollab(r, user, op, "succeeded", f)
	status := http.StatusCreated
	if snap.Replayed {
		status = http.StatusOK
	}
	writeJSON(w, status, v)
}

func (s *collabSnapshotAPI) listSnapshots(w http.ResponseWriter, r *http.Request) {
	const op = "snapshot.list"
	user, prn, ok := s.h.collabCaller(w, r, op, false)
	if !ok {
		return
	}
	list, err := s.svc.ListSnapshots(r.Context(), prn)
	if err != nil {
		s.fail(w, r, user, op, err, collabResProject, collabCodeNotOwner, collabAuditFields{})
		return
	}
	v := collabSnapshotListView{Snapshots: make([]collabSnapshotItemView, 0, len(list.Items)),
		Truncated: list.Truncated, ContentIsUntrustedData: true}
	for i := range list.Items {
		it := &list.Items[i]
		v.Snapshots = append(v.Snapshots, collabSnapshotItemView{snapshotRecordView(it.Snapshot), snapshotEvidenceView(it.Evidence)})
	}
	s.auditList(r, user, op, list)
	writeJSON(w, http.StatusOK, v)
}

// auditList writes one row for every owner whose snapshots a list released,
// naming that owner and their snapshots only: the owner reads it, and learns
// nothing of another owner (see also collabServedEntry). An empty list writes
// one row that names no owner.
//
// The rows are one write under one bound, however many owners there are. As for
// every other collaboration operation, a write that fails is counted and logged
// by the audit log and does not withhold the answer.
func (s *collabSnapshotAPI) auditList(r *http.Request, user *auth.User, op string, list collab.SnapshotList) {
	var owners []string
	ids := map[string][]string{}
	for i := range list.Items {
		snap := &list.Items[i].Snapshot
		if _, seen := ids[snap.OwnerPrincipal]; !seen {
			owners = append(owners, snap.OwnerPrincipal)
		}
		ids[snap.OwnerPrincipal] = append(ids[snap.OwnerPrincipal], snap.ID)
	}
	if len(owners) == 0 {
		owners = []string{""}
	}
	entries := make([]audit.Entry, 0, len(owners))
	for _, owner := range owners {
		extra := snapshotExtra("items", strconv.Itoa(len(ids[owner])), "truncated", strconv.FormatBool(list.Truncated))
		snapshotAuditIDs(extra, "snapshot_id", ids[owner])
		entries = append(entries, collabAuditEntry(r, user, op, "succeeded", collabAuditFields{OwnerPrincipal: owner, Extra: extra}))
	}
	s.h.logAuditBatch(r, entries)
}

func (s *collabSnapshotAPI) getSnapshot(w http.ResponseWriter, r *http.Request) {
	const op = "snapshot.get"
	user, prn, ok := s.h.collabCaller(w, r, op, false)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	f := collabAuditFields{ProjectID: snapshotShapedID(snapshotProjectShape, id)}
	read, err := s.svc.GetSnapshot(r.Context(), id, prn)
	if err != nil {
		s.fail(w, r, user, op, err, collabResProject, collabCodeNotOwner, f)
		return
	}
	v := collabSnapshotReadView{collabSnapshotEvidenceView: snapshotEvidenceView(read.Evidence), ContentIsUntrustedData: true}
	ownerPrincipal := read.Snapshot.OwnerPrincipal
	if read.Snapshot.ID != "" {
		sv := snapshotRecordView(read.Snapshot)
		v.Snapshot = &sv
	}
	stages := 0
	if snapshotOwnerRead(read) {
		out := make([]collabSnapshotView, 0, len(read.Stages))
		for i := range read.Stages {
			out = append(out, snapshotRecordView(read.Stages[i]))
			ownerPrincipal = read.Stages[i].OwnerPrincipal
		}
		v.Stages, stages = &out, len(out)
	}
	rev := read.Evidence.AuthorityRevision
	f.OwnerPrincipal, f.GrantID, f.RevisionObserved = ownerPrincipal, read.Evidence.GrantID, &rev
	f.Extra = snapshotExtra("snapshot_id", read.Snapshot.ID, "sources", strconv.Itoa(len(read.Snapshot.Sources)),
		"stages", strconv.Itoa(stages))
	if v.Snapshot != nil {
		f.Extra["version"], f.Extra["state"] = strconv.FormatInt(v.Snapshot.Version, 10), v.Snapshot.State
	}
	s.h.auditCollab(r, user, op, "succeeded", f)
	writeJSON(w, http.StatusOK, v)
}

func (s *collabSnapshotAPI) searchSnapshot(w http.ResponseWriter, r *http.Request) {
	const op = "snapshot.search"
	user, prn, ok := s.h.collabCaller(w, r, op, false)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	f := collabAuditFields{ProjectID: snapshotShapedID(snapshotProjectShape, id)}
	var body collabSnapshotSearchBody
	if !s.decodeStrict(w, r, user, op, collabBodyLimit, &body, f) {
		return
	}
	if len(body.Query) < collab.MinSearchQueryBytes || len(body.Query) > collab.MaxSearchQueryBytes {
		s.invalid(w, r, user, op, "query must be between 3 and 200 bytes", f)
		return
	}
	f.Extra = snapshotExtra("snapshot_id", snapshotShapedID(snapshotIDShape, body.SnapshotID))
	res, err := s.svc.SearchSnapshot(r.Context(), collab.SearchInput{ProjectID: id, Caller: prn,
		SnapshotID: body.SnapshotID, Query: body.Query})
	if err != nil {
		s.fail(w, r, user, op, err, collabResProject, collabCodeNotOwner, f)
		return
	}
	v := collabSnapshotSearchView{collabSnapshotRefView: snapshotRefView(res.Ref), collabSnapshotEvidenceView: snapshotEvidenceView(res.Evidence),
		Matches: make([]collabSnapshotMatchView, 0, len(res.Matches)), Truncated: res.Truncated,
		InsufficientEvidence: res.InsufficientEvidence, ContentIsUntrustedData: true}
	for i := range res.Matches {
		m := &res.Matches[i]
		v.Matches = append(v.Matches, collabSnapshotMatchView{Source: snapshotSourceView(m.Source), StartLine: m.StartLine,
			EndLine: m.EndLine, Snippet: m.Snippet})
	}
	rev := res.Evidence.AuthorityRevision
	// The owner is named so that they may read who was given their content.
	f.OwnerPrincipal, f.GrantID, f.RevisionObserved = res.OwnerPrincipal, res.Evidence.GrantID, &rev
	f.Extra = snapshotExtra("snapshot_id", res.Ref.SnapshotID, "version", strconv.FormatInt(res.Ref.Version, 10),
		"matches", strconv.Itoa(len(res.Matches)), "truncated", strconv.FormatBool(res.Truncated))
	s.h.auditCollab(r, user, op, "succeeded", f)
	writeJSON(w, http.StatusOK, v)
}

func (s *collabSnapshotAPI) readSource(w http.ResponseWriter, r *http.Request) {
	const op = "snapshot.read"
	user, prn, ok := s.h.collabCaller(w, r, op, false)
	if !ok {
		return
	}
	in := collab.ReadInput{ProjectID: chi.URLParam(r, "id"), Caller: prn,
		SnapshotID: chi.URLParam(r, "snapshot_id"), SourceID: chi.URLParam(r, "source_id")}
	f := collabAuditFields{ProjectID: snapshotShapedID(snapshotProjectShape, in.ProjectID), Extra: snapshotExtra(
		"snapshot_id", snapshotShapedID(snapshotIDShape, in.SnapshotID),
		"source_id", snapshotShapedID(snapshotSourceShape, in.SourceID))}
	if in.StartLine, in.EndLine, ok = snapshotLineRange(r.URL.RawQuery); !ok {
		s.invalid(w, r, user, op, "start_line and end_line are given together, as 0 and 0 or 1 <= start_line <= end_line", f)
		return
	}
	read, err := s.svc.ReadSource(r.Context(), in)
	if err != nil {
		s.fail(w, r, user, op, err, collabResProject, collabCodeNotOwner, f)
		return
	}
	rev := read.Evidence.AuthorityRevision
	f.OwnerPrincipal, f.GrantID, f.RevisionObserved = read.OwnerPrincipal, read.Evidence.GrantID, &rev
	f.Extra = snapshotExtra("snapshot_id", read.Ref.SnapshotID, "version", strconv.FormatInt(read.Ref.Version, 10),
		"source_id", read.Source.SourceID, "start_line", strconv.Itoa(read.StartLine),
		"end_line", strconv.Itoa(read.EndLine), "bytes", strconv.Itoa(len(read.Content)),
		"complete", strconv.FormatBool(read.Complete))
	s.h.auditCollab(r, user, op, "succeeded", f)
	writeJSON(w, http.StatusOK, collabSnapshotSourceReadView{collabSnapshotRefView: snapshotRefView(read.Ref),
		collabSnapshotEvidenceView: snapshotEvidenceView(read.Evidence), Source: snapshotSourceView(read.Source),
		PublishedAt: read.PublishedAt, RetainUntil: read.RetainUntil, StartLine: read.StartLine,
		EndLine: read.EndLine, Complete: read.Complete, Content: read.Content, ContentIsUntrustedData: true})
}

// unshareSnapshot is project level and a de-escalation: the service decides it
// for the stored owner without archive or role checks.
func (s *collabSnapshotAPI) unshareSnapshot(w http.ResponseWriter, r *http.Request) {
	const op = "snapshot.unshare"
	user, prn, ok := s.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	f := collabAuditFields{ProjectID: snapshotShapedID(snapshotProjectShape, id)}
	res, err := s.svc.UnshareProject(r.Context(), id, prn)
	if err != nil {
		s.fail(w, r, user, op, err, collabResProject, collabCodeNotOwner, f)
		return
	}
	// Only the owner gets a result.
	f.OwnerPrincipal = prn
	f.Extra = snapshotExtra("unshared", strconv.Itoa(len(res.Unshared)), "discarded", strconv.Itoa(len(res.Discarded)))
	snapshotAuditIDs(f.Extra, "unshared_id", res.Unshared)
	snapshotAuditIDs(f.Extra, "discarded_id", res.Discarded)
	s.h.auditCollab(r, user, op, "succeeded", f)
	writeJSON(w, http.StatusOK, collabSnapshotUnshareView{ProjectID: res.ProjectID,
		Unshared: append([]string{}, res.Unshared...), Discarded: append([]string{}, res.Discarded...)})
}
