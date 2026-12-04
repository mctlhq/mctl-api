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
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/collab"
	"github.com/mctlhq/mctl-api/internal/jcs"
)

// Question-inbox REST routes (mctl-api#1232), served with the rest of the
// collaboration surface. The sender and the recipient of every call are the
// token's principal; a body or query field naming either is never read. Who is
// bound to a record, and everything that decides a transition, is the
// service's. No route here approves a reply: that is the reply decide page's
// job.

// collabReplyBodyLimit bounds a staged reply; every other inbox body is bounded
// by collabBodyLimit.
const collabReplyBodyLimit = 256 << 10

// collabReplyPagePath is the decide page of a staged reply, under
// auth.ConnectBaseURL.
const collabReplyPagePath = "/collab/replies/"

// Id shapes, mirroring internal/collab/ids.go (unexported there). Only an id of
// its shape is copied from a request into an audit row: anything else is free
// text of the caller's, which may be a question or a reply put in the wrong
// place.
var (
	inboxProjectIDRe  = regexp.MustCompile(`^cprj_[0-9A-HJKMNP-TV-Z]{26}$`)
	inboxSnapshotIDRe = regexp.MustCompile(`^csn_[0-9A-HJKMNP-TV-Z]{26}$`)
	inboxRequestIDRe  = regexp.MustCompile(`^creq_[0-9A-HJKMNP-TV-Z]{26}$`)
)

type collabInboxAPI struct {
	*collabAPI
	svc collab.InboxService
}

// mountInbox registers the question-inbox routes (mctl-api#1232) on the
// /api/v1/collab router.
func (a *collabAPI) mountInbox(r chi.Router, svc collab.InboxService) {
	in := &collabInboxAPI{collabAPI: a, svc: svc}
	r.Post("/projects/{id}/requests", in.ask)
	r.Get("/inbox", in.list)
	r.Get("/requests/{id}", in.status)
	r.Post("/requests/{id}/claim", in.claim)
	r.Post("/requests/{id}/start", in.start)
	r.Post("/requests/{id}/reply", in.stageReply)
	r.Post("/requests/{id}/refuse", in.refuse)
	r.Delete("/requests/{id}", in.cancel)
}

// views

type collabInboxSnapshotRefView struct {
	SnapshotID     string `json:"snapshot_id"`
	Version        int64  `json:"version"`
	ManifestDigest string `json:"manifest_digest"`
}

type collabInboxCitationView struct {
	SourceID      string `json:"source_id"`
	ContentSHA256 string `json:"content_sha256"`
	StartLine     int    `json:"start_line"`
	EndLine       int    `json:"end_line"`
}

// collabReplyView is an approved reply as its sender reads it. The attestation
// says what the approval proves: the owner approved this text, not who or what
// wrote it.
type collabReplyView struct {
	Outcome                string                    `json:"outcome"`
	Text                   string                    `json:"text"`
	Citations              []collabInboxCitationView `json:"citations"`
	Digest                 string                    `json:"digest"`
	ApprovedAt             *time.Time                `json:"approved_at,omitempty"`
	Attestation            string                    `json:"attestation"`
	ContentIsUntrustedData bool                      `json:"content_is_untrusted_data"`
}

// collabRequestView is one request. It has no field about whether the recipient
// is online: the server cannot observe that. What it can say is whether the
// request has appeared in a listing it served to the recipient;
// recipient_listed_at is null while it has not observed one.
type collabRequestView struct {
	ID                     string                     `json:"id"`
	ProjectID              string                     `json:"project_id"`
	SenderPrincipal        string                     `json:"sender_principal"`
	RecipientPrincipal     string                     `json:"recipient_principal"`
	State                  string                     `json:"state"`
	Reason                 string                     `json:"reason,omitempty"`
	Snapshot               collabInboxSnapshotRefView `json:"snapshot"`
	Hop                    int                        `json:"hop"`
	ClaimFence             int64                      `json:"claim_fence"`
	CreatedAt              time.Time                  `json:"created_at"`
	Deadline               time.Time                  `json:"deadline"`
	RecipientListedAt      *time.Time                 `json:"recipient_listed_at"`
	RecipientListing       string                     `json:"recipient_listing"`
	ClaimedAt              *time.Time                 `json:"claimed_at,omitempty"`
	StartedAt              *time.Time                 `json:"started_at,omitempty"`
	LeaseExpiresAt         *time.Time                 `json:"lease_expires_at,omitempty"`
	EndedAt                *time.Time                 `json:"ended_at,omitempty"`
	GrantID                string                     `json:"grant_id,omitempty"`
	AuthorityRevision      *int64                     `json:"authority_revision,omitempty"`
	Question               string                     `json:"question,omitempty"`
	Reply                  *collabReplyView           `json:"reply,omitempty"`
	ReplyDigest            string                     `json:"reply_digest,omitempty"`
	ContentIsUntrustedData bool                       `json:"content_is_untrusted_data"`
	Replayed               bool                       `json:"replayed,omitempty"`
	// DecideURL is set on the answer of a reply staging alone: no other
	// Connect tool may relay one.
	DecideURL string `json:"decide_url,omitempty"`
}

// collabLostRequestView is all that is said about a request whose authority was
// lost.
type collabLostRequestView struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	State     string `json:"state"`
}

const (
	collabListingObserved    = "observed"
	collabListingNotObserved = "not_observed"
)

func inboxState(q collab.Request) string {
	if q.EffectiveState != "" {
		return q.EffectiveState
	}
	return q.State
}

func inboxAuthorityLost(q collab.Request) bool {
	return q.State == collab.RequestStateAuthorityLost || q.EffectiveState == collab.RequestStateAuthorityLost
}

// requestView is the metadata of a request as caller may see it. It carries no
// question and no reply: a route that releases one adds it. The service decides
// what to hand over, and this view does not widen it.
func requestView(q collab.Request, caller string) collabRequestView {
	v := collabRequestView{ID: q.ID, ProjectID: q.ProjectID, SenderPrincipal: q.SenderPrincipal,
		RecipientPrincipal: q.RecipientPrincipal, State: inboxState(q), Reason: q.Reason,
		Snapshot: collabInboxSnapshotRefView{q.Snapshot.SnapshotID, q.Snapshot.Version, q.Snapshot.ManifestDigest},
		Hop:      q.Hop, ClaimFence: q.ClaimFence, CreatedAt: q.CreatedAt, Deadline: q.Deadline,
		RecipientListedAt: q.RecipientListedAt, RecipientListing: collabListingNotObserved,
		ClaimedAt: q.ClaimedAt, StartedAt: q.StartedAt, LeaseExpiresAt: q.LeaseExpiresAt, EndedAt: q.EndedAt,
		ContentIsUntrustedData: true, Replayed: q.Replayed}
	if q.RecipientListedAt != nil {
		v.RecipientListing = collabListingObserved
	}
	if q.Evidence.GrantID != "" {
		rev := q.Evidence.AuthorityRevision
		v.GrantID, v.AuthorityRevision = q.Evidence.GrantID, &rev
	}
	// The digest of a draft would let its sender test guesses of the text
	// before the owner has approved it.
	if caller == q.RecipientPrincipal || v.State == collab.RequestStateCompleted {
		v.ReplyDigest = q.ReplyDigest
	}
	return v
}

// replyView is the reply its sender may read: of a completed request only.
func replyView(q collab.Request, caller string) *collabReplyView {
	if q.Reply == nil || caller != q.SenderPrincipal || inboxState(q) != collab.RequestStateCompleted {
		return nil
	}
	cites := make([]collabInboxCitationView, 0, len(q.Reply.Citations))
	for _, c := range q.Reply.Citations {
		cites = append(cites, collabInboxCitationView{c.SourceID, c.ContentSHA256, c.StartLine, c.EndLine})
	}
	return &collabReplyView{Outcome: q.Reply.Outcome, Text: q.Reply.Text, Citations: cites, Digest: q.Reply.Digest,
		ApprovedAt: q.Reply.ApprovedAt, Attestation: collab.RequestAttestationOwnerAnswer, ContentIsUntrustedData: true}
}

// helpers

// inboxBody reads one request body into dst, a pointer to a struct. The raw
// bytes are checked before the decoder sees them (contract C4): encoding/json
// replaces invalid UTF-8 and lone surrogates with U+FFFD, takes the last of two
// equal keys and matches a key to a field whatever its case, so what was sent
// would not be what is stored.
func (in *collabInboxAPI) inboxBody(w http.ResponseWriter, r *http.Request, user *auth.User, op string, limit int64, dst any, f collabAuditFields) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		in.h.collabRefuse(w, r, user, op, http.StatusRequestEntityTooLarge, "collab_content_too_large",
			"the request body exceeds "+strconv.FormatInt(limit>>10, 10)+" KiB", f)
		return false
	}
	if err != nil {
		// A partial body is not a shorter body.
		in.invalid(w, r, user, op, "the request body could not be read", f)
		return false
	}
	// The jcs errors are fixed reasons and carry none of the input.
	if err := jcs.Validate(raw, 0); err != nil {
		in.invalid(w, r, user, op, "the request body is not strict JSON: "+err.Error(), f)
		return false
	}
	const badShape = "the request body does not have the expected shape"
	var tree any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&tree) != nil {
		in.invalid(w, r, user, op, badShape, f)
		return false
	}
	// The name is one of dst's own, never the caller's spelling of it.
	if name := inboxMisspelledField(tree, reflect.TypeOf(dst)); name != "" {
		in.invalid(w, r, user, op, "the field "+name+" must be spelled exactly so", f)
		return false
	}
	if json.Unmarshal(raw, dst) != nil {
		in.invalid(w, r, user, op, badShape, f)
		return false
	}
	return true
}

// inboxMisspelledField returns the name of a field of t that a member of v, at
// any depth t describes, would be decoded into without being spelled as that
// name; "" if there is none. encoding/json folds case as strings.EqualFold
// does, so such a member could stand beside the exact one and replace its
// value. A member that matches no field is ignored by the decoder and here.
func inboxMisspelledField(v any, t reflect.Type) string {
	switch t.Kind() {
	case reflect.Pointer:
		return inboxMisspelledField(v, t.Elem())
	case reflect.Slice:
		items, _ := v.([]any)
		for _, item := range items {
			if name := inboxMisspelledField(item, t.Elem()); name != "" {
				return name
			}
		}
	case reflect.Struct:
		members, _ := v.(map[string]any)
		for i := range t.NumField() {
			field := t.Field(i)
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "" {
				name = field.Name
			}
			for key, member := range members {
				if key != name {
					if strings.EqualFold(key, name) {
						return name
					}
					continue
				}
				if nested := inboxMisspelledField(member, field.Type); nested != "" {
					return nested
				}
			}
		}
	}
	return ""
}

// inboxFail answers a service refusal. The two refusals about a record are
// answered with the bare sentinel, whatever the service wrapped around it: a
// third party's answer must be the bytes of an unknown id's, and a request
// without authority has no detail.
func (in *collabInboxAPI) inboxFail(w http.ResponseWriter, r *http.Request, user *auth.User, op string, err error, f collabAuditFields) {
	for _, bare := range []error{collab.ErrRequestNotFound, collab.ErrAuthorityLost} {
		if errors.Is(err, bare) {
			err = bare
		}
	}
	in.fail(w, r, user, op, err, collabResProject, collabCodeWrongRecip, f)
}

// inboxFields builds the audit fields of the inbox from ids, state and fence,
// and nothing else of a request. Empty values are left out.
func inboxFields(projectID string, kv ...string) collabAuditFields {
	f := collabAuditFields{ProjectID: projectID, Extra: map[string]string{}}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			f.Extra[kv[i]] = kv[i+1]
		}
	}
	return f
}

func inboxShapedID(re *regexp.Regexp, id string) string {
	if re.MatchString(id) {
		return id
	}
	return ""
}

// inboxAuditFence is the claim fence of q as an audit row states it, "" for
// none. The view of a lost authority need not carry the fence, and the zero left
// there was never read: written down, it would say the request was never
// claimed.
func inboxAuditFence(q collab.Request) string {
	if q.ClaimFence == 0 && inboxAuthorityLost(q) {
		return ""
	}
	return strconv.FormatInt(q.ClaimFence, 10)
}

func inboxRecordFields(q collab.Request) collabAuditFields {
	f := inboxFields(q.ProjectID, "request_id", q.ID, "sender_principal", q.SenderPrincipal,
		"snapshot_id", q.Snapshot.SnapshotID, "state", inboxState(q), "claim_fence", inboxAuditFence(q))
	f.RecipientPrincipal, f.GrantID = q.RecipientPrincipal, q.Evidence.GrantID
	return f
}

// answer audits a successful call and writes its view; a request without
// authority is written without detail, whatever the route added to v.
func (in *collabInboxAPI) answer(w http.ResponseWriter, r *http.Request, user *auth.User, op string, status int, q collab.Request, v collabRequestView) {
	in.h.auditCollab(r, user, op, "succeeded", inboxRecordFields(q))
	if inboxAuthorityLost(q) {
		writeJSON(w, status, lostView(q))
		return
	}
	writeJSON(w, status, v)
}

func lostView(q collab.Request) collabLostRequestView {
	return collabLostRequestView{ID: q.ID, ProjectID: q.ProjectID, State: collab.RequestStateAuthorityLost}
}

func inboxCreatedUnlessReplayed(replayed bool) int {
	if replayed {
		return http.StatusOK
	}
	return http.StatusCreated
}

// handlers

func (in *collabInboxAPI) ask(w http.ResponseWriter, r *http.Request) {
	const op = "request.ask"
	user, prn, ok := in.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	f := inboxFields(inboxShapedID(inboxProjectIDRe, id), "sender_principal", prn)
	var body struct {
		Question        string `json:"question"`
		SnapshotID      string `json:"snapshot_id"`
		DeadlineSeconds *int64 `json:"deadline_seconds"`
		IdempotencyKey  string `json:"idempotency_key"`
	}
	if !in.inboxBody(w, r, user, op, collabBodyLimit, &body, f) {
		return
	}
	if s := inboxShapedID(inboxSnapshotIDRe, body.SnapshotID); s != "" {
		f.Extra["snapshot_id"] = s
	}
	if body.Question == "" || body.IdempotencyKey == "" {
		in.invalid(w, r, user, op, "question and idempotency_key are required", f)
		return
	}
	deadline := collab.DefaultRequestDeadline
	if s := body.DeadlineSeconds; s != nil {
		// Compared in seconds: the conversion to a duration would overflow.
		lo, hi := int64(collab.MinRequestDeadline/time.Second), int64(collab.MaxRequestDeadline/time.Second)
		if *s < lo || *s > hi {
			in.invalid(w, r, user, op, "deadline_seconds must be between "+strconv.FormatInt(lo, 10)+" and "+strconv.FormatInt(hi, 10), f)
			return
		}
		deadline = time.Duration(*s) * time.Second
	}
	q, err := in.svc.Ask(r.Context(), collab.AskInput{ProjectID: id, Sender: prn, SnapshotID: body.SnapshotID,
		Question: body.Question, Deadline: deadline, IdempotencyKey: body.IdempotencyKey})
	if err != nil {
		in.inboxFail(w, r, user, op, err, f)
		return
	}
	v := requestView(q, prn)
	v.Question = q.Question
	in.answer(w, r, user, op, inboxCreatedUnlessReplayed(q.Replayed), q, v)
}

// list is the recipient's inbox: metadata only. It is a write, because it marks
// what it lists.
func (in *collabInboxAPI) list(w http.ResponseWriter, r *http.Request) {
	const op = "request.inbox"
	user, prn, ok := in.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	page, err := in.svc.Inbox(r.Context(), prn)
	if err != nil {
		in.inboxFail(w, r, user, op, err, collabAuditFields{RecipientPrincipal: prn})
		return
	}
	items := make([]any, 0, len(page.Items))
	// One row for the call, with one numbered key per listed request and
	// fact: a joined list would pass the length at which the audit read
	// masks a value as a possible credential.
	f := inboxFields("", "count", strconv.Itoa(len(page.Items)))
	f.RecipientPrincipal = prn
	for i := range page.Items {
		q := page.Items[i]
		if inboxAuthorityLost(q) {
			items = append(items, lostView(q))
		} else {
			items = append(items, requestView(q, prn))
		}
		n := "_" + strconv.Itoa(i+1)
		f.Extra["request_id"+n] = q.ID
		f.Extra["state"+n] = inboxState(q)
		if fence := inboxAuditFence(q); fence != "" {
			f.Extra["claim_fence"+n] = fence
		}
	}
	in.h.auditCollab(r, user, op, "succeeded", f)
	writeJSON(w, http.StatusOK, map[string]any{"requests": items, "truncated": page.Truncated})
}

func (in *collabInboxAPI) status(w http.ResponseWriter, r *http.Request) {
	const op = "request.status"
	user, prn, ok := in.h.collabCaller(w, r, op, false)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	q, err := in.svc.RequestStatus(r.Context(), id, prn)
	if err != nil {
		in.inboxFail(w, r, user, op, err, inboxFields("", "request_id", inboxShapedID(inboxRequestIDRe, id)))
		return
	}
	v := requestView(q, prn)
	// The recipient reads the question by claiming, not by polling.
	if prn == q.SenderPrincipal {
		v.Question = q.Question
	}
	v.Reply = replyView(q, prn)
	in.answer(w, r, user, op, http.StatusOK, q, v)
}

func (in *collabInboxAPI) claim(w http.ResponseWriter, r *http.Request) {
	const op = "request.claim"
	user, prn, ok := in.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	f := inboxFields("", "request_id", inboxShapedID(inboxRequestIDRe, id))
	var body struct {
		IdempotencyKey string `json:"idempotency_key"`
	}
	if !in.inboxBody(w, r, user, op, collabBodyLimit, &body, f) {
		return
	}
	if body.IdempotencyKey == "" {
		in.invalid(w, r, user, op, "idempotency_key is required", f)
		return
	}
	q, err := in.svc.Claim(r.Context(), collab.ClaimInput{RequestID: id, Recipient: prn, IdempotencyKey: body.IdempotencyKey})
	if err != nil {
		in.inboxFail(w, r, user, op, err, f)
		return
	}
	v := requestView(q, prn)
	v.Question = q.Question
	in.answer(w, r, user, op, http.StatusOK, q, v)
}

func (in *collabInboxAPI) start(w http.ResponseWriter, r *http.Request) {
	const op = "request.start"
	user, prn, ok := in.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	f := inboxFields("", "request_id", inboxShapedID(inboxRequestIDRe, id))
	var body struct {
		ClaimFence *int64 `json:"claim_fence"`
	}
	if !in.inboxBody(w, r, user, op, collabBodyLimit, &body, f) {
		return
	}
	if body.ClaimFence == nil {
		in.invalid(w, r, user, op, "claim_fence is required", f)
		return
	}
	f.Extra["claim_fence"] = strconv.FormatInt(*body.ClaimFence, 10)
	q, err := in.svc.StartRequest(r.Context(), id, prn, *body.ClaimFence)
	if err != nil {
		in.inboxFail(w, r, user, op, err, f)
		return
	}
	v := requestView(q, prn)
	v.Question = q.Question
	in.answer(w, r, user, op, http.StatusOK, q, v)
}

func (in *collabInboxAPI) stageReply(w http.ResponseWriter, r *http.Request) {
	const op = "reply.stage"
	user, prn, ok := in.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	f := inboxFields("", "request_id", inboxShapedID(inboxRequestIDRe, id))
	var body struct {
		ClaimFence *int64                    `json:"claim_fence"`
		Outcome    string                    `json:"outcome"`
		Text       string                    `json:"text"`
		Citations  []collabInboxCitationView `json:"citations"`
	}
	if !in.inboxBody(w, r, user, op, collabReplyBodyLimit, &body, f) {
		return
	}
	if body.ClaimFence == nil || body.Outcome == "" {
		in.invalid(w, r, user, op, "claim_fence and outcome are required", f)
		return
	}
	f.Extra["claim_fence"] = strconv.FormatInt(*body.ClaimFence, 10)
	cites := make([]collab.Citation, 0, len(body.Citations))
	for _, c := range body.Citations {
		cites = append(cites, collab.Citation{SourceID: c.SourceID, ContentSHA256: c.ContentSHA256, StartLine: c.StartLine, EndLine: c.EndLine})
	}
	q, err := in.svc.StageReply(r.Context(), collab.ReplyInput{RequestID: id, Recipient: prn, ClaimFence: *body.ClaimFence,
		Outcome: body.Outcome, Text: body.Text, Citations: cites})
	if err != nil {
		in.inboxFail(w, r, user, op, err, f)
		return
	}
	v := requestView(q, prn)
	// From constants and the stored id, never from the request. A replay
	// carries it too: it is how a lost answer is recovered.
	v.DecideURL = auth.ConnectBaseURL + collabReplyPagePath + q.ID
	in.answer(w, r, user, op, inboxCreatedUnlessReplayed(q.Replayed), q, v)
}

func (in *collabInboxAPI) refuse(w http.ResponseWriter, r *http.Request) {
	const op = "request.refuse"
	user, prn, ok := in.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	f := inboxFields("", "request_id", inboxShapedID(inboxRequestIDRe, id))
	var body struct {
		Reason string `json:"reason"`
	}
	if !in.inboxBody(w, r, user, op, collabBodyLimit, &body, f) {
		return
	}
	switch body.Reason {
	case collab.RefusalDeclined, collab.RefusalOutOfScope, collab.RefusalUnavailable:
	default:
		// There is no free text: a reason outside the set never reaches
		// the service.
		in.invalid(w, r, user, op, "reason must be declined, out_of_scope or unavailable", f)
		return
	}
	q, err := in.svc.RefuseRequest(r.Context(), id, prn, body.Reason)
	if err != nil {
		in.inboxFail(w, r, user, op, err, f)
		return
	}
	in.answer(w, r, user, op, http.StatusOK, q, requestView(q, prn))
}

func (in *collabInboxAPI) cancel(w http.ResponseWriter, r *http.Request) {
	const op = "request.cancel"
	user, prn, ok := in.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	q, err := in.svc.CancelRequest(r.Context(), id, prn)
	if err != nil {
		in.inboxFail(w, r, user, op, err, inboxFields("", "request_id", inboxShapedID(inboxRequestIDRe, id)))
		return
	}
	in.answer(w, r, user, op, http.StatusOK, q, requestView(q, prn))
}
