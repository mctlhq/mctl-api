package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/ghtoken"
	"github.com/mctlhq/mctl-api/internal/operations"
	"github.com/mctlhq/mctl-api/internal/workitems"
	"go.yaml.in/yaml/v3"
)

// SourcePolicy is an operator-mounted allowlist. Reload on every request.
// Entries select both the issue and source. No request can supply a remote,
// branch, reviewer, bearer credential or choice of backend.
type SourcePolicy struct {
	Operator string        `yaml:"operator"`
	Entries  []SourceEntry `yaml:"entries"`
}
type SourceEntry struct {
	Permit *SourceLaunchPermit   `yaml:"launch,omitempty"`
	Spec   workitems.SourceSpec  `yaml:"source"`
	Runs   []string              `yaml:"run_ids"`
	Jobs   []workitems.SourceJob `yaml:"jobs,omitempty"`
}

func loadSourcePolicy(file string) (SourcePolicy, error) {
	var empty, p SourcePolicy
	if !filepath.IsAbs(file) || filepath.Clean(file) != file {
		return empty, workitems.ErrSourceUnknown
	}
	// Confine symlinks, including projected volume generations, to the
	// operator-configured mount. No request value enters this path.
	root, err := os.OpenRoot(filepath.Dir(file))
	if err != nil {
		return empty, workitems.ErrSourceUnknown
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(file))
	if err != nil {
		return empty, workitems.ErrSourceUnknown
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(b) > 65536 {
		return empty, workitems.ErrSourceUnknown
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	var extra any
	if d.Decode(&p) != nil || d.Decode(&extra) != io.EOF || !auth.ValidPrincipalID(p.Operator) {
		return empty, workitems.ErrSourceUnknown
	}
	seen := map[string]bool{}
	roles := map[[2]string]bool{}
	uids := map[string]bool{}
	for i := range p.Entries {
		for _, job := range p.Entries[i].Jobs {
			role := [2]string{job.Execution, job.Scope}
			if !job.Valid() || roles[role] || uids[job.WorkflowUID] || uids[job.PodUID] {
				return empty, workitems.ErrSourceUnknown
			}
			roles[role] = true
			uids[job.WorkflowUID], uids[job.PodUID] = true, true
		}
		spec := &p.Entries[i].Spec
		if !spec.KnownHost() {
			return empty, errSourceHost
		}
		if !spec.Valid() || !auth.ValidPrincipalID(spec.Reviewer) || seen[spec.Item] || seen[strings.ToLower(spec.IssueURL)] {
			return empty, workitems.ErrSourceUnknown
		}
		seen[spec.Item] = true
		seen[strings.ToLower(spec.IssueURL)] = true
	}
	return p, nil
}

func (p SourcePolicy) entry(item string) (SourceEntry, bool) {
	for i := range p.Entries {
		if p.Entries[i].Spec.Item == item {
			return p.Entries[i], true
		}
	}
	return SourceEntry{}, false
}

type sourceResolver struct {
	transport       http.RoundTripper
	github, forgejo ghtoken.Source
}

func (s sourceResolver) get(ctx context.Context, provider, path string, dst any) error {
	base := "https://api.github.com/repos/"
	credential := s.github
	if provider == "forgejo" {
		base = "https://git.mctl.ai/api/v1/repos/"
		credential = s.forgejo
	}
	secret, err := ghtoken.Resolve(credential)
	if err != nil || secret == "" {
		return workitems.ErrSourceUnknown
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return workitems.ErrSourceUnknown
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Accept", "application/json")
	client := http.Client{Transport: s.transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return workitems.ErrSourceUnknown
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20+1))
	if res.StatusCode != 200 || err != nil || len(b) > 1<<20 || json.Unmarshal(b, dst) != nil {
		return workitems.ErrSourceUnknown
	}
	return nil
}

var errSourceHost = errors.New("source_host_unknown")
var errRepoMismatch = errors.New("source_repo_id_mismatch")

func (s sourceResolver) resolve(ctx context.Context, spec workitems.SourceSpec) (string, error) {
	if !spec.KnownHost() {
		return "", errSourceHost
	}
	if !spec.Valid() {
		return "", workitems.ErrSourceForbidden
	}
	path := strings.TrimPrefix(spec.IssueURL, "https://github.com/")
	// A repository may itself be named "issues". Valid requires a numeric suffix.
	i := strings.LastIndex(path, "/issues/")
	if i < 0 {
		return "", workitems.ErrSourceForbidden
	}
	issue, number := path[:i], path[i+len("/issues/"):]
	source := spec.Owner + "/" + spec.Repo
	check := func(provider, path string, id int64) error {
		var repo struct {
			ID       int64
			FullName string `json:"full_name"`
		}
		if err := s.get(ctx, provider, path, &repo); err != nil {
			return err
		}
		if repo.ID != id || repo.FullName != path {
			return errRepoMismatch
		}
		return nil
	}
	if err := check("github", issue, spec.IssueRepoID); err != nil {
		return "", err
	}
	var ticket struct {
		Number int64
		PR     json.RawMessage `json:"pull_request"`
	}
	if err := s.get(ctx, "github", issue+"/issues/"+number, &ticket); err != nil {
		return "", err
	}
	if ticket.PR != nil || strconv.FormatInt(ticket.Number, 10) != number {
		return "", workitems.ErrSourceForbidden
	}
	if err := check(spec.Provider, source, spec.RepoID); err != nil {
		return "", err
	}
	var branch struct {
		Name   string
		Commit struct{ SHA, ID string }
	}
	if err := s.get(ctx, spec.Provider, source+"/branches/"+spec.Branch, &branch); err != nil {
		return "", err
	}
	if branch.Name != spec.Branch {
		return "", workitems.ErrSourceUnknown
	}
	// Refuse a transfer or a rename during resolution.
	if err := check(spec.Provider, source, spec.RepoID); err != nil {
		return "", err
	}
	if err := check("github", issue, spec.IssueRepoID); err != nil {
		return "", err
	}
	if spec.Provider == "forgejo" {
		return branch.Commit.ID, nil
	}
	return branch.Commit.SHA, nil
}

func sourceFailure(w http.ResponseWriter, err error) {
	code := http.StatusServiceUnavailable
	switch err {
	case workitems.ErrSourceForbidden, errSourceHost:
		code = http.StatusForbidden
	case workitems.ErrSourceExists, workitems.ErrSourceConflict, errRepoMismatch:
		code = http.StatusConflict
	case workitems.ErrSourceInvalid:
		code = http.StatusBadRequest
	case workitems.ErrVersionAbsent:
		writeErrorCode(w, http.StatusNotFound, err.Error(), "version absent", map[string]any{"access_confirmed": true})
		return
	default:
		err = workitems.ErrSourceUnknown
	}
	writeErrorCode(w, code, err.Error(), "source request refused", nil)
}

func (h *Handlers) manageSource(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	policy, err := loadSourcePolicy(h.opts.SourcePolicyFile)
	if err != nil || h.opts.WorkItems == nil {
		sourceFailure(w, err)
		return
	}
	u := auth.UserFromContext(r.Context())
	if u == nil || !u.IsAdmin() || u.IsService() || u.IsAgent() || u.ViaPrincipalID() != "" || u.PrincipalID() != policy.Operator || r.ContentLength != 0 || r.URL.RawQuery != "" {
		sourceFailure(w, workitems.ErrSourceForbidden)
		return
	}
	item := chi.URLParam(r, "item")
	allowed := func() bool {
		current, err := loadSourcePolicy(h.opts.SourcePolicyFile)
		if err != nil || current.Operator != policy.Operator {
			return false
		}
		if item != "" {
			old, ok := policy.entry(item)
			fresh, found := current.entry(item)
			return ok && found && old.Spec == fresh.Spec
		}
		return true
	}
	r = r.WithContext(workitems.WithSourceRecheck(r.Context(), allowed))
	if id := chi.URLParam(r, "binding"); id != "" {
		if err := h.opts.WorkItems.RevokeSource(r.Context(), id, u.PrincipalID()); err != nil {
			sourceFailure(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	entry, ok := policy.entry(chi.URLParam(r, "item"))
	if !ok {
		sourceFailure(w, workitems.ErrSourceForbidden)
		return
	}
	existing, found, err := h.opts.WorkItems.SourceIndex(r.Context(), entry.Spec)
	if err != nil {
		sourceFailure(w, err)
		return
	}
	if !allowed() {
		sourceFailure(w, workitems.ErrSourceForbidden)
		return
	}
	if r.Method == http.MethodGet {
		if !found {
			sourceFailure(w, workitems.ErrSourceUnknown)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"binding_id": existing})
		return
	}
	if found {
		sourceFailure(w, workitems.ErrSourceExists)
		return
	}
	tr := &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 16384}
	defer tr.CloseIdleConnections()
	resolver := sourceResolver{transport: tr, github: ghtoken.File(os.Getenv("MCTL_SOURCE_GITHUB_TOKEN_FILE")), forgejo: ghtoken.File(os.Getenv("MCTL_SOURCE_FORGEJO_TOKEN_FILE"))}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	sha, err := resolver.resolve(ctx, entry.Spec)
	if err != nil {
		sourceFailure(w, err)
		return
	}
	id, err := h.opts.WorkItems.BindSource(ctx, entry.Spec, u.PrincipalID(), sha, entry.Spec.IssueRepoID, entry.Spec.RepoID)
	if err != nil {
		sourceFailure(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"binding_id": id})
}

// Files are base64-encoded bytes. Null and omitted files must not become
// empty strings, because the digest distinguishes empty and absent.
func decodeProposal(w http.ResponseWriter, r *http.Request) (int64, map[string][]byte, string, error) {
	bad := workitems.ErrSourceInvalid
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 360<<10))
	var fields map[string]json.RawMessage
	if err != nil || rejectDuplicateKeys(b) != nil || json.Unmarshal(b, &fields) != nil || len(fields) != 3 {
		return 0, nil, "", bad
	}
	var v *int64
	var digest string
	var encoded map[string]*string
	raw := fields["files"]
	if json.Unmarshal(fields["base_version"], &v) != nil || v == nil || json.Unmarshal(fields["content_digest"], &digest) != nil || rejectDuplicateKeys(raw) != nil || json.Unmarshal(raw, &encoded) != nil || encoded == nil {
		return 0, nil, "", bad
	}
	files := make(map[string][]byte, len(encoded))
	for name, value := range encoded {
		if value == nil {
			return 0, nil, "", bad
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(*value)
		if err != nil || base64.StdEncoding.EncodeToString(decoded) != *value {
			return 0, nil, "", bad
		}
		files[name] = decoded
	}
	return *v, files, digest, nil
}

func (h *Handlers) sourceContent(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	u := auth.UserFromContext(r.Context())
	if !u.IsAgent() || u.ExecutionID() == "" || u.ExecutionID() != chi.URLParam(r, "execution") || u.WorkItemID() != chi.URLParam(r, "item") || r.URL.RawQuery != "" {
		sourceFailure(w, workitems.ErrSourceForbidden)
		return
	}
	policy, err := loadSourcePolicy(h.opts.SourcePolicyFile)
	s := h.opts.WorkItems
	if err != nil || s == nil {
		sourceFailure(w, workitems.ErrSourceUnknown)
		return
	}
	e, ok := policy.entry(u.WorkItemID())
	if !ok || !slices.Contains(e.Runs, u.AgentRunID()) {
		sourceFailure(w, workitems.ErrSourceForbidden)
		return
	}
	job, err := s.SourceJobForToken(r.Context(), u.AgentRunID())
	if err != nil || !slices.Contains(e.Jobs, job) {
		sourceFailure(w, workitems.ErrSourceForbidden)
		return
	}
	r = r.WithContext(workitems.WithSourceRecheck(r.Context(), func() bool {
		current, err := loadSourcePolicy(h.opts.SourcePolicyFile)
		fresh, ok := current.entry(u.WorkItemID())
		return err == nil && ok && fresh.Spec == e.Spec && slices.Contains(fresh.Runs, u.AgentRunID()) && slices.Contains(fresh.Jobs, job)
	}))
	run := workitems.ProposalRun{Token: u.AgentRunID(), Execution: u.ExecutionID(), Item: u.WorkItemID(), Scope: u.AgentScopeName(), Spec: e.Spec}
	id := chi.URLParam(r, "binding")
	if id == "" {
		b, err := s.ResolveSource(r.Context(), run)
		if err != nil {
			sourceFailure(w, err)
			return
		}
		writeJSON(w, http.StatusOK, b)
		return
	}
	if r.Method == http.MethodPost {
		base, files, digest, err := decodeProposal(w, r)
		if err != nil {
			sourceFailure(w, err)
			return
		}
		p, err := s.WriteProposal(r.Context(), run, id, base, files, digest)
		if err != nil {
			sourceFailure(w, err)
			return
		}
		p.Files = nil
		writeJSON(w, http.StatusCreated, p)
		return
	}
	var version int64
	if v := chi.URLParam(r, "version"); v != "latest" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 || fmt.Sprint(n) != v {
			sourceFailure(w, workitems.ErrSourceInvalid)
			return
		}
		version = n
	}
	p, err := s.ReadProposal(r.Context(), run, id, version)
	if err != nil {
		sourceFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// Private links carry only a grant id. The existing MFA callback fills in
// both digests after reading the current grant as the signed-in user.
func (h *Handlers) targetDecideURL(workflow, target string, b decisionBinding) (string, bool) {
	if !workitems.IsSourceTarget(target) {
		return h.decideURL(workflow, b)
	}
	d := h.devLoopDecide
	if h.opts.SourcePolicyFile == "" || d == nil || !d.opts.enabled() || !decideWorkflowRe.MatchString(workflow) || !decideGrantRe.MatchString(b.ApprovalRef) {
		return "", false
	}
	return d.opts.BaseURL + decidePathPrefix + workflow + "?private_grant=" + b.ApprovalRef, true
}

func (h *Handlers) sourceReviewContext(ctx context.Context, spec workitems.SourceSpec) context.Context {
	return workitems.WithSourceRecheck(ctx, func() bool {
		policy, err := loadSourcePolicy(h.opts.SourcePolicyFile)
		current, ok := policy.entry(spec.Item)
		return err == nil && ok && current.Spec == spec
	})
}

func (h *Handlers) sourceReviewer(ctx context.Context, u *auth.User, grant string) (*workitems.ActionApprovalRequest, workitems.SourceSpec, error) {
	policy, err := loadSourcePolicy(h.opts.SourcePolicyFile)
	if err != nil || h.opts.WorkItems == nil || u == nil || !u.IsAdmin() || u.IsService() || u.IsAgent() || u.ViaPrincipalID() != "" {
		return nil, workitems.SourceSpec{}, workitems.ErrSourceForbidden
	}
	a, err := h.opts.WorkItems.ActionApproval(ctx, grant)
	if err != nil {
		return nil, workitems.SourceSpec{}, workitems.ErrSourceUnknown
	}
	e, ok := policy.entry(a.WorkItemID)
	if !ok || e.Spec.Reviewer != u.PrincipalID() || !workitems.IsSourceTarget(a.Target) || a.ActionKind != devLoopApprovalKind || a.State != workitems.ApprovalPending {
		return nil, workitems.SourceSpec{}, workitems.ErrSourceForbidden
	}
	return a, e.Spec, nil
}

// No Temporal signal or public approve operation here. S3 must provide
// private orchestration before a bound run can be admitted.
func (h *Handlers) confirmSource(w http.ResponseWriter, r *http.Request, u *auth.User, c *decideChallenge, decision string) {
	d := h.devLoopDecide
	refuse := func(reason string) {
		h.auditDecidePage(r, u, c.identity, c, "denied", reason)
		d.failed(w, http.StatusConflict, "Private proposal unavailable or changed.")
	}
	a, spec, err := h.sourceReviewer(r.Context(), u, c.bind.ApprovalRef)
	if err != nil || a.Target != c.sourceTarget || !bindingMatches(&c.bind, a, h.decisionContext(a).ContextDigest) {
		refuse("source authorization or context changed")
		return
	}
	kind, reason := workitems.DecisionDeny, decideReasonReject
	if decision == "approve" {
		kind, reason = workitems.DecisionApprove, decideReasonApprove
	}
	// Keep the JSON refusal inside the API. The browser gets a generic
	// HTML page and the audit trail gets only a closed reason class.
	digest, ok := h.guardDecision(httptest.NewRecorder(), r, u, a, kind, "", &c.bind)
	if !ok {
		refuse("source decision policy refused")
		return
	}
	in := h.decisionCapture(workitems.ActionDecisionInput{ID: a.ID, Decision: kind, Reason: reason, DecidedBy: principalOf(u), DecidedByPrincipalID: u.PrincipalID()}, digest)
	decided, err := h.opts.WorkItems.DecideSourceProposal(h.sourceReviewContext(r.Context(), spec), in, c.workflowID, c.sourceTarget, spec)
	if err != nil {
		switch {
		case errors.Is(err, workitems.ErrApprovalExpired):
			refuse("source approval expired")
		case errors.Is(err, workitems.ErrApprovalSelfDecision), errors.Is(err, workitems.ErrSourceForbidden):
			refuse("source reviewer refused")
		case errors.Is(err, workitems.ErrSourceConflict), errors.Is(err, workitems.ErrApprovalAlreadyDecided):
			refuse("source decision stale")
		default:
			refuse("source store unavailable")
		}
		return
	}
	h.auditActionApproval(r, u, "action_approval.decision", decided, operations.RiskMedium)
	h.auditDecidePage(r, u, c.identity, c, "succeeded", decision)
	d.renderPage(w, http.StatusOK, "Private decision recorded", []string{"Approval: " + a.ID, "No implementation was dispatched."}, decidePageData{})
}
