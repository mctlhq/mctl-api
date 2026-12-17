package workitems

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/mctlhq/mctl-api/internal/proposalcontent"
)

var (
	ErrSourceUnknown   = errors.New("source_unknown")
	ErrSourceExists    = errors.New("source_binding_exists")
	ErrSourceForbidden = errors.New("source_binding_forbidden")
	ErrSourceConflict  = errors.New("proposal_conflict")
	ErrVersionAbsent   = errors.New("proposal_version_absent")
	ErrSourceInvalid   = errors.New("invalid_proposal")
	issueKey           = regexp.MustCompile(`^https://github\.com/mctlhq/([A-Za-z0-9_][A-Za-z0-9_.-]{0,99})/issues/([1-9][0-9]*)$`)
	repoPart           = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)
	baseBranch         = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	commitID           = regexp.MustCompile(`^[a-f0-9]{40}$`)
	bindingKey         = regexp.MustCompile(`^sb_[a-f0-9]{16}$`)
)

type sourcePolicyKey struct{}

// WithSourceRecheck binds a server-side policy check to this request.
// Check again after waiting for locks and before committing a mutation
// or releasing a result, including typed absence.
func WithSourceRecheck(ctx context.Context, allowed func() bool) context.Context {
	return context.WithValue(ctx, sourcePolicyKey{}, allowed)
}

func checkSourcePolicy(ctx context.Context) error {
	if allowed, ok := ctx.Value(sourcePolicyKey{}).(func() bool); ok && (allowed == nil || !allowed()) {
		return ErrSourceForbidden
	}
	return nil
}

// SourceSpec comes from the private operator policy, never the issue or a request body.
type SourceSpec struct {
	IssueURL    string `json:"issue_url" yaml:"issue_url"`
	IssueRepoID int64  `json:"issue_repo_id" yaml:"issue_repo_id"`
	Item        string `json:"work_item_id" yaml:"work_item_id"`
	Tenant      string `json:"tenant" yaml:"tenant"`
	Provider    string `json:"provider" yaml:"provider"`
	Host        string `json:"host" yaml:"host"`
	Owner       string `json:"owner" yaml:"owner"`
	Repo        string `json:"repo" yaml:"repo"`
	RepoID      int64  `json:"repo_id" yaml:"repo_id"`
	Branch      string `json:"base_ref" yaml:"base_ref"`
	Reviewer    string `json:"reviewer" yaml:"reviewer"`
}

func (s SourceSpec) Valid() bool {
	return issueKey.MatchString(s.IssueURL) && s.Item != "" && s.Tenant != "" && s.Reviewer != "" &&
		s.IssueRepoID > 0 && s.RepoID > 0 && repoPart.MatchString(s.Owner) && repoPart.MatchString(s.Repo) &&
		baseBranch.MatchString(s.Branch) && !strings.Contains(s.Branch, "..") && !strings.HasSuffix(s.Branch, ".") &&
		s.KnownHost()
}

func (s SourceSpec) KnownHost() bool {
	return (s.Provider == "github" && s.Host == "github.com") || (s.Provider == "forgejo" && s.Host == "git.mctl.ai")
}

type SourceBinding struct {
	SourceSpec
	ID      string `json:"binding_id" yaml:"binding_id"`
	SHA     string `json:"source_sha" yaml:"source_sha"`
	Creator string `json:"created_by" yaml:"created_by"`
}

func (b SourceSpec) workflow() string {
	m := issueKey.FindStringSubmatch(b.IssueURL)
	return "dev-loop-mctlhq-" + m[1] + "-" + m[2]
}

func (b SourceBinding) sealed() ([]byte, string) {
	data, _ := json.Marshal(b)
	return data, fmt.Sprintf("sha256:%x", sha256.Sum256(data))
}

type sourceQuery interface {
	querier
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// Only a never-enabled deployment may have none of the source tables.
func sourceSchema(ctx context.Context, q querier, required bool) (bool, error) {
	var installed, private int
	err := q.QueryRow(ctx, `SELECT num_nonnulls(to_regclass('source_bindings'),to_regclass('source_revocations'),
 to_regclass('source_proposals'),to_regclass('source_archives'),to_regclass('source_dispositions'),
 to_regclass('source_public_routes')), num_nonnulls(to_regclass('source_submissions'),
 to_regclass('source_jobs'),to_regclass('source_job_tokens'),to_regclass('source_run_grants'),to_regclass('source_token_grants'))`).Scan(&installed, &private)
	if err != nil || (installed != 6 && (required || installed != 0)) || (private != 0 && (private != 5 || installed != 6)) {
		return false, ErrSourceUnknown
	}
	if installed == 0 {
		return false, nil
	}
	var orphan bool
	err = q.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM (SELECT binding_id FROM source_revocations UNION ALL SELECT binding_id FROM source_proposals
 UNION ALL SELECT binding_id FROM source_archives UNION ALL SELECT binding_id FROM source_dispositions) r
 WHERE NOT EXISTS (SELECT 1 FROM source_bindings b WHERE b.id=r.binding_id))`).Scan(&orphan)
	if err != nil || orphan {
		return false, ErrSourceUnknown
	}
	return true, nil
}

// Follow both directions, including closed attempts and reservations
// made before an attachment existed. UNION visits each typed node once.
const sourceRouteLinks = `WITH RECURSIVE edges(x,y) AS (
 SELECT 'i:'||work_item_id,'e:'||id FROM work_item_executions
 UNION ALL SELECT 'i:'||work_item_id,'w:'||lower(split_part(engine_ref,'#',1))
 FROM work_item_executions WHERE engine='temporal'
 UNION ALL SELECT 'i:'||b.item_id,'e:'||p.execution_id
 FROM source_proposals p JOIN source_bindings b ON b.id=p.binding_id
 UNION ALL SELECT 'i:'||work_item_id,'e:'||execution_id FROM agent_run_tokens
 WHERE work_item_id<>'' AND execution_id<>''
 UNION ALL SELECT 'i:'||work_item_id,'e:'||(detail->>'execution_id') FROM work_item_events
 WHERE kind IN ('execution_attached','resumed','execution_request_fulfilled','execution_orphan_closed') AND detail->>'execution_id'<>''
 UNION ALL SELECT 'i:'||ev.work_item_id,'w:'||lower(split_part(ev.detail->>'engine_ref','#',1))
 FROM work_item_events ev LEFT JOIN work_item_executions ex ON ex.id=ev.detail->>'execution_id'
 WHERE ev.kind IN ('execution_attached','execution_orphan_closed') AND ev.detail->>'engine_ref'<>''
 AND (ex.id IS NULL OR ex.engine='temporal' OR ev.detail->>'engine'='temporal')
 UNION ALL SELECT 'i:'||work_item_id,'e:'||result_id FROM work_item_requests
 WHERE operation IN ('execution','resume') AND result_id<>''
 UNION ALL SELECT 'i:'||work_item_id,'e:'||execution_id FROM work_item_execution_requests WHERE execution_id<>''
 UNION ALL SELECT 'i:'||work_item_id,'e:'||resumed_from_execution_id FROM work_item_execution_requests WHERE resumed_from_execution_id<>''
 UNION ALL SELECT 'e:'||execution_id,'e:'||parent_execution_id FROM execution_provenance WHERE parent_execution_id<>''
 UNION ALL SELECT 'e:'||execution_id,'e:'||root_execution_id FROM execution_provenance WHERE root_execution_id<>execution_id
 UNION ALL SELECT 'e:'||id,'e:'||resumed_from_execution_id FROM work_item_executions WHERE resumed_from_execution_id<>''
 UNION ALL SELECT 'e:'||execution_id,'w:'||lower(engine_run) FROM execution_provenance WHERE engine='temporal'
 UNION ALL SELECT 'i:'||item_id,'w:'||lower(workflow) FROM source_public_routes WHERE item_id<>''
 UNION ALL SELECT 'i:'||work_item_id,'e:'||execution_id FROM action_approval_requests
 WHERE work_item_id<>'' AND execution_id<>'' AND (action_kind='mctl-agents-approve' OR starts_with(target,'source:'))
 ), route(node) AS (
 SELECT n FROM (VALUES('i:'||nullif($1::text,'')),('e:'||nullif($2::text,'')),('w:'||lower(nullif($3::text,'')))) seeds(n) WHERE n IS NOT NULL
 UNION SELECT CASE WHEN x=node THEN y ELSE x END FROM route JOIN edges ON node=x OR node=y
 ) `

// Only Temporal execution identities form workflow links. New attachments
// serialize so a late public reservation is visible to the next attachment.
func (s *Store) guardSourceAttachment(ctx context.Context, tx pgx.Tx, item, ref string) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('source-admission'))"); err != nil {
		return ErrSourceUnknown
	}
	installed, err := sourceSchema(ctx, tx, s.requireSourceSchema)
	if err != nil {
		return err
	}
	workflow, _, _ := strings.Cut(ref, "#")
	if installed {
		if err := checkSourceAttempts(ctx, tx, item); err != nil {
			return err
		}
		var id string
		err = tx.QueryRow(ctx, "SELECT id FROM source_bindings WHERE item_id=$1", item).Scan(&id)
		if err == nil {
			b, err := lockSourceRecord(ctx, tx, id, true)
			if err != nil {
				return err
			}
			if b.Item != item || b.workflow() != workflow {
				return ErrSourceForbidden
			}
			return checkSourceHistory(ctx, tx, b)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrSourceUnknown
		}
	}
	// A missing item binding cannot authorize a cross-item attachment.
	// Include evidence from the workflow and all of its previous executions.
	if err := checkPublicApproval(ctx, tx, item, "", workflow, s.requireSourceSchema); err != nil || !installed {
		return err
	}
	return reservePublicRoute(ctx, tx, item, "", workflow, false)
}

// A late attachment can join two existing components. Persist each
// observed workflow/item edge and each endpoint before releasing the
// admission lock. Avoid a Cartesian product of unrelated pairs.
func reservePublicRoute(ctx context.Context, tx pgx.Tx, item, execution, workflow string, dispatch bool) error {
	_, err := tx.Exec(ctx, sourceRouteLinks+`, public_route AS (
 SELECT $4::boolean OR EXISTS (SELECT 1 FROM source_public_routes
 WHERE 'w:'||lower(workflow) IN (SELECT node FROM route) OR 'i:'||item_id IN (SELECT node FROM route))
 OR EXISTS (SELECT 1 FROM action_approval_requests WHERE action_kind='mctl-agents-approve'
 AND NOT starts_with(target,'source:') AND ('i:'||work_item_id IN (SELECT node FROM route) OR 'e:'||execution_id IN (SELECT node FROM route))) AS active
 ), reservations(wf,item) AS (
 SELECT substr(y,3),substr(x,3) FROM edges WHERE starts_with(x,'i:') AND starts_with(y,'w:') AND x IN (SELECT node FROM route)
 UNION SELECT substr(node,3),'' FROM route WHERE starts_with(node,'w:')
 UNION SELECT lower($3::text),substr(node,3) FROM route WHERE starts_with(node,'i:')
 )
 INSERT INTO source_public_routes(workflow,item_id)
 SELECT wf,item FROM reservations WHERE (SELECT active FROM public_route)
 ON CONFLICT DO NOTHING`, item, execution, workflow, dispatch)
	if err != nil {
		return ErrSourceUnknown
	}
	return nil
}

// A contiguous set of remaining attempts can still have lost its tail.
// Cross-check independent execution references before treating it as intact.
func checkSourceAttempts(ctx context.Context, q querier, item string) error {
	var valid bool
	err := q.QueryRow(ctx, `WITH RECURSIVE roots(id,root_id) AS (
 SELECT id,id FROM work_item_executions WHERE work_item_id=$1 AND resumed_from_execution_id=''
 UNION SELECT child.id,roots.root_id FROM roots JOIN work_item_executions child
 ON child.resumed_from_execution_id=roots.id WHERE child.work_item_id=$1
 ), refs(id) AS (
 SELECT execution_id FROM agent_run_tokens WHERE work_item_id=$1
 UNION ALL SELECT result_id FROM work_item_requests WHERE work_item_id=$1 AND operation IN ('execution','resume')
 UNION ALL SELECT detail->>'execution_id' FROM work_item_events WHERE work_item_id=$1 AND kind IN ('execution_attached','resumed')
 UNION ALL SELECT execution_id FROM work_item_execution_requests WHERE work_item_id=$1
 UNION ALL SELECT resumed_from_execution_id FROM work_item_execution_requests WHERE work_item_id=$1
 UNION ALL SELECT resumed_from_execution_id FROM work_item_executions WHERE work_item_id=$1
 )
 SELECT EXISTS (SELECT 1 FROM work_items WHERE id=$1)
 AND coalesce(min(attempt),1)=1 AND coalesce(max(attempt),0)=count(*)
 AND NOT EXISTS (SELECT 1 FROM work_item_events ev LEFT JOIN work_item_executions e
 ON e.id=ev.detail->>'execution_id' AND e.work_item_id=ev.work_item_id
 WHERE ev.work_item_id=$1 AND ev.kind IN ('execution_attached','resumed','execution_request_fulfilled','execution_orphan_closed')
 AND (e.id IS NULL OR jsonb_typeof(ev.detail->'execution_id') IS DISTINCT FROM 'string'
 OR (ev.kind='execution_attached' AND (ev.detail->>'engine' IS DISTINCT FROM e.engine
 OR ev.detail->>'engine_ref' IS DISTINCT FROM e.engine_ref))
 OR (ev.kind='resumed' AND coalesce(ev.detail->>'resumed_from_execution_id','')<>e.resumed_from_execution_id)))
 AND NOT EXISTS (SELECT 1 FROM work_item_execution_requests WHERE work_item_id=$1 AND (state='fulfilled')<>(execution_id<>''))
 AND NOT EXISTS (SELECT 1 FROM work_item_requests WHERE work_item_id=$1 AND operation IN ('execution','resume') AND result_id='')
 AND NOT EXISTS (SELECT 1 FROM work_item_events ev JOIN work_item_executions e ON e.id=ev.detail->>'execution_id'
 WHERE ev.work_item_id=$1 AND ev.kind='execution_orphan_closed' AND ev.detail->>'engine_ref' IS DISTINCT FROM e.engine_ref)
 AND NOT EXISTS (SELECT 1 FROM agent_run_tokens WHERE work_item_id=$1 AND execution_id='')
 AND NOT EXISTS (SELECT 1 FROM refs r WHERE r.id<>'' AND NOT EXISTS
 (SELECT 1 FROM work_item_executions e WHERE e.id=r.id AND e.work_item_id=$1))
 AND NOT EXISTS (SELECT 1 FROM agent_run_tokens t JOIN work_item_executions e ON e.id=t.execution_id
 WHERE e.work_item_id=$1 AND t.work_item_id<>$1)
 AND NOT EXISTS (SELECT 1 FROM work_item_executions e JOIN execution_provenance p ON p.execution_id=e.id
 WHERE e.work_item_id=$1 AND (p.engine<>e.engine OR p.engine_run<>split_part(e.engine_ref,'#',1)
 OR p.parent_execution_id<>e.resumed_from_execution_id
 OR NOT EXISTS (SELECT 1 FROM roots WHERE roots.id=e.id AND roots.root_id=p.root_execution_id)))
 AND NOT EXISTS (SELECT 1 FROM work_item_executions e JOIN work_item_executions parent ON parent.id=e.resumed_from_execution_id
 WHERE e.work_item_id=$1 AND (parent.work_item_id<>e.work_item_id OR parent.attempt>=e.attempt))
 AND NOT EXISTS (SELECT 1 FROM (
 SELECT e.attempt,lag(e.attempt) OVER (ORDER BY ev.seq) AS previous
 FROM work_item_events ev JOIN work_item_executions e ON e.id=ev.detail->>'execution_id'
 WHERE ev.work_item_id=$1 AND ev.kind IN ('execution_attached','resumed')
 ) ordered WHERE previous>=attempt)
 FROM work_item_executions WHERE work_item_id=$1`, item).Scan(&valid)
	if err != nil || !valid {
		return ErrSourceUnknown
	}
	return nil
}

// The same provenance must authorize both routing decisions. A missing
// execution cannot turn a private workflow into a public one.
func checkRouteHistory(ctx context.Context, q sourceQuery, item, execution, workflow string) error {
	var items []string
	var drift bool
	err := q.QueryRow(ctx, sourceRouteLinks+`SELECT
 ARRAY(SELECT substr(node,3) FROM route WHERE starts_with(node,'i:')),
 EXISTS(SELECT 1 FROM execution_provenance p LEFT JOIN work_item_executions e ON e.id=p.execution_id
 WHERE 'e:'||p.execution_id IN (SELECT node FROM route)
 AND (e.id IS NULL OR e.engine<>p.engine OR p.engine_run<>split_part(e.engine_ref,'#',1)))`, item, execution, workflow).Scan(&items, &drift)
	if err != nil || drift {
		return ErrSourceUnknown
	}
	for _, id := range items {
		if err := checkSourceAttempts(ctx, q, id); err != nil {
			return err
		}
	}
	return nil
}

func checkPrivateRoute(ctx context.Context, q sourceQuery, spec SourceSpec) error {
	if _, err := sourceSchema(ctx, q, true); err != nil {
		return err
	}
	if err := checkRouteHistory(ctx, q, spec.Item, "", spec.workflow()); err != nil {
		return err
	}
	var occupied, drift bool
	err := q.QueryRow(ctx, sourceRouteLinks+`SELECT EXISTS(SELECT 1 FROM source_public_routes
 WHERE 'w:'||lower(workflow) IN (SELECT node FROM route) OR 'i:'||item_id IN (SELECT node FROM route))
 OR EXISTS(SELECT 1 FROM work_item_executions WHERE engine='temporal'
 AND (work_item_id=$1 OR lower(split_part(engine_ref,'#',1))=lower($3))
 AND (work_item_id<>$1 OR split_part(engine_ref,'#',1)<>$3))
 OR EXISTS(SELECT 1 FROM route WHERE starts_with(node,'w:') AND node<>'w:'||lower($3)),
 EXISTS(SELECT 1 FROM source_proposals p JOIN source_bindings b ON b.id=p.binding_id
 WHERE 'e:'||p.execution_id IN (SELECT node FROM route)
 AND (b.item_id<>$1 OR b.issue_url<>$4 OR b.record->>'work_item_id' IS DISTINCT FROM $1
 OR b.record->>'issue_url' IS DISTINCT FROM $4))
 OR EXISTS(SELECT 1 FROM route WHERE starts_with(node,'i:') AND node<>'i:'||$1
 AND NOT EXISTS (SELECT 1 FROM work_item_executions WHERE engine='temporal' AND 'i:'||work_item_id=node
 AND lower(split_part(engine_ref,'#',1))=lower($3)))`, spec.Item, "", spec.workflow(), spec.IssueURL).Scan(&occupied, &drift)
	if err != nil || drift {
		return ErrSourceUnknown
	}
	if occupied {
		return ErrSourceForbidden
	}
	return nil
}

// Public grant creation and binding admission serialize with each other.
// Existing installations may have no source schema. A private grant is
// still a veto even if that schema is unavailable after a restore.
func checkPublicApproval(ctx context.Context, q sourceQuery, item, execution, workflow string, requireSchema bool) error {
	installed, err := sourceSchema(ctx, q, requireSchema)
	if err != nil {
		return err
	}
	var private bool
	err = q.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM action_approval_requests a WHERE starts_with(a.target,'source:') AND (
 ($1<>'' AND a.work_item_id=$1) OR ($2<>'' AND a.execution_id=$2)
 OR a.execution_id IN (SELECT id FROM work_item_executions WHERE
 ($3<>'' AND engine='temporal' AND lower(split_part(engine_ref,'#',1))=lower($3))
 OR work_item_id IN (SELECT work_item_id FROM work_item_executions WHERE id=$2))))`, item, execution, workflow).Scan(&private)
	if err != nil {
		return ErrSourceUnknown
	}
	if private {
		return ErrSourceForbidden
	}
	// Before migration, legacy callers can also use standalone external IDs without an item.
	// A new public grant is not visible in the stored-grant scan yet.
	// Hold its execution through insertion so the grant cannot poison the route.
	if execution != "" && (installed || item != "") {
		var owner string
		if err := q.QueryRow(ctx, "SELECT work_item_id FROM work_item_executions WHERE id=$1 AND engine='temporal' FOR SHARE", execution).Scan(&owner); err != nil || (item != "" && item != owner) {
			return ErrSourceUnknown
		}
	}
	if !installed {
		return nil
	}
	err = q.QueryRow(ctx, sourceRouteLinks+`SELECT EXISTS(
 SELECT 1 FROM source_bindings b WHERE 'i:'||b.item_id IN (SELECT node FROM route)
 OR 'i:'||(b.record->>'work_item_id') IN (SELECT node FROM route)
 OR EXISTS (SELECT 1 FROM (VALUES(b.issue_url),(b.record->>'issue_url')) AS urls(url)
 WHERE lower('w:dev-loop-mctlhq-'||split_part(url,'/',5)||'-'||split_part(url,'/',7)) IN (SELECT node FROM route))
 ) OR EXISTS (SELECT 1 FROM action_approval_requests a JOIN source_dispositions d ON d.approval_id=a.id
 WHERE 'e:'||a.execution_id IN (SELECT node FROM route) OR 'i:'||a.work_item_id IN (SELECT node FROM route))
 OR EXISTS (SELECT 1 FROM action_approval_requests WHERE starts_with(target,'source:')
 AND ('e:'||execution_id IN (SELECT node FROM route) OR 'i:'||work_item_id IN (SELECT node FROM route)))`, item, execution, workflow).Scan(&private)
	if err != nil {
		return ErrSourceUnknown
	}
	if private {
		return ErrSourceForbidden
	}
	if err := checkRouteHistory(ctx, q, item, execution, workflow); err != nil {
		return err
	}
	// A reservation cannot substitute for an execution that a surviving
	// public grant names. Never downgrade a damaged approval to a legacy signal.
	var broken bool
	err = q.QueryRow(ctx, sourceRouteLinks+`SELECT EXISTS (
 SELECT 1 FROM action_approval_requests a LEFT JOIN work_item_executions e ON e.id=a.execution_id
 WHERE a.action_kind='mctl-agents-approve'
 AND ('i:'||a.work_item_id IN (SELECT node FROM route) OR 'e:'||a.execution_id IN (SELECT node FROM route))
 AND (e.id IS NULL OR e.engine<>'temporal' OR (a.work_item_id<>'' AND a.work_item_id<>e.work_item_id)))`, item, execution, workflow).Scan(&broken)
	if err != nil || broken {
		return ErrSourceUnknown
	}
	return verifyRouteGrants(ctx, q, item, execution, workflow, nil)
}

// CheckPublicApproval also guards legacy dispatch when no grant exists.
func (s *Store) CheckPublicApproval(ctx context.Context, item, execution, workflow string, requireSchema bool) error {
	return checkPublicApproval(ctx, s.pool, item, execution, workflow, requireSchema || s.requireSourceSchema)
}

// WithRequiredSourceSchema stays enabled after removing the route policy.
func WithRequiredSourceSchema(required bool) StoreOption {
	return func(s *Store) { s.requireSourceSchema = required }
}

// Reserve the public workflow and all attached items before signalling.
// An ambiguous delivery must never reopen a route for private use.
func (s *Store) DispatchPublicApproval(ctx context.Context, workflow string, requireSchema bool, signal func() error) error {
	if workflow == "" {
		return ErrSourceForbidden
	}
	err := s.withTx(ctx, "source-admission", func(tx pgx.Tx) error {
		required := requireSchema || s.requireSourceSchema
		if err := checkPublicApproval(ctx, tx, "", "", workflow, required); err != nil {
			return err
		}
		installed, err := sourceSchema(ctx, tx, required)
		if err != nil {
			return err
		}
		if !installed {
			// Rollout requires draining legacy dispatches before migration.
			return nil
		}
		return reservePublicRoute(ctx, tx, "", "", workflow, true)
	})
	if err != nil {
		return err
	}
	return signal()
}

// BindSource receives the live repository identities and resolved branch SHA
// from the trusted resolver. A revoked issue remains permanently occupied.
func (s *Store) BindSource(ctx context.Context, spec SourceSpec, creator, sha string, issueID, repoID int64) (string, error) {
	if !spec.Valid() || creator == "" || !commitID.MatchString(sha) || sha == strings.Repeat("0", 40) || spec.IssueRepoID != issueID || spec.RepoID != repoID {
		return "", ErrSourceForbidden
	}
	number, err := strconv.ParseInt(issueKey.FindStringSubmatch(spec.IssueURL)[2], 10, 64)
	if err != nil {
		return "", ErrSourceForbidden
	}
	b := SourceBinding{SourceSpec: spec, ID: "sb_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16], SHA: sha, Creator: creator}
	data, seal := b.sealed()
	err = s.withTx(ctx, "source-admission", func(tx pgx.Tx) error {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT true FROM work_items WHERE id=$1 AND tenant=$2 AND state IN ('active','waiting') FOR SHARE NOWAIT`, spec.Item, spec.Tenant).Scan(&active); err != nil {
			return sourceAccessError(err)
		}
		if _, found, err := sourceIndex(ctx, tx, spec, number); err != nil {
			return err
		} else if found {
			return ErrSourceExists
		}
		// Provider resolution can outlive the first attempt. Lock and
		// recheck it after the admission lock and before reserving the issue.
		var live bool
		err := tx.QueryRow(ctx, `SELECT phase IN `+openPhasesSQL+` FROM work_item_executions
 WHERE work_item_id=$1 AND engine='temporal' ORDER BY attempt LIMIT 1 FOR SHARE`, spec.Item).Scan(&live)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return ErrSourceUnknown
		}
		if err == nil && !live {
			return ErrSourceForbidden
		}
		tag, err := tx.Exec(ctx, `INSERT INTO source_bindings(id,issue_url,issue_repo_id,issue_number,item_id,record,seal) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, b.ID, spec.IssueURL, issueID, number, spec.Item, data, seal)
		if err != nil {
			return ErrSourceUnknown
		}
		if tag.RowsAffected() != 1 {
			return ErrSourceExists
		}
		return nil
	})
	if err != nil {
		return "", sourceError(err)
	}
	return b.ID, nil
}

func sourceAccessError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSourceForbidden
	}
	return ErrSourceUnknown
}

// Never return database details, source names or file bytes to a transport.
func sourceError(err error) error {
	switch err {
	case nil, ErrSourceExists, ErrSourceConflict, ErrSourceForbidden, ErrVersionAbsent, ErrSourceInvalid:
		return err
	}
	return ErrSourceUnknown
}

// All changes for a binding serialize on the same advisory lock, including
// the grant decision, revocation and retention. A missing row is unknown.
func lockedSource(ctx context.Context, tx pgx.Tx, id string) (SourceBinding, error) {
	return lockSourceRecord(ctx, tx, id, false)
}

func lockSourceRecord(ctx context.Context, tx pgx.Tx, id string, includeRevoked bool) (SourceBinding, error) {
	var b SourceBinding
	if !bindingKey.MatchString(id) {
		return b, ErrSourceUnknown
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "source:"+id); err != nil {
		return b, ErrSourceUnknown
	}
	return sealedSource(ctx, tx, id, includeRevoked)
}

// Retention and operator lookup include tombstones. Run access holds the source lock.
func sealedSource(ctx context.Context, tx querier, id string, includeRevoked bool) (SourceBinding, error) {
	var b SourceBinding
	var raw []byte
	var seal string
	err := tx.QueryRow(ctx, `SELECT record,seal FROM source_bindings b WHERE id=$1
 AND issue_url=record->>'issue_url' AND item_id=record->>'work_item_id'
 AND issue_repo_id::text=record->>'issue_repo_id'
 AND issue_number::text=split_part(record->>'issue_url','/',7)
 AND ($2 OR NOT EXISTS(SELECT 1 FROM source_revocations WHERE binding_id=b.id))`, id, includeRevoked).Scan(&raw, &seal)
	if err != nil || json.Unmarshal(raw, &b) != nil || b.ID != id || !bindingKey.MatchString(id) || !b.Valid() || b.Creator == "" || !commitID.MatchString(b.SHA) || b.SHA == strings.Repeat("0", 40) {
		return SourceBinding{}, ErrSourceUnknown
	}
	if _, expected := b.sealed(); expected != seal {
		return SourceBinding{}, ErrSourceUnknown
	}
	return b, nil
}

func (s *Store) RevokeSource(ctx context.Context, id, actor string) error {
	if actor == "" {
		return ErrSourceForbidden
	}
	return sourceError(s.withTx(ctx, "source:"+id, func(tx pgx.Tx) error {
		if _, err := sealedSource(ctx, tx, id, true); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO source_revocations(binding_id,revoked_by) VALUES($1,$2) ON CONFLICT(binding_id) DO NOTHING`, id, actor)
		return err
	}))
}

// A surviving grant may identify the source through any one of these links.
const linkedApprovals = ` FROM action_approval_requests
 WHERE (work_item_id=$2 OR starts_with(target,'source:'||$1||':')
 OR execution_id IN (SELECT id FROM work_item_executions WHERE work_item_id=$2
 OR (engine='temporal' AND (lower(engine_ref)=lower($3) OR starts_with(lower(engine_ref),lower($3)||'#')))))`

const relatedSourceGrants = linkedApprovals + " AND starts_with(target,'source:')"

// With no binding ID, any private grant or damaged linked intent
// contradicts a free slot. Use the same evidence for lookup and admission.
func verifySourceGrants(ctx context.Context, tx sourceQuery, b SourceBinding) error {
	return verifyRouteGrants(ctx, tx, b.Item, "", b.workflow(), &b)
}

func matchesStoredIntent(a *ActionApprovalRequest) bool {
	intent := ActionIntent{ExecutionID: a.ExecutionID, ActionKind: a.ActionKind, Target: a.Target,
		ArgsDigest: a.ArgsDigest, PolicyRuleID: a.PolicyRuleID, PolicyVersion: a.PolicyVersion, ArtifactHash: a.ArtifactHash, WorkItemID: a.WorkItemID}
	// GlovoIntent and GlovoBasketIntent encode the fingerprint once in
	// ArgsDigest. Their stored rows also copy it into artifact_hash.
	switch a.ActionKind {
	case ActionKindGlovoPlaceOrderFake, ActionKindGlovoBasketApproval:
		if a.ArtifactHash != a.ArgsDigest {
			return false
		}
		intent.ArtifactHash = ""
	}
	return a.IntentHash == IntentHash(intent)
}

// A nil binding denotes a public route. Verify linked intents on both
// paths so changing the target alone cannot switch the route.
func verifyRouteGrants(ctx context.Context, tx sourceQuery, item, execution, workflow string, b *SourceBinding) error {
	id := ""
	if b != nil {
		id = b.ID
	}
	rows, err := tx.Query(ctx, sourceRouteLinks+"SELECT "+actionApprovalColumns+` FROM action_approval_requests
 WHERE 'i:'||work_item_id IN (SELECT node FROM route) OR 'e:'||execution_id IN (SELECT node FROM route)
 OR ($4::text<>'' AND starts_with(target,'source:'||$4::text||':'))`, item, execution, workflow, id)
	if err != nil {
		return ErrSourceUnknown
	}
	defer rows.Close()
	for rows.Next() {
		// Read persisted state without treating an expired grant as a lost decision.
		a, err := scanActionApproval(rows, time.Time{})
		if err != nil {
			return ErrSourceUnknown
		}
		if !matchesStoredIntent(a) {
			return ErrSourceUnknown
		}
		if b == nil {
			if IsSourceTarget(a.Target) {
				return ErrSourceForbidden
			}
			continue
		}
		if !IsSourceTarget(a.Target) {
			if a.ActionKind == "mctl-agents-approve" {
				return ErrSourceForbidden
			}
			continue
		}
		if b.ID == "" || a.ActionKind != "mctl-agents-approve" || a.WorkItemID != b.Item || !strings.HasPrefix(a.Target, "source:"+b.ID+":") || !a.ExpiresAt.After(a.CreatedAt) {
			return ErrSourceUnknown
		}
		if a.State == ApprovalPending {
			if a.DecidedAt != nil || a.DecidedBy != "" || a.DecidedByPrincipalID != "" || a.DecidedViaPrincipalID != "" || a.DecidedContextDigest != "" {
				return ErrSourceUnknown
			}
			continue
		}
		if a.DecidedAt == nil || a.DecidedAt.Before(a.CreatedAt) || !a.DecidedAt.Before(a.ExpiresAt) ||
			a.DecidedBy == "" || a.DecidedByPrincipalID != b.Reviewer || a.DecidedViaPrincipalID != "" ||
			(a.State != ApprovalDenied && a.DecidedContextDigest == "") || CheckSelfDecision(a, a.DecidedBy, a.DecidedByPrincipalID) != nil {
			return ErrSourceUnknown
		}
	}
	if rows.Err() != nil {
		return ErrSourceUnknown
	}
	return nil
}

// Check for observable partial restores under the source lock. A version
// number is never reused, and a decision and its grant commit atomically.
// Keep revocation available even if the proposal history needs repair.
func checkSourceHistory(ctx context.Context, tx pgx.Tx, b SourceBinding) error {
	if err := checkPrivateRoute(ctx, tx, b.SourceSpec); err != nil {
		return err
	}
	var valid bool
	err := tx.QueryRow(ctx, `WITH history AS (
 SELECT count(*) AS n, coalesce(max(version),0) AS head, count(DISTINCT execution_id) AS runs,min(execution_id) AS owner
 FROM source_proposals WHERE binding_id=$1
 ), decisions AS (
 SELECT d.version,d.approval_id,d.status,p.digest,p.execution_id
 FROM source_dispositions d LEFT JOIN source_proposals p USING(binding_id,version)
 WHERE d.binding_id=$1
 ), related AS (
 SELECT id,state,target,execution_id,work_item_id,artifact_hash,created_at`+relatedSourceGrants+`
 ), ordered AS (
 SELECT p.version, r.created_at, lag(p.version) OVER sequence AS previous_version,
 lag(r.created_at) OVER sequence AS previous_time
 FROM related r JOIN source_proposals p ON p.binding_id=$1 AND r.target='source:'||$1||':'||p.version::text
 WINDOW sequence AS (ORDER BY r.created_at,r.id)
 ), grants AS (
 SELECT * FROM related WHERE state<>'pending'
 )
 SELECT n=head AND runs<=1

 AND NOT EXISTS (
 SELECT 1 FROM source_proposals p WHERE p.binding_id=$1
 AND NOT EXISTS (SELECT 1 FROM source_archives a WHERE a.binding_id=$1 AND a.version=p.version)
 AND EXISTS (SELECT 1 FROM source_archives a JOIN source_proposals old USING(binding_id,version)
 WHERE a.binding_id=$1 AND a.version>p.version AND old.created_at>=p.created_at))
 AND NOT EXISTS (SELECT 1 FROM source_archives a WHERE a.binding_id=$1
 AND (a.version>head OR (a.version=head AND NOT EXISTS (
 SELECT 1 FROM source_revocations WHERE binding_id=$1))))
 AND (n=0 OR coalesce(owner=(SELECT id FROM work_item_executions WHERE work_item_id=$2
 AND engine='temporal' AND (engine_ref=$3 OR starts_with(engine_ref,$3||'#')) ORDER BY attempt LIMIT 1),false))
 AND NOT EXISTS (
 SELECT 1 FROM related g WHERE g.work_item_id<>$2 OR NOT EXISTS (
 SELECT 1 FROM source_proposals p WHERE p.binding_id=$1 AND g.target='source:'||$1||':'||p.version::text
 AND p.execution_id=g.execution_id AND p.digest=g.artifact_hash))
 AND NOT EXISTS (
 SELECT 1 FROM ordered WHERE previous_version>version OR previous_time>=created_at)
 AND NOT EXISTS (
 SELECT 1 FROM grants g JOIN related r ON r.target=g.target AND r.id<>g.id
 WHERE r.created_at>=g.created_at)
 AND NOT EXISTS (
 SELECT 1 FROM decisions d FULL JOIN grants g ON g.id=d.approval_id
 WHERE g.id IS NULL OR d.approval_id IS NULL OR d.digest IS NULL
 OR g.target <> 'source:'||$1||':'||d.version::text OR g.work_item_id<>$2
 OR g.execution_id<>d.execution_id OR g.artifact_hash<>d.digest
 OR (g.state='denied')<>(d.status='rejected')
 OR (d.status='accepted' AND d.version<>head)
 ) FROM history`, b.ID, b.Item, b.workflow()).Scan(&valid)
	if err != nil || !valid {
		return ErrSourceUnknown
	}

	if err := verifySourceGrants(ctx, tx, b); err != nil {
		return err
	}
	// Stream one version at a time, including archived versions. A missing
	// exact version is meaningful only if the surviving history is intact.
	rows, err := tx.Query(ctx, "SELECT files,digest FROM source_proposals WHERE binding_id=$1", b.ID)
	if err != nil {
		return ErrSourceUnknown
	}
	defer rows.Close()
	for rows.Next() {
		var files map[string][]byte
		var digest string
		if err := rows.Scan(&files, &digest); err != nil || !validFiles(files, digest) {
			return ErrSourceUnknown
		}
	}
	if rows.Err() != nil {
		return ErrSourceUnknown
	}
	return nil
}

// ArchiveSourceVersions removes superseded or revoked content from normal
// reads without deleting audit history. Never resurrect an earlier version.
func (s *Store) ArchiveSourceVersions(ctx context.Context, id string, before time.Time) error {
	if !bindingKey.MatchString(id) || before.IsZero() || before.After(s.now()) {
		return ErrSourceInvalid
	}
	return sourceError(s.withTx(ctx, "source:"+id, func(tx pgx.Tx) error {
		b, err := sealedSource(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if err := checkSourceHistory(ctx, tx, b); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO source_archives(binding_id,version)
 SELECT binding_id,version FROM source_proposals WHERE binding_id=$1 AND created_at<$2
 AND (version < (SELECT max(version) FROM source_proposals WHERE binding_id=$1)
 OR EXISTS (SELECT 1 FROM source_revocations WHERE binding_id=$1))
 ON CONFLICT DO NOTHING`, id, before)
		return err
	}))
}

type ProposalVersion struct {
	BindingID string            `json:"binding_id" yaml:"binding_id"`
	Version   int64             `json:"version" yaml:"version"`
	Digest    string            `json:"content_digest" yaml:"content_digest"`
	Files     map[string][]byte `json:"files,omitempty"`
	Status    string            `json:"status" yaml:"status"`
	Execution string            `json:"-"`
}

func validFiles(files map[string][]byte, digest string) bool {
	n, total := 0, 0
	for i, name := range proposalcontent.Names() {
		data, ok := files[name]
		if !ok && i == 3 {
			continue
		}
		if data == nil || !utf8.Valid(data) {
			return false
		}
		total += len(data)
		n++
	}
	return n == len(files) && total <= 256<<10 && digest == proposalcontent.Digest(files)
}

type ProposalRun struct {
	Token, Execution, Item, Scope string
	Spec                          SourceSpec
}

// Only the first execution of this workflow owns the binding. Decide this
// before consulting proposal history so even an empty store looks the same
// to a subsequent execution. Token rotation within an execution is allowed.
func (s *Store) authorizeRun(ctx context.Context, tx pgx.Tx, r ProposalRun, write bool) error {
	if checkSourcePolicy(ctx) != nil || !r.Spec.Valid() || r.Spec.Item != r.Item || r.Execution == "" || r.Token == "" {
		return ErrSourceForbidden
	}
	agent := "issue-investigator"
	if r.Scope == "implement" {
		agent = "implementer"
		if write {
			return ErrSourceForbidden
		}
	} else if r.Scope != "investigate" {
		return ErrSourceForbidden
	}
	// Serialize the final content decision with grant replacement and revocation.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", "source-job:"+r.Execution); err != nil {
		return ErrSourceUnknown
	}
	grant, err := currentSourceGrant(ctx, tx, r.Execution)
	if err != nil {
		return err
	}
	job := SourceJob{Execution: r.Execution, Scope: r.Scope}
	err = tx.QueryRow(ctx, `SELECT sub.workflow,a.workflow_uid::text,a.pod_uid::text
 FROM agent_run_tokens t JOIN work_item_executions e ON t.execution_id=e.id
 JOIN source_token_grants g ON g.token_id=t.id AND g.execution_id=t.execution_id AND g.run_id=$8
 JOIN source_job_tokens j ON j.token_id=t.id AND j.execution_id=t.execution_id AND j.scope=t.scope AND j.item_id=t.work_item_id
 JOIN source_jobs a ON a.execution_id=j.execution_id AND a.scope=j.scope AND a.item_id=j.item_id AND a.workflow_uid=j.workflow_uid AND a.pod_uid=j.pod_uid
 JOIN source_submissions sub ON sub.execution_id=a.execution_id AND sub.scope=a.scope
 JOIN source_bindings bind ON bind.id=sub.binding_id AND bind.item_id=a.item_id
 JOIN work_items w ON w.id=e.work_item_id WHERE t.id=$5 AND t.execution_id=$1 AND t.work_item_id=$2
 AND e.work_item_id=$2 AND t.scope=$6 AND t.agent=$7 AND t.revoked_at IS NULL
 AND sub.binding_id=$9 AND sub.temporal_namespace=$10 AND sub.first_run=$11
 AND (sub.scope='investigate' OR sub.reserved_run=g.run_id)
 `+sourceLiveExecutionSQL+` FOR SHARE OF t,e,w`, r.Execution, r.Item, r.Spec.Tenant, r.Spec.workflow(), r.Token, r.Scope,
		agent, grant.Run, grant.binding, grant.Route.Namespace, grant.FirstRun).Scan(&job.Workflow, &job.WorkflowUID, &job.PodUID)
	if err != nil {
		return sourceAccessError(err)
	}
	if err := checkSourceJobHistory(ctx, tx, r.Spec, job); err != nil {
		return err
	}
	return s.checkSourceDeadline(ctx, tx, r.Token)
}

// Authenticate against the operator policy before any binding lookup.
// An empty ID is permitted only for resolution by work item.
func (s *Store) runSource(ctx context.Context, tx pgx.Tx, r ProposalRun, id string, write, resolve bool) (SourceBinding, error) {
	if err := s.authorizeRun(ctx, tx, r, write); err != nil {
		return SourceBinding{}, err
	}
	var expected string
	if err := tx.QueryRow(ctx, "SELECT id FROM source_bindings WHERE item_id=$1", r.Item).Scan(&expected); err != nil || (!resolve && expected != id) {
		return SourceBinding{}, ErrSourceUnknown
	}
	b, err := lockedSource(ctx, tx, expected)
	if deadlineErr := s.checkSourceDeadline(ctx, tx, r.Token); deadlineErr != nil {
		return SourceBinding{}, deadlineErr
	}
	if err != nil {
		return SourceBinding{}, err
	}
	if b.SourceSpec != r.Spec {
		return SourceBinding{}, ErrSourceForbidden
	}
	if err := checkSourceHistory(ctx, tx, b); err != nil {
		return SourceBinding{}, err
	}
	return b, s.checkSourceDeadline(ctx, tx, r.Token)
}

// PostgreSQL may evaluate WHERE before waiting for a row lock. Sample
// both clocks in a separate statement after all locks have been acquired,
// and once more before releasing content or committing a publication.
// The token is still locked FOR SHARE, so its identity cannot change.
func (s *Store) checkSourceDeadline(ctx context.Context, tx pgx.Tx, token string) error {
	var expires, dbNow time.Time
	if err := tx.QueryRow(ctx, "SELECT expires_at,clock_timestamp() FROM agent_run_tokens WHERE id=$1 AND revoked_at IS NULL", token).Scan(&expires, &dbNow); err != nil {
		return sourceAccessError(err)
	}
	if !dbNow.Before(expires) || !s.now().Before(expires) {
		return ErrSourceForbidden
	}
	return nil
}

func readVersion(ctx context.Context, tx pgx.Tx, id string, v int64) (ProposalVersion, error) {
	var p ProposalVersion
	var raw []byte
	var archived bool
	err := tx.QueryRow(ctx, `SELECT p.binding_id,p.version,p.execution_id,p.digest,p.files,coalesce(d.status,'proposed'),a.binding_id IS NOT NULL
 FROM source_proposals p LEFT JOIN source_dispositions d USING(binding_id,version)
 LEFT JOIN source_archives a USING(binding_id,version)
 WHERE p.binding_id=$1 AND ($2::bigint=0 OR p.version=$2) ORDER BY p.version DESC LIMIT 1`, id, v).Scan(&p.BindingID, &p.Version, &p.Execution, &p.Digest, &raw, &p.Status, &archived)
	if errors.Is(err, pgx.ErrNoRows) && v > 0 {
		return ProposalVersion{}, ErrVersionAbsent
	}
	if err != nil || archived || json.Unmarshal(raw, &p.Files) != nil || !validFiles(p.Files, p.Digest) {
		return ProposalVersion{}, ErrSourceUnknown
	}
	return p, nil
}

// Rollback (including typed absence) and commit can wait on PostgreSQL.
// Capture both deadlines under lock and check locally after the connection
// has been returned. A final database round trip would add another wait.
func (s *Store) withRunRead(ctx context.Context, key string, r ProposalRun, fn func(pgx.Tx) error) error {
	var expires, limit time.Time
	valid := func() bool { return s.now().Before(expires) && time.Now().Before(limit) }
	err := s.withFinalCheck(ctx, key, func(tx pgx.Tx) error {
		started := time.Now()
		var dbNow time.Time
		if err := tx.QueryRow(ctx, "SELECT expires_at,clock_timestamp() FROM agent_run_tokens WHERE id=$1 AND revoked_at IS NULL", r.Token).Scan(&expires, &dbNow); err != nil {
			return sourceAccessError(err)
		}
		limit = started.Add(expires.Sub(dbNow))
		if !valid() {
			return ErrSourceForbidden
		}
		return nil
	}, fn)
	if err == nil || err == ErrVersionAbsent {
		if checkSourcePolicy(ctx) != nil || !valid() {
			return ErrSourceForbidden
		}
	}
	return err
}

func (s *Store) runDeadline(ctx context.Context, r ProposalRun) func(pgx.Tx) error {
	return func(tx pgx.Tx) error { return s.checkSourceDeadline(ctx, tx, r.Token) }
}

func (s *Store) reviewDeadline(expires *time.Time) func(pgx.Tx) error {
	return func(pgx.Tx) error {
		if !expires.IsZero() && !s.now().Before(*expires) {
			return ErrApprovalExpired
		}
		return nil
	}
}

func (s *Store) WriteProposal(ctx context.Context, r ProposalRun, id string, base int64, files map[string][]byte, digest string) (ProposalVersion, error) {
	var out ProposalVersion
	if base < 0 || !validFiles(files, digest) {
		return out, ErrSourceInvalid
	}
	raw, err := json.Marshal(files)
	if err != nil {
		return out, ErrSourceInvalid
	}
	err = s.withFinalCheck(ctx, "publish:"+id, s.runDeadline(ctx, r), func(tx pgx.Tx) error {
		if _, err := s.runSource(ctx, tx, r, id, true, false); err != nil {
			return err
		}
		var head int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(version),0) FROM source_proposals WHERE binding_id=$1`, id).Scan(&head); err != nil {
			return err
		}
		if head != base {
			return ErrSourceConflict
		}
		if head > 0 {
			p, err := readVersion(ctx, tx, id, head)
			if err != nil {
				return err
			}
			if p.Execution != r.Execution {
				return ErrSourceForbidden
			}
			if p.Status == "accepted" {
				return ErrSourceConflict
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO source_proposals(binding_id,version,execution_id,digest,files) VALUES($1,$2,$3,$4,$5)`, id, head+1, r.Execution, digest, raw)
		if err != nil {
			return err
		}
		out, err = readVersion(ctx, tx, id, head+1)
		if err != nil {
			return err
		}
		return s.checkSourceDeadline(ctx, tx, r.Token)
	})
	if err != nil {
		return ProposalVersion{}, sourceError(err)
	}
	return out, nil
}

func (s *Store) ReadProposal(ctx context.Context, r ProposalRun, id string, v int64) (ProposalVersion, error) {
	var out ProposalVersion
	if v < 0 {
		return out, ErrSourceInvalid
	}
	err := s.withRunRead(ctx, "read:"+id, r, func(tx pgx.Tx) error {
		if _, err := s.runSource(ctx, tx, r, id, false, false); err != nil {
			return err
		}
		var err error
		out, err = readVersion(ctx, tx, id, v)
		if deadlineErr := s.checkSourceDeadline(ctx, tx, r.Token); deadlineErr != nil {
			return deadlineErr
		}
		// Implementers cannot distinguish unpublished versions from missing ones.
		if r.Scope == "implement" && (err != nil || out.Status != "accepted") {
			return ErrSourceForbidden
		}
		if err != nil {
			return err
		}
		if out.Execution != r.Execution {
			return ErrSourceForbidden
		}
		return nil
	})
	if err != nil {
		return ProposalVersion{}, sourceError(err)
	}
	return out, nil
}

// SourceTarget is deliberately not a valid public GitOps service/slug.
func SourceTarget(id string, v int64) string { return "source:" + id + ":" + strconv.FormatInt(v, 10) }
func IsSourceTarget(target string) bool      { return strings.HasPrefix(target, "source:") }

// Lock the binding before the execution grant lock, in the same order
// as reviewVersion. A malformed pending grant must never poison history.
func validateSourceGrant(ctx context.Context, tx pgx.Tx, in ActionApprovalInput, replay bool) (SourceSpec, error) {
	parts := strings.Split(in.Target, ":")
	if len(parts) != 3 {
		return SourceSpec{}, ErrSourceForbidden
	}
	b, err := lockedSource(ctx, tx, parts[1])
	if err != nil || b.Item != in.WorkItemID || in.AllowSource == nil {
		return SourceSpec{}, ErrSourceForbidden
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", "source-grants:"+in.ExecutionID); err != nil {
		return SourceSpec{}, ErrSourceUnknown
	}
	if !in.AllowSource(b.SourceSpec) {
		return SourceSpec{}, ErrSourceForbidden
	}
	if err := checkSourceHistory(ctx, tx, b); err != nil {
		return SourceSpec{}, err
	}
	if replay {
		return b.SourceSpec, nil
	}
	p, err := readVersion(ctx, tx, b.ID, 0)
	if err != nil || p.Status != "proposed" || p.Execution != in.ExecutionID ||
		p.Digest != in.ArtifactHash || SourceTarget(b.ID, p.Version) != in.Target {
		return SourceSpec{}, ErrSourceForbidden
	}
	var active bool
	if err := tx.QueryRow(ctx, `SELECT true FROM work_item_executions e JOIN work_items w ON w.id=e.work_item_id
 WHERE e.id=$1 AND w.id=$2 AND w.tenant=$3 AND w.state IN ('active','waiting')
 AND e.phase IN `+openPhasesSQL+` FOR SHARE OF e,w`, in.ExecutionID, b.Item, b.Tenant).Scan(&active); err != nil {
		return SourceSpec{}, sourceAccessError(err)
	}
	return b.SourceSpec, nil
}

type sourceDecision struct {
	Workflow, Target, Reviewer string
	Spec                       SourceSpec
}

// Check the current version, grant, execution and reviewer both when showing
// the MFA page and under the grant lock when its form is submitted.
func (s *Store) reviewVersion(ctx context.Context, tx pgx.Tx, a *ActionApprovalRequest, d sourceDecision) (ProposalVersion, error) {
	var zero ProposalVersion
	parts := strings.Split(d.Target, ":")
	if len(parts) != 3 || !IsSourceTarget(d.Target) || a.Target != d.Target || a.ActionKind != "mctl-agents-approve" || a.State != ApprovalPending {
		return zero, ErrSourceConflict
	}
	b, err := lockedSource(ctx, tx, parts[1])
	if err != nil {
		return zero, err
	}
	if b.SourceSpec != d.Spec || b.Reviewer != d.Reviewer || b.workflow() != d.Workflow || b.Item != a.WorkItemID {
		return zero, ErrSourceForbidden
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", "source-grants:"+a.ExecutionID); err != nil {
		return zero, ErrSourceUnknown
	}
	if err := checkSourceHistory(ctx, tx, b); err != nil {
		return zero, err
	}
	p, err := readVersion(ctx, tx, b.ID, 0)
	if err != nil {
		return zero, err
	}
	if SourceTarget(b.ID, p.Version) != d.Target || p.Digest != a.ArtifactHash || p.Execution != a.ExecutionID || p.Status != "proposed" {
		return zero, ErrSourceConflict
	}
	var newest string
	err = tx.QueryRow(ctx, `SELECT a.id FROM action_approval_requests a JOIN work_item_executions e ON e.id=a.execution_id
 JOIN work_items w ON w.id=e.work_item_id WHERE a.execution_id=$1 AND e.work_item_id=$2 AND e.engine='temporal'
 AND (e.engine_ref=$3 OR left(e.engine_ref,length($3)+1)=$3||'#') AND w.tenant=$4 AND e.phase IN `+openPhasesSQL+`
 AND w.state IN ('active','waiting') AND a.action_kind=$5 ORDER BY a.created_at DESC,a.id LIMIT 1 FOR SHARE OF e,w`, p.Execution, b.Item, d.Workflow, b.Tenant, a.ActionKind).Scan(&newest)
	if err != nil {
		return zero, sourceAccessError(err)
	}
	// getActionApproval sampled the clock before the lock waits above.
	if !s.now().Before(a.ExpiresAt) {
		return zero, ErrApprovalExpired
	}
	if newest != a.ID {
		return zero, ErrSourceConflict
	}
	return p, nil
}

func (s *Store) ProposalForDecision(ctx context.Context, grant, workflow, target, reviewer string, spec SourceSpec) (ProposalVersion, error) {
	var out ProposalVersion
	var expires time.Time
	err := s.withFinalCheck(ctx, "action-approval:"+grant, s.reviewDeadline(&expires), func(tx pgx.Tx) error {
		a, err := s.getActionApproval(ctx, tx, grant, " FOR SHARE")
		if err != nil {
			return err
		}
		expires = a.ExpiresAt
		out, err = s.reviewVersion(ctx, tx, a, sourceDecision{workflow, target, reviewer, spec})
		return err
	})
	if err != nil {
		return ProposalVersion{}, sourceError(err)
	}
	if checkSourcePolicy(ctx) != nil || !s.now().Before(expires) {
		return ProposalVersion{}, ErrSourceForbidden
	}
	return out, nil
}

// DecideSourceProposal is called only from the fresh MFA confirmation path.
func (s *Store) DecideSourceProposal(ctx context.Context, in ActionDecisionInput, workflow, target string, spec SourceSpec) (*ActionApprovalRequest, error) {
	if !IsSourceTarget(target) || in.DecidedByPrincipalID == "" || in.DecidedViaPrincipalID != "" || (in.Decision == DecisionApprove && in.ContextDigest == "") {
		return nil, ErrSourceForbidden
	}
	in.source = &sourceDecision{workflow, target, in.DecidedByPrincipalID, spec}
	return s.DecideActionApproval(ctx, in)
}

func (s *Store) recordDisposition(ctx context.Context, tx pgx.Tx, a *ActionApprovalRequest, in ActionDecisionInput) error {
	if in.source == nil {
		return ErrSourceForbidden
	}
	p, err := s.reviewVersion(ctx, tx, a, *in.source)
	if err != nil {
		return err
	}
	status := "rejected"
	if in.Decision == DecisionApprove {
		status = "accepted"
	}
	_, err = tx.Exec(ctx, `INSERT INTO source_dispositions(binding_id,version,approval_id,status) VALUES($1,$2,$3,$4)`, p.BindingID, p.Version, a.ID, status)
	return sourceError(err)
}

// ResolveSource never infers "unbound" from a missing or inaccessible record.
func (s *Store) ResolveSource(ctx context.Context, r ProposalRun) (SourceBinding, error) {
	var out SourceBinding
	err := s.withRunRead(ctx, "resolve:"+r.Item, r, func(tx pgx.Tx) error {
		var err error
		out, err = s.runSource(ctx, tx, r, "", false, true)
		return err
	})
	if err != nil {
		return SourceBinding{}, sourceError(err)
	}
	return out, nil
}

// SourceIndex supports recovery of a lost create response and checking
// occupation before contacting a provider. A miss here never grants permission
// to route an issue to public GitOps. Only the binding operator may use it.
func (s *Store) SourceIndex(ctx context.Context, spec SourceSpec) (string, bool, error) {
	if !spec.Valid() {
		return "", false, ErrSourceForbidden
	}
	number, err := strconv.ParseInt(issueKey.FindStringSubmatch(spec.IssueURL)[2], 10, 64)
	if err != nil {
		return "", false, ErrSourceForbidden
	}
	return sourceIndex(ctx, s.pool, spec, number)
}

// Consult both the indexes and the sealed identity. Neither a drifted
// index nor an ambiguous match can establish a free slot or a valid ID.
func sourceIndex(ctx context.Context, q sourceQuery, spec SourceSpec, number int64) (string, bool, error) {
	if err := checkPrivateRoute(ctx, q, spec); err != nil {
		return "", false, err
	}
	var id string
	var count int
	err := q.QueryRow(ctx, `SELECT id,count(*) OVER() FROM source_bindings
 WHERE lower(issue_url)=lower($1) OR item_id=$2 OR (issue_repo_id=$3 AND issue_number=$4::bigint)
 OR lower(record->>'issue_url')=lower($1) OR record->>'work_item_id'=$2
 OR (record->>'issue_repo_id'=$3::bigint::text AND split_part(record->>'issue_url','/',7)=$4::bigint::text)
 LIMIT 1`, spec.IssueURL, spec.Item, spec.IssueRepoID, number).Scan(&id, &count)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, verifySourceGrants(ctx, q, SourceBinding{SourceSpec: spec})
	}
	if err != nil || count != 1 {
		return "", false, ErrSourceUnknown
	}
	b, err := sealedSource(ctx, q, id, true)
	if err != nil {
		return "", false, err
	}
	if b.IssueURL != spec.IssueURL || b.Item != spec.Item {
		return "", true, ErrSourceExists
	}
	return id, true, nil
}
