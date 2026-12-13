package workitems

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Action approval requests (mctl-api#366).
//
// An ActionApprovalRequest authorizes ONE concrete, hashed side effect of one
// runtime execution (mctl-agents#197/#198). It is a sibling of the
// work-item approval (#353), not a variant of it: an execution may hold many
// at once, and each is single use.
//
//   - Immutable once created apart from its state transitions:
//     pending -> approved | denied, approved -> consumed, consumed ->
//     executed, and consumed -> in_flight -> executed | consumed for a
//     receipt the MCP gate holds while its call runs. `expired` is never
//     stored: a pending or approved request past expires_at reads as expired
//     (lazy expiry), and a decision or consume on it is refused. A consumed,
//     in-flight or executed request never expires.
//   - intent_hash binds the action: the server computes it from the bound
//     fields (IntentHash) and a client-sent value must match.
//   - Idempotent per (requested_by, idempotency_key): the same key with the
//     same intent is the stored request, a different intent is
//     ErrApprovalIdempotencyConflict.
//   - Consume is one compare-and-set UPDATE, approved -> consumed, guarded by
//     the state, the intent hash and the expiry together, so a receipt can
//     authorize exactly one side effect however many callers race.
//   - The execution mark is a second compare-and-set, consumed -> executed,
//     guarded by the requester, the target and the artifact hash: the
//     single-use record that the side effect a consume authorized was
//     carried out, for exactly the bound target and artifact.
//   - The MCP receipt gate (mctl-api#772) splits that mark in two: a
//     reservation, consumed -> in_flight, under the same guards plus the
//     receipt's age bound (mctl-api#773), before the tool handler runs, so
//     two concurrent calls cannot both pass; then in_flight -> executed when
//     the handler succeeded, or in_flight -> consumed when it failed, so a
//     failed call does not burn the human approval.
//
// Who may create, decide, consume or read is decided by the HTTP layer from
// authentication; the store records the principals it is handed and refuses
// only what it can check itself (a requester deciding its own request).

// ActionApprovalIDPrefix labels action approval ids.
const ActionApprovalIDPrefix = "aar_"

// ActionApprovalSchemaVersion labels every action approval payload.
const ActionApprovalSchemaVersion = "actionapproval/v1"

// intentEncodingVersion opens the canonical intent encoding, so a future
// encoding can never hash equal to this one.
const intentEncodingVersion = "mctl-action-intent/v1"

// Action approval states. ApprovalExpired is read-only: derived, never stored.
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalDenied   = "denied"
	ApprovalConsumed = "consumed"
	ApprovalExecuted = "executed"
	ApprovalExpired  = "expired"
	// ApprovalInFlight is a consumed request the MCP receipt gate reserved
	// for one call that is still running (mctl-api#772).
	ApprovalInFlight = "in_flight"
)

// Decisions accepted by DecideActionApproval.
const (
	DecisionApprove = "approve"
	DecisionDeny    = "deny"
)

// Bounds.
const (
	MaxApprovalFieldBytes  = 512
	MaxApprovalTargetBytes = 2048
	MaxApprovalReasonBytes = 1024
	// MaxApprovalTTL caps how far ahead a request may expire.
	MaxApprovalTTL = 7 * 24 * time.Hour
	// MaxApprovalList bounds one listing.
	MaxApprovalList     = 500
	defaultApprovalList = 100
)

var (
	// ErrApprovalNotFound: no such action approval request.
	ErrApprovalNotFound = errors.New("action approval request not found")
	// ErrApprovalIdempotencyConflict: the key already names a request with a
	// different intent.
	ErrApprovalIdempotencyConflict = errors.New("idempotency key already names a request with a different intent")
	// ErrApprovalIntentHash: a client-sent intent_hash is not the hash of
	// the fields it came with.
	ErrApprovalIntentHash = errors.New("intent_hash does not match the request fields")
	// ErrApprovalAlreadyDecided: a decision on a request that is no longer
	// pending.
	ErrApprovalAlreadyDecided = errors.New("action approval request is already decided")
	// ErrApprovalSelfDecision: the requester tried to decide its own request.
	ErrApprovalSelfDecision = errors.New("the requester cannot decide its own action approval request")
	// ErrApprovalDeciderUnresolved: the request records its requester's
	// principal but the decider's could not be resolved, so the two cannot
	// be told apart. An unknown decider is never treated as a different one.
	ErrApprovalDeciderUnresolved = errors.New("the decider's principal could not be resolved, so it cannot be told apart from the requester")
	// Consume refusals, one per reason.
	ErrApprovalNotApproved    = errors.New("action approval request is not approved")
	ErrApprovalDenied         = errors.New("action approval request was denied")
	ErrApprovalExpired        = errors.New("action approval request has expired")
	ErrApprovalIntentMismatch = errors.New("presented intent_hash does not match the approved intent")
	ErrApprovalConsumed       = errors.New("action approval request was already consumed")
	// ErrApprovalStale: the decision is older than its freshness bound
	// (fresh_until), though the request itself has not expired (mctl-api#700).
	ErrApprovalStale = errors.New("action approval decision is stale")
	// Execution mark refusals, one per reason.
	ErrApprovalNotConsumed    = errors.New("action approval request is not consumed")
	ErrApprovalExecuted       = errors.New("action approval request was already marked executed")
	ErrApprovalTargetMismatch = errors.New("presented target or artifact_hash does not match the approved request")
	// ErrApprovalInFlight: the request is reserved for a call still running.
	ErrApprovalInFlight = errors.New("action approval request is reserved for a call in flight")
	// ErrApprovalReceiptStale: a consumed request is older than the receipt
	// age bound, or past its decision's fresh_until (mctl-api#773).
	ErrApprovalReceiptStale = errors.New("consumed action approval is too old to authorize a call")
)

const actionApprovalSchema = `
CREATE TABLE IF NOT EXISTS action_approval_requests (
    id              TEXT PRIMARY KEY,
    execution_id    TEXT NOT NULL,
    action_kind     TEXT NOT NULL,
    target          TEXT NOT NULL,
    args_digest     TEXT NOT NULL,
    policy_rule_id  TEXT NOT NULL,
    policy_version  TEXT NOT NULL,
    artifact_hash   TEXT NOT NULL DEFAULT '',
    work_item_id    TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT NOT NULL,
    requested_by    TEXT NOT NULL,
    intent_hash     TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'consumed', 'executed')),
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL,
    decided_by      TEXT NOT NULL DEFAULT '',
    decided_at      TIMESTAMPTZ,
    reason          TEXT NOT NULL DEFAULT '',
    consumed_at     TIMESTAMPTZ,
    schema_version  TEXT NOT NULL,
    UNIQUE (requested_by, idempotency_key)
);
CREATE INDEX IF NOT EXISTS action_approval_requests_execution
    ON action_approval_requests (execution_id, created_at DESC);
CREATE INDEX IF NOT EXISTS action_approval_requests_state
    ON action_approval_requests (state, created_at DESC);
-- NewestSpentActionApproval runs on every grant-pinned token exchange and
-- filters by kind, target and requester. The state index matches every
-- executed row, and those only grow, so without this the lookup scans all
-- spent grants. Partial on consumed_at, the same predicate the query uses.
CREATE INDEX IF NOT EXISTS action_approval_requests_spent
    ON action_approval_requests (action_kind, target, requested_by, consumed_at DESC, id DESC)
    WHERE consumed_at IS NOT NULL;
-- Canonical principal ids (mctl-api#373), dual-written next to the strings.
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS requested_by_principal_id TEXT NOT NULL DEFAULT '';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS via_principal_id TEXT NOT NULL DEFAULT '';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS decided_by_principal_id TEXT NOT NULL DEFAULT '';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS decided_via_principal_id TEXT NOT NULL DEFAULT '';
-- The requester as actor and subject (mctl-api#376 D2): who authenticated,
-- and on whose behalf when the request was delegated.
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS actor_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS actor_name TEXT NOT NULL DEFAULT '';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS subject_principal_id TEXT NOT NULL DEFAULT '';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS subject_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS agent_run_id TEXT NOT NULL DEFAULT '';
-- Decision context, captured authority and freshness (mctl-api#700).
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS risk_level TEXT NOT NULL DEFAULT '';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS side_effect TEXT NOT NULL DEFAULT '';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS intent_source TEXT NOT NULL DEFAULT '';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS policy_decision TEXT NOT NULL DEFAULT '';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS policy_reasons TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS decided_context_digest TEXT NOT NULL DEFAULT '';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS authority_basis TEXT NOT NULL DEFAULT '';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS authz_mode TEXT NOT NULL DEFAULT '';
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS fresh_until TIMESTAMPTZ;
-- Backfill rows written before the decision-context columns existed, so a
-- pending legacy approval is not stuck at approval_context_incomplete. A new
-- row always has an intent_source (it is derived from the execution), so an
-- empty one marks a legacy row; backfilled rows have one, which makes this
-- idempotent and leaves new, deliberately incomplete requests alone.
UPDATE action_approval_requests SET
    side_effect = CASE WHEN side_effect = '' THEN 'write' ELSE side_effect END,
    policy_decision = CASE WHEN policy_decision = '' THEN 'require_approval' ELSE policy_decision END,
    policy_reasons = CASE WHEN cardinality(policy_reasons) = 0
        THEN ARRAY['legacy.pre-governance'] ELSE policy_reasons END,
    intent_source = CASE
        WHEN intent_source <> '' THEN intent_source
        WHEN work_item_id <> '' THEN 'work_item:' || work_item_id
        ELSE 'execution:' || execution_id END
WHERE intent_source = '' AND decided_context_digest = '' AND state IN ('pending', 'approved');
-- Single-use execution mark: consumed -> executed. A table created before
-- the state existed carries the narrower state CHECK under the same name;
-- it is replaced in one ALTER (drop and add under one lock), and only while
-- it does not admit 'executed' yet, so a restart is a no-op.
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS executed_at TIMESTAMPTZ;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid = 'action_approval_requests'::regclass
                     AND conname = 'action_approval_requests_state_check'
                     AND pg_get_constraintdef(oid) LIKE '%''executed''%') THEN
        ALTER TABLE action_approval_requests
            DROP CONSTRAINT IF EXISTS action_approval_requests_state_check,
            ADD CONSTRAINT action_approval_requests_state_check
                CHECK (state IN ('pending', 'approved', 'denied', 'consumed', 'executed'));
    END IF;
END $$;
-- Receipt reservation: consumed -> in_flight -> executed | consumed
-- (mctl-api#772). Same replace-once pattern as above, keyed on 'in_flight'.
ALTER TABLE action_approval_requests ADD COLUMN IF NOT EXISTS reserved_at TIMESTAMPTZ;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid = 'action_approval_requests'::regclass
                     AND conname = 'action_approval_requests_state_check'
                     AND pg_get_constraintdef(oid) LIKE '%''in_flight''%') THEN
        ALTER TABLE action_approval_requests
            DROP CONSTRAINT IF EXISTS action_approval_requests_state_check,
            ADD CONSTRAINT action_approval_requests_state_check
                CHECK (state IN ('pending', 'approved', 'denied', 'consumed', 'in_flight', 'executed'));
    END IF;
END $$;
`

const actionApprovalColumns = `id, execution_id, action_kind, target, args_digest, policy_rule_id,
	policy_version, artifact_hash, work_item_id, idempotency_key, requested_by, intent_hash, state,
	expires_at, created_at, decided_by, decided_at, reason, consumed_at, schema_version,
	requested_by_principal_id, via_principal_id, decided_by_principal_id, decided_via_principal_id,
	actor_kind, actor_name, subject_principal_id, subject_kind, agent_run_id,
		risk_level, side_effect, intent_source, policy_decision, policy_reasons,
		decided_context_digest, authority_basis, authz_mode, fresh_until, executed_at, reserved_at`

// ActionApprovalRequest is one durable approval of one hashed side effect.
// State is the effective state: `expired` for a pending or approved request
// past ExpiresAt.
type ActionApprovalRequest struct {
	ID             string     `json:"id"`
	ExecutionID    string     `json:"execution_id"`
	ActionKind     string     `json:"action_kind"`
	Target         string     `json:"target"`
	ArgsDigest     string     `json:"args_digest"`
	PolicyRuleID   string     `json:"policy_rule_id"`
	PolicyVersion  string     `json:"policy_version"`
	ArtifactHash   string     `json:"artifact_hash,omitempty"`
	WorkItemID     string     `json:"work_item_id,omitempty"`
	IdempotencyKey string     `json:"idempotency_key"`
	RequestedBy    string     `json:"requested_by"`
	IntentHash     string     `json:"intent_hash"`
	State          string     `json:"state"`
	ExpiresAt      time.Time  `json:"expires_at"`
	CreatedAt      time.Time  `json:"created_at"`
	DecidedBy      string     `json:"decided_by,omitempty"`
	DecidedAt      *time.Time `json:"decided_at,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	ConsumedAt     *time.Time `json:"consumed_at,omitempty"`
	// ExecutedAt is when the consumed request was marked executed.
	ExecutedAt *time.Time `json:"executed_at,omitempty"`
	// ReservedAt is when the MCP receipt gate last reserved the consumed
	// request for a call (mctl-api#772).
	ReservedAt    *time.Time `json:"reserved_at,omitempty"`
	SchemaVersion string     `json:"schema_version"`

	// Canonical principal ids, dual-written since mctl-api#373 and served
	// since #376 D1. Empty for a row written before they existed, or for a
	// caller whose principal could not be resolved.
	RequestedByPrincipalID string `json:"requested_by_principal_id,omitempty"`
	ViaPrincipalID         string `json:"via_principal_id,omitempty"`
	DecidedByPrincipalID   string `json:"decided_by_principal_id,omitempty"`
	DecidedViaPrincipalID  string `json:"decided_via_principal_id,omitempty"`

	// The requester as actor and subject (#376 D2), taken from the
	// authenticated caller at create, never from a body. The actor is who
	// authenticated (an agent run, a service, a human); the subject is the
	// human a delegated request acts for, and empty when the actor acted
	// for itself. The decider is recorded by DecidedBy and its principal
	// ids above.
	ActorKind          string `json:"actor_kind,omitempty"`
	ActorName          string `json:"actor_name,omitempty"`
	SubjectPrincipalID string `json:"subject_principal_id,omitempty"`
	SubjectKind        string `json:"subject_kind,omitempty"`
	AgentRunID         string `json:"agent_run_id,omitempty"`

	// The decision context a reviewer is shown (mctl-api#700): references,
	// enums and reason codes only, never args or free text.
	RiskLevel      string   `json:"risk_level,omitempty"`
	SideEffect     string   `json:"side_effect,omitempty"`
	IntentSource   string   `json:"intent_source,omitempty"`
	PolicyDecision string   `json:"policy_decision,omitempty"`
	PolicyReasons  []string `json:"policy_reasons,omitempty"`

	// Captured when a human approved: the digest of the context they were
	// shown, the authority they decided under, and how long the decision
	// stays spendable (never past ExpiresAt). Evidence, not authorization:
	// the authority is re-checked when the approval is spent.
	DecidedContextDigest string     `json:"decided_context_digest,omitempty"`
	AuthorityBasis       string     `json:"authority_basis,omitempty"`
	AuthzMode            string     `json:"authz_mode,omitempty"`
	FreshUntil           *time.Time `json:"fresh_until,omitempty"`
}

// ActionIntent is what an approval binds: the fields intent_hash covers.
type ActionIntent struct {
	ExecutionID   string
	ActionKind    string
	Target        string
	ArgsDigest    string
	PolicyRuleID  string
	PolicyVersion string
	ArtifactHash  string
	WorkItemID    string
}

// IntentHash is sha256 over the canonical encoding of the intent:
//
//	mctl-action-intent/v1\n
//	<field>:<byte length>:<value>\n   (once per field, in this order)
//
// execution_id, action_kind, target, args_digest, policy_rule_id,
// policy_version, artifact_hash, work_item_id; an absent optional field is
// the empty string. The length prefix makes the encoding unambiguous for any
// bytes, and no JSON escaping is involved, so any client reproduces it. The
// result is "sha256:<hex>".
func IntentHash(in ActionIntent) string {
	var b strings.Builder
	b.WriteString(intentEncodingVersion)
	b.WriteByte('\n')
	for _, f := range [][2]string{
		{"execution_id", in.ExecutionID},
		{"action_kind", in.ActionKind},
		{"target", in.Target},
		{"args_digest", in.ArgsDigest},
		{"policy_rule_id", in.PolicyRuleID},
		{"policy_version", in.PolicyVersion},
		{"artifact_hash", in.ArtifactHash},
		{"work_item_id", in.WorkItemID},
	} {
		b.WriteString(f[0])
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(len(f[1])))
		b.WriteByte(':')
		b.WriteString(f[1])
		b.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ActionApprovalInput creates a request.
type ActionApprovalInput struct {
	ActionIntent
	// Operator policy is supplied only by the server. Check it under the binding lock.
	AllowSource         func(SourceSpec) bool `json:"-"`
	RequireSourceSchema bool                  `json:"-"`
	// RequestedBy is the authenticated principal; never from a body.
	RequestedBy string
	// RequestedByPrincipalID and ViaPrincipalID are recorded only
	// (mctl-api#373 phase 1); see Mutation.
	RequestedByPrincipalID string
	ViaPrincipalID         string
	// Actor and subject of the requester (#376 D2); see
	// ActionApprovalRequest. Set by the HTTP layer from the authenticated
	// caller only.
	ActorKind          string
	ActorName          string
	SubjectPrincipalID string
	SubjectKind        string
	AgentRunID         string
	IdempotencyKey     string
	ExpiresAt          time.Time
	// IntentHash, when set, must equal IntentHash(ActionIntent).
	IntentHash string

	// Decision context (mctl-api#700); see ActionApprovalRequest.
	RiskLevel      string
	SideEffect     string
	IntentSource   string
	PolicyDecision string
	PolicyReasons  []string
}

// Decision context bounds and vocabularies.
const (
	MaxPolicyReasons     = 8
	MaxPolicyReasonBytes = 128
)

var policyReasonRE = regexp.MustCompile(`^[a-z0-9._:-]+$`)

// ValidRiskLevel and ValidSideEffect are the closed vocabularies of the
// decision context.
func ValidRiskLevel(v string) bool {
	return v == "low" || v == "medium" || v == "high"
}

func ValidSideEffect(v string) bool {
	switch v {
	case "none", "read", "write", "destructive", "external":
		return true
	}
	return false
}

func (in ActionApprovalInput) validateContext() error {
	if in.RiskLevel != "" && !ValidRiskLevel(in.RiskLevel) {
		return invalid("risk_level must be low, medium or high")
	}
	if in.SideEffect != "" && !ValidSideEffect(in.SideEffect) {
		return invalid("side_effect must be none, read, write, destructive or external")
	}
	for _, f := range [][2]string{{"intent_source", in.IntentSource}, {"policy_decision", in.PolicyDecision}} {
		if err := checkText(f[0], f[1], MaxApprovalFieldBytes, false); err != nil {
			return err
		}
		if err := scanSecrets(f[0], f[1]); err != nil {
			return err
		}
	}
	if len(in.PolicyReasons) > MaxPolicyReasons {
		return invalid("policy_reasons must have at most %d entries", MaxPolicyReasons)
	}
	for _, r := range in.PolicyReasons {
		if len(r) > MaxPolicyReasonBytes || !policyReasonRE.MatchString(r) {
			return invalid("policy_reasons entries must be 1-%d bytes of [a-z0-9._:-]", MaxPolicyReasonBytes)
		}
	}
	return nil
}

// ValidateStructure is the structural and secret validation of a create
// request, exported so the handler can run it before governance completeness
// (mctl-api#721): a malformed request is a 400 before it can be a 422.
func (in ActionApprovalInput) ValidateStructure() error { return in.validate() }

// ValidateDecisionInput is the structural validation of a decision (decision
// value, reason), exported for the same precedence reason.
func ValidateDecisionInput(decision, reason string) error {
	if err := checkText("reason", reason, MaxApprovalReasonBytes, false); err != nil {
		return err
	}
	if err := scanSecrets("reason", reason); err != nil {
		return err
	}
	if decision != DecisionApprove && decision != DecisionDeny {
		return invalid("decision must be %q or %q", DecisionApprove, DecisionDeny)
	}
	return nil
}

func (in ActionApprovalInput) validate() error {
	for _, f := range []struct {
		name, value string
		max         int
		required    bool
	}{
		{"requested_by", in.RequestedBy, MaxExternalIDBytes, true},
		{"execution_id", in.ExecutionID, MaxExternalIDBytes, true},
		{"action_kind", in.ActionKind, MaxApprovalFieldBytes, true},
		{"target", in.Target, MaxApprovalTargetBytes, true},
		{"args_digest", in.ArgsDigest, MaxApprovalFieldBytes, true},
		{"policy_rule_id", in.PolicyRuleID, MaxApprovalFieldBytes, true},
		{"policy_version", in.PolicyVersion, MaxApprovalFieldBytes, true},
		{"artifact_hash", in.ArtifactHash, MaxApprovalFieldBytes, false},
		{"work_item_id", in.WorkItemID, MaxExternalIDBytes, false},
		{"idempotency_key", in.IdempotencyKey, MaxKeyBytes, true},
	} {
		if err := checkText(f.name, f.value, f.max, f.required); err != nil {
			return err
		}
		// Every field is persisted and read back, and target is pinned
		// into intent_hash: none may carry a credential.
		if err := scanSecrets(f.name, f.value); err != nil {
			return err
		}
	}
	if in.WorkItemID != "" && !strings.HasPrefix(in.WorkItemID, WorkItemIDPrefix) {
		return invalid("work_item_id must be a %s id", WorkItemIDPrefix)
	}
	if err := in.validateContext(); err != nil {
		return err
	}
	if in.ExpiresAt.IsZero() {
		return invalid("expires_at is required")
	}
	if in.IntentHash != "" && in.IntentHash != IntentHash(in.ActionIntent) {
		return fmt.Errorf("%w: sent %q, computed %s", ErrApprovalIntentHash, in.IntentHash, IntentHash(in.ActionIntent))
	}
	return nil
}

// effectiveState applies lazy expiry. Only a request that was never spent
// expires: consumed and executed are final records.
func effectiveState(stored string, expiresAt, now time.Time) string {
	if (stored == ApprovalPending || stored == ApprovalApproved) && !expiresAt.After(now) {
		return ApprovalExpired
	}
	return stored
}

func scanActionApproval(row pgx.Row, now time.Time) (*ActionApprovalRequest, error) {
	var a ActionApprovalRequest
	if err := row.Scan(&a.ID, &a.ExecutionID, &a.ActionKind, &a.Target, &a.ArgsDigest, &a.PolicyRuleID,
		&a.PolicyVersion, &a.ArtifactHash, &a.WorkItemID, &a.IdempotencyKey, &a.RequestedBy, &a.IntentHash,
		&a.State, &a.ExpiresAt, &a.CreatedAt, &a.DecidedBy, &a.DecidedAt, &a.Reason, &a.ConsumedAt,
		&a.SchemaVersion, &a.RequestedByPrincipalID, &a.ViaPrincipalID, &a.DecidedByPrincipalID,
		&a.DecidedViaPrincipalID, &a.ActorKind, &a.ActorName, &a.SubjectPrincipalID, &a.SubjectKind,
		&a.AgentRunID, &a.RiskLevel, &a.SideEffect, &a.IntentSource, &a.PolicyDecision, &a.PolicyReasons,
		&a.DecidedContextDigest, &a.AuthorityBasis, &a.AuthzMode, &a.FreshUntil, &a.ExecutedAt, &a.ReservedAt); err != nil {
		return nil, err
	}
	if len(a.PolicyReasons) == 0 {
		a.PolicyReasons = nil
	}
	if a.FreshUntil != nil {
		t := a.FreshUntil.UTC()
		a.FreshUntil = &t
	}
	a.ExpiresAt = a.ExpiresAt.UTC()
	a.CreatedAt = a.CreatedAt.UTC()
	if a.DecidedAt != nil {
		t := a.DecidedAt.UTC()
		a.DecidedAt = &t
	}
	if a.ConsumedAt != nil {
		t := a.ConsumedAt.UTC()
		a.ConsumedAt = &t
	}
	if a.ExecutedAt != nil {
		t := a.ExecutedAt.UTC()
		a.ExecutedAt = &t
	}
	if a.ReservedAt != nil {
		t := a.ReservedAt.UTC()
		a.ReservedAt = &t
	}
	a.State = effectiveState(a.State, a.ExpiresAt, now)
	return &a, nil
}

func (s *Store) getActionApproval(ctx context.Context, q querier, id, lock string) (*ActionApprovalRequest, error) {
	a, err := scanActionApproval(q.QueryRow(ctx, `SELECT `+actionApprovalColumns+`
		FROM action_approval_requests WHERE id=$1`+lock, id), s.now())
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("workitems: action approval %s: %w", id, ErrApprovalNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("workitems: get action approval: %w", err)
	}
	return a, nil
}

// CreateActionApproval stores a new pending request, or returns the one this
// requester's idempotency key already names with the same intent
// (created=false).
func (s *Store) CreateActionApproval(ctx context.Context, in ActionApprovalInput) (*ActionApprovalRequest, bool, error) {
	// A Glovo approval has its own creator (CreateGlovoApprovalTx): the owner,
	// the binding and the order are part of it (mctl-api#989). A deploy
	// approval has its own too (CreateDeployApproval): its intent is the
	// stored plan's (mctl-api#1026).
	if isDedicatedKind(in.ActionKind) {
		return nil, false, fmt.Errorf("%w: %q", ErrApprovalKindNotCreatable, in.ActionKind)
	}
	return s.createActionApproval(ctx, in)
}

func (s *Store) createActionApproval(ctx context.Context, in ActionApprovalInput) (*ActionApprovalRequest, bool, error) {
	if err := in.validate(); err != nil {
		return nil, false, err
	}
	hash := IntentHash(in.ActionIntent)
	var out *ActionApprovalRequest
	created := false
	// One lock per (requester, key): the lookup and the insert are one
	// decision; the UNIQUE constraint is the backstop.
	err := s.withTx(ctx, fmt.Sprintf("action-approval-create:%d:%s:%s", len(in.RequestedBy), in.RequestedBy, in.IdempotencyKey), func(tx pgx.Tx) error {
		if in.ActionKind == "mctl-agents-approve" && !IsSourceTarget(in.Target) {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('source-admission'))"); err != nil {
				return ErrSourceUnknown
			}
			if err := checkPublicApproval(ctx, tx, in.WorkItemID, in.ExecutionID, "", in.RequireSourceSchema || s.requireSourceSchema); err != nil {
				return err
			}
		}
		now := s.now()
		reasons := in.PolicyReasons
		if reasons == nil {
			reasons = []string{}
		}
		existing, err := scanActionApproval(tx.QueryRow(ctx, `SELECT `+actionApprovalColumns+`
			FROM action_approval_requests WHERE requested_by=$1 AND idempotency_key=$2`,
			in.RequestedBy, in.IdempotencyKey), now)
		switch {
		case err == nil:
			if existing.IntentHash != hash {
				return fmt.Errorf("%w: key %q names %s with intent %s, not %s",
					ErrApprovalIdempotencyConflict, in.IdempotencyKey, existing.ID, existing.IntentHash, hash)
			}
			if IsSourceTarget(in.Target) {
				spec, err := validateSourceGrant(ctx, tx, in, true)
				if err != nil {
					return err
				}
				if !in.AllowSource(spec) {
					return ErrSourceForbidden
				}
			}
			out = existing
			return nil
		case !errors.Is(err, pgx.ErrNoRows):
			return fmt.Errorf("workitems: find action approval: %w", err)
		}
		// The expiry window is checked for a new request only: a retry of
		// one already stored is answered with it, expired or not.
		if !in.ExpiresAt.After(now) {
			return invalid("expires_at must be in the future")
		}
		if in.ExpiresAt.Sub(now) > MaxApprovalTTL {
			return invalid("expires_at must be at most %s ahead", MaxApprovalTTL)
		}
		if in.WorkItemID != "" {
			if _, err := getItem(ctx, tx, in.WorkItemID); errors.Is(err, ErrNotFound) {
				return invalid("work_item_id names no work item")
			} else if err != nil {
				return err
			}
		}
		if IsSourceTarget(in.Target) && in.ActionKind != "mctl-agents-approve" {
			return ErrSourceForbidden
		}
		var grantSource SourceSpec
		// A newer grant cannot slip between a private head check and its disposition.
		if in.ActionKind == "mctl-agents-approve" {
			if IsSourceTarget(in.Target) {
				if grantSource, err = validateSourceGrant(ctx, tx, in, false); err != nil {
					return err
				}
				// Order grants at the serialized insertion point. Do not allow
				// clock skew or PostgreSQL timestamp precision to invert the order.
				var last *time.Time
				if err := tx.QueryRow(ctx, "SELECT max(created_at) FROM action_approval_requests WHERE execution_id=$1 AND action_kind=$2", in.ExecutionID, in.ActionKind).Scan(&last); err != nil {
					return ErrSourceUnknown
				}
				now = s.now().Truncate(time.Microsecond)
				if !in.ExpiresAt.Truncate(time.Microsecond).After(now) {
					return ErrApprovalExpired
				}
				if last != nil && !now.After(*last) {
					return ErrSourceConflict
				}
			} else if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", "source-grants:"+in.ExecutionID); err != nil {
				return ErrSourceUnknown
			}
		}
		out, err = scanActionApproval(tx.QueryRow(ctx, `INSERT INTO action_approval_requests (
				id, execution_id, action_kind, target, args_digest, policy_rule_id, policy_version,
				artifact_hash, work_item_id, idempotency_key, requested_by, intent_hash, state,
				expires_at, created_at, schema_version, requested_by_principal_id, via_principal_id,
				actor_kind, actor_name, subject_principal_id, subject_kind, agent_run_id,
				risk_level, side_effect, intent_source, policy_decision, policy_reasons)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,
				$24,$25,$26,$27,$28)
			RETURNING `+actionApprovalColumns,
			ActionApprovalIDPrefix+strings.ReplaceAll(uuid.NewString(), "-", ""), in.ExecutionID, in.ActionKind,
			in.Target, in.ArgsDigest, in.PolicyRuleID, in.PolicyVersion, in.ArtifactHash, in.WorkItemID,
			in.IdempotencyKey, in.RequestedBy, hash, ApprovalPending, in.ExpiresAt.UTC(), now,
			ActionApprovalSchemaVersion, in.RequestedByPrincipalID, in.ViaPrincipalID,
			in.ActorKind, in.ActorName, in.SubjectPrincipalID, in.SubjectKind, in.AgentRunID,
			in.RiskLevel, in.SideEffect, in.IntentSource, in.PolicyDecision, reasons), now)
		if err != nil {
			return fmt.Errorf("workitems: insert action approval: %w", err)
		}
		// The execution and INSERT may both wait. Recheck the exact
		// sealed mapping and deadline before allowing this transaction to commit.
		if IsSourceTarget(in.Target) {
			if !in.AllowSource(grantSource) {
				return ErrSourceForbidden
			}
			if !s.now().Before(out.ExpiresAt) {
				return ErrApprovalExpired
			}
		}
		created = true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return out, created, nil
}

// ActionApproval returns one request with its effective state.
func (s *Store) ActionApproval(ctx context.Context, id string) (*ActionApprovalRequest, error) {
	return s.getActionApproval(ctx, s.pool, id, "")
}

// newestSpentActionApprovalSQL is served by action_approval_requests_spent;
// TestNewestSpentActionApprovalUsesItsIndex plans this exact text.
const newestSpentActionApprovalSQL = `SELECT ` + actionApprovalColumns + `
		FROM action_approval_requests
		WHERE action_kind=$1 AND target=$2 AND requested_by=$3
		  AND state IN ('consumed', 'executed') AND consumed_at IS NOT NULL
		ORDER BY consumed_at DESC, id DESC LIMIT 1`

// NewestSpentActionApproval returns the most recently spent request of this
// kind, target and requester: consumed, or already marked executed by an
// earlier attempt on it. ErrApprovalNotFound means the store answered and
// holds none; any other error is a failed read, never an absence.
//
// Newest rather than "the only one": a proposal amended after a decision is
// decided again, so one target can hold several spent requests, and the
// latest decision is the one that stands. An older one is never a fallback.
func (s *Store) NewestSpentActionApproval(ctx context.Context, actionKind, target, requestedBy string) (*ActionApprovalRequest, error) {
	now := s.now()
	a, err := scanActionApproval(s.pool.QueryRow(ctx, newestSpentActionApprovalSQL, actionKind, target, requestedBy), now)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("workitems: spent action approval for %s: %w", target, ErrApprovalNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("workitems: spent action approval for %s: %w", target, err)
	}
	return a, nil
}

// ActionApprovalFilter narrows a listing. RequestedBy, when set, limits it
// to one requester's requests (the HTTP layer's visibility rule).
type ActionApprovalFilter struct {
	State       string
	ExecutionID string
	ActionKind  string
	RequestedBy string
	Limit       int
}

// ValidApprovalState reports whether state is a listable effective state.
func ValidApprovalState(state string) bool {
	switch state {
	case ApprovalPending, ApprovalApproved, ApprovalDenied, ApprovalConsumed, ApprovalInFlight, ApprovalExecuted, ApprovalExpired:
		return true
	}
	return false
}

// ActionApprovals lists requests, newest first, filtered on the effective
// state.
func (s *Store) ActionApprovals(ctx context.Context, f ActionApprovalFilter) ([]ActionApprovalRequest, error) {
	if f.State != "" && !ValidApprovalState(f.State) {
		return nil, invalid("state must be one of pending, approved, denied, consumed, in_flight, executed, expired")
	}
	if f.Limit <= 0 {
		f.Limit = defaultApprovalList
	}
	if f.Limit > MaxApprovalList {
		f.Limit = MaxApprovalList
	}
	now := s.now()
	where := []string{"TRUE"}
	args := []any{}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	// The effective state: pending and approved hold only until expires_at.
	switch f.State {
	case "":
	case ApprovalExpired:
		where = append(where, "state IN ('pending', 'approved') AND expires_at <= "+arg(now))
	case ApprovalPending, ApprovalApproved:
		where = append(where, "state = "+arg(f.State)+" AND expires_at > "+arg(now))
	default:
		where = append(where, "state = "+arg(f.State))
	}
	if f.ExecutionID != "" {
		where = append(where, "execution_id = "+arg(f.ExecutionID))
	}
	if f.ActionKind != "" {
		where = append(where, "action_kind = "+arg(f.ActionKind))
	}
	if f.RequestedBy != "" {
		where = append(where, "requested_by = "+arg(f.RequestedBy))
	}
	// Finish the query first: arg appends to args, and the evaluation order
	// of a call operand against a plain variable operand is unspecified.
	query := `SELECT ` + actionApprovalColumns + ` FROM action_approval_requests
		WHERE ` + strings.Join(where, " AND ") + ` ORDER BY created_at DESC, id LIMIT ` + arg(f.Limit)
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("workitems: list action approvals: %w", err)
	}
	defer rows.Close()
	out := []ActionApprovalRequest{}
	for rows.Next() {
		a, err := scanActionApproval(rows, now)
		if err != nil {
			return nil, fmt.Errorf("workitems: list action approvals: %w", err)
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("workitems: list action approvals: %w", err)
	}
	return out, nil
}

// ActionDecisionInput decides a pending request.
type ActionDecisionInput struct {
	source *sourceDecision
	ID     string
	// DecidedBy is the authenticated human principal; never from a body.
	DecidedBy string
	// DecidedByPrincipalID and DecidedViaPrincipalID (the surface that
	// relayed the decision) are recorded only (mctl-api#373 phase 1); see
	// Mutation.
	DecidedByPrincipalID  string
	DecidedViaPrincipalID string
	Decision              string
	Reason                string

	// Captured on approve (mctl-api#700): the digest of the decision context
	// the reviewer was shown, the authority basis and authz mode the decision
	// was made under, and how long the decision stays spendable. FreshFor <= 0
	// sets no freshness bound beyond expires_at.
	ContextDigest  string
	AuthorityBasis string
	AuthzMode      string
	FreshFor       time.Duration
}

// CheckSelfDecision refuses a decision by the request's own requester. The
// principal string alone is not enough: one human signed in through two
// providers (github:x, oidc:x) has two strings but one prn_ principal. When
// the request records the requester's principal id, the decider's must be
// known and different; an unresolved decider is refused rather than assumed
// to be someone else. Rows written before principal ids were recorded carry
// none, and for those the string comparison is all the evidence there is.
func CheckSelfDecision(cur *ActionApprovalRequest, decidedBy, decidedByPrincipalID string) error {
	if cur.RequestedBy == decidedBy {
		return fmt.Errorf("%w: %s requested %s", ErrApprovalSelfDecision, decidedBy, cur.ID)
	}
	if cur.RequestedByPrincipalID == "" {
		return nil
	}
	if decidedByPrincipalID == "" {
		return fmt.Errorf("%w: %s", ErrApprovalDeciderUnresolved, cur.ID)
	}
	if decidedByPrincipalID == cur.RequestedByPrincipalID {
		return fmt.Errorf("%w: principal %s requested %s", ErrApprovalSelfDecision, decidedByPrincipalID, cur.ID)
	}
	return nil
}

// DecideActionApproval moves a pending request to approved or denied. A
// request that is decided, consumed or expired is refused, and the
// requester can never decide its own request.
func (s *Store) DecideActionApproval(ctx context.Context, in ActionDecisionInput) (*ActionApprovalRequest, error) {
	return s.decideActionApproval(ctx, in, false)
}

// decideActionApproval decides a generic request, or, with deploy, a
// deploy.apply request (DecideDeployApproval) whose requester check is the
// caller's fresh sign-in, not the principal comparison.
func (s *Store) decideActionApproval(ctx context.Context, in ActionDecisionInput, deploy bool) (*ActionApprovalRequest, error) {
	if err := checkText("decided_by", in.DecidedBy, MaxExternalIDBytes, true); err != nil {
		return nil, err
	}
	if err := checkText("reason", in.Reason, MaxApprovalReasonBytes, false); err != nil {
		return nil, err
	}
	if err := scanSecrets("reason", in.Reason); err != nil {
		return nil, err
	}
	var to string
	switch in.Decision {
	case DecisionApprove:
		to = ApprovalApproved
	case DecisionDeny:
		to = ApprovalDenied
	default:
		return nil, invalid("decision must be %q or %q", DecisionApprove, DecisionDeny)
	}
	var out *ActionApprovalRequest
	var expires time.Time
	err := s.withFinalCheck(ctx, "action-approval:"+in.ID, s.reviewDeadline(&expires), func(tx pgx.Tx) error {
		cur, err := s.getActionApproval(ctx, tx, in.ID, " FOR UPDATE")
		if err != nil {
			return err
		}
		switch {
		case deploy && cur.ActionKind != ActionKindDeployApply:
			return fmt.Errorf("%w: %s", ErrApprovalKindNotSpendable, cur.ID)
		case !deploy && isDedicatedKind(cur.ActionKind):
			return fmt.Errorf("%w: %s", ErrApprovalKindNotSpendable, cur.ID)
		case !deploy:
			if err := CheckSelfDecision(cur, in.DecidedBy, in.DecidedByPrincipalID); err != nil {
				return err
			}
		}
		switch cur.State {
		case ApprovalPending:
		case ApprovalExpired:
			return fmt.Errorf("%w: %s expired at %s", ErrApprovalExpired, cur.ID, cur.ExpiresAt.Format(time.RFC3339))
		default:
			return fmt.Errorf("%w: %s is %s", ErrApprovalAlreadyDecided, cur.ID, cur.State)
		}
		if cur.ActionKind == "mctl-agents-approve" && !IsSourceTarget(cur.Target) {
			if err := checkPublicApproval(ctx, tx, cur.WorkItemID, cur.ExecutionID, "", s.requireSourceSchema); err != nil {
				return err
			}
		}
		if in.source != nil || (cur.ActionKind == "mctl-agents-approve" && IsSourceTarget(cur.Target)) {
			expires = cur.ExpiresAt
			if err := s.recordDisposition(ctx, tx, cur, in); err != nil {
				return err
			}
		}
		now := s.now()
		// Use the same instant for the validity test and persisted decision.
		if in.source != nil && now.Before(cur.CreatedAt) {
			return ErrSourceConflict
		}
		if in.source != nil && !now.Before(cur.ExpiresAt) {
			return ErrApprovalExpired
		}
		var freshUntil *time.Time
		if to == ApprovalApproved && in.FreshFor > 0 {
			// LEAST(expires_at, now+FreshFor); the row is locked FOR UPDATE.
			t := now.Add(in.FreshFor)
			if t.After(cur.ExpiresAt) {
				t = cur.ExpiresAt
			}
			freshUntil = &t
		}
		out, err = scanActionApproval(tx.QueryRow(ctx, `UPDATE action_approval_requests
			SET state=$2, decided_by=$3, decided_at=$4, reason=$5,
			    decided_by_principal_id=$6, decided_via_principal_id=$7,
			    decided_context_digest=$8, authority_basis=$9, authz_mode=$10, fresh_until=$11
			WHERE id=$1 AND state='pending' RETURNING `+actionApprovalColumns,
			cur.ID, to, in.DecidedBy, now, in.Reason, in.DecidedByPrincipalID, in.DecidedViaPrincipalID,
			in.ContextDigest, in.AuthorityBasis, in.AuthzMode, freshUntil), now)
		if err != nil {
			return fmt.Errorf("workitems: decide action approval: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ConsumeStateRefusal is the refusal a consume of a in its current state
// gets, or nil when a is approved. A caller that checks more than the store
// does before consuming (the authority revalidation) runs this first, so a
// request that is not approved keeps its state refusal.
func ConsumeStateRefusal(a *ActionApprovalRequest) error {
	switch a.State {
	case ApprovalApproved:
		return nil
	case ApprovalConsumed, ApprovalInFlight, ApprovalExecuted:
		return fmt.Errorf("%w: %s", ErrApprovalConsumed, a.ID)
	case ApprovalDenied:
		return fmt.Errorf("%w: %s", ErrApprovalDenied, a.ID)
	case ApprovalExpired:
		return fmt.Errorf("%w: %s", ErrApprovalExpired, a.ID)
	case ApprovalPending:
		return fmt.Errorf("%w: %s is pending", ErrApprovalNotApproved, a.ID)
	}
	return fmt.Errorf("%w: %s is %s", ErrApprovalNotApproved, a.ID, a.State)
}

// ConsumeActionApproval spends an approved request: one atomic
// compare-and-set from approved to consumed that holds only while the stored
// intent hash equals the presented one and the request has not expired. On
// a refusal the request is read back to name the reason; the refusal itself
// never depends on that read.
func (s *Store) ConsumeActionApproval(ctx context.Context, id, intentHash string) (*ActionApprovalRequest, error) {
	return s.consumeActionApproval(ctx, id, intentHash, false)
}

// consumeActionApproval spends a generic request, or, with deploy, a
// deploy.apply request (ConsumeDeployApproval).
func (s *Store) consumeActionApproval(ctx context.Context, id, intentHash string, deploy bool) (*ActionApprovalRequest, error) {
	kindPredicate := "NOT " + dedicatedKindPredicate
	if deploy {
		kindPredicate = "action_kind = '" + ActionKindDeployApply + "'"
	}
	if err := checkText("intent_hash", intentHash, MaxApprovalFieldBytes, true); err != nil {
		return nil, err
	}
	now := s.now()
	out, err := scanActionApproval(s.pool.QueryRow(ctx, `UPDATE action_approval_requests
		SET state='consumed', consumed_at=$3
		WHERE id=$1 AND state='approved' AND intent_hash=$2 AND expires_at > $3
			  AND (fresh_until IS NULL OR fresh_until > $3) AND `+kindPredicate+`
		RETURNING `+actionApprovalColumns, id, intentHash, now), now)
	if err == nil {
		return out, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("workitems: consume action approval: %w", err)
	}
	cur, err := s.getActionApproval(ctx, s.pool, id, "")
	if err != nil {
		return nil, err
	}
	if (deploy && cur.ActionKind != ActionKindDeployApply) || (!deploy && isDedicatedKind(cur.ActionKind)) {
		return nil, fmt.Errorf("%w: %s", ErrApprovalKindNotSpendable, id)
	}
	if err := ConsumeStateRefusal(cur); err != nil {
		return nil, err
	}
	if cur.IntentHash != intentHash {
		return nil, fmt.Errorf("%w: %s", ErrApprovalIntentMismatch, id)
	}
	if cur.FreshUntil != nil && !cur.FreshUntil.After(now) {
		return nil, fmt.Errorf("%w: %s was decided too long ago (fresh until %s)",
			ErrApprovalStale, id, cur.FreshUntil.Format(time.RFC3339))
	}
	// Approved, matching and unexpired now, but the UPDATE saw otherwise:
	// the clock moved between the two statements. Refuse rather than
	// retry; the caller re-presents.
	return nil, fmt.Errorf("%w: %s changed while consuming", ErrApprovalNotApproved, id)
}

// MarkActionApprovalExecuted records that the side effect a consumed request
// authorized was carried out: one atomic compare-and-set from consumed to
// executed that holds only for the request's own requester, the stored
// target and a non-empty stored artifact hash equal to the presented ones.
// It succeeds once per request however many callers race. On a refusal the
// request is read back to name the reason; the refusal itself never depends
// on that read. A request of another requester reads as not found.
func (s *Store) MarkActionApprovalExecuted(ctx context.Context, id, target, artifactHash, caller string) (*ActionApprovalRequest, error) {
	if err := checkText("target", target, MaxApprovalTargetBytes, true); err != nil {
		return nil, err
	}
	if err := checkText("artifact_hash", artifactHash, MaxApprovalFieldBytes, true); err != nil {
		return nil, err
	}
	if err := checkText("requested_by", caller, MaxExternalIDBytes, true); err != nil {
		return nil, err
	}
	now := s.now()
	out, err := scanActionApproval(s.pool.QueryRow(ctx, `UPDATE action_approval_requests
		SET state='executed', executed_at=$5
		WHERE id=$1 AND state='consumed' AND requested_by=$2 AND target=$3
		  AND artifact_hash=$4 AND artifact_hash <> '' AND NOT `+dedicatedKindPredicate+`
		RETURNING `+actionApprovalColumns, id, caller, target, artifactHash, now), now)
	if err == nil {
		return out, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("workitems: mark action approval executed: %w", err)
	}
	cur, err := s.getActionApproval(ctx, s.pool, id, "")
	if err != nil {
		return nil, err
	}
	if cur.RequestedBy != caller {
		return nil, fmt.Errorf("workitems: action approval %s: %w", id, ErrApprovalNotFound)
	}
	if isDedicatedKind(cur.ActionKind) {
		return nil, fmt.Errorf("%w: %s", ErrApprovalKindNotSpendable, id)
	}
	switch cur.State {
	case ApprovalExecuted:
		return nil, fmt.Errorf("%w: %s", ErrApprovalExecuted, id)
	case ApprovalInFlight:
		return nil, fmt.Errorf("%w: %s", ErrApprovalInFlight, id)
	case ApprovalDenied:
		return nil, fmt.Errorf("%w: %s", ErrApprovalDenied, id)
	case ApprovalConsumed:
	default:
		return nil, fmt.Errorf("%w: %s is %s", ErrApprovalNotConsumed, id, cur.State)
	}
	if cur.Target != target || cur.ArtifactHash == "" || cur.ArtifactHash != artifactHash {
		return nil, fmt.Errorf("%w: %s", ErrApprovalTargetMismatch, id)
	}
	// Consumed and matching now, but the UPDATE saw otherwise: the request
	// was consumed between the two statements. Refuse rather than retry;
	// the caller re-presents.
	return nil, fmt.Errorf("%w: %s changed while marking it executed", ErrApprovalNotConsumed, id)
}

// ReceiptStaleness reports whether a consumed request may still authorize a
// call through the MCP receipt gate (mctl-api#773): nil while it was
// consumed less than maxAge ago and its decision's fresh_until, if any, has
// not passed; ErrApprovalReceiptStale otherwise. A request without a
// consumed_at is stale: the age of a receipt that cannot be dated is
// unknown, not young. maxAge must be positive.
func (s *Store) ReceiptStaleness(a *ActionApprovalRequest, maxAge time.Duration) error {
	return receiptStaleness(a, maxAge, s.now())
}

func receiptStaleness(a *ActionApprovalRequest, maxAge time.Duration, now time.Time) error {
	switch {
	case maxAge <= 0:
		return fmt.Errorf("%w: %s: no receipt age bound configured", ErrApprovalReceiptStale, a.ID)
	case a.ConsumedAt == nil:
		return fmt.Errorf("%w: %s has no consumed_at", ErrApprovalReceiptStale, a.ID)
	case !a.ConsumedAt.After(now.Add(-maxAge)):
		return fmt.Errorf("%w: %s was consumed at %s, more than %s ago",
			ErrApprovalReceiptStale, a.ID, a.ConsumedAt.Format(time.RFC3339), maxAge)
	case a.FreshUntil != nil && !a.FreshUntil.After(now):
		return fmt.Errorf("%w: %s was decided too long ago (fresh until %s)",
			ErrApprovalReceiptStale, a.ID, a.FreshUntil.Format(time.RFC3339))
	}
	return nil
}

// ReserveActionApproval reserves a consumed request for one MCP tool call
// (mctl-api#772): one atomic compare-and-set from consumed to in_flight that
// holds only for the request's own requester, the stored target, a
// non-empty stored artifact hash equal to the presented one, and a receipt
// that ReceiptStaleness would accept at this instant. However many callers
// race, one wins; the others see ErrApprovalInFlight (or ErrApprovalExecuted
// once the winner settled). The winner must settle the reservation with
// SettleActionApproval. On a refusal the request is read back to name the
// reason; the refusal itself never depends on that read. A request of
// another requester reads as not found.
func (s *Store) ReserveActionApproval(ctx context.Context, id, target, artifactHash, caller string, maxAge time.Duration) (*ActionApprovalRequest, error) {
	if err := checkText("target", target, MaxApprovalTargetBytes, true); err != nil {
		return nil, err
	}
	if err := checkText("artifact_hash", artifactHash, MaxApprovalFieldBytes, true); err != nil {
		return nil, err
	}
	if err := checkText("requested_by", caller, MaxExternalIDBytes, true); err != nil {
		return nil, err
	}
	if maxAge <= 0 {
		return nil, invalid("the receipt age bound must be positive")
	}
	now := s.now()
	out, err := scanActionApproval(s.pool.QueryRow(ctx, `UPDATE action_approval_requests
		SET state='in_flight', reserved_at=$5
		WHERE id=$1 AND state='consumed' AND requested_by=$2 AND target=$3
		  AND artifact_hash=$4 AND artifact_hash <> ''
		  AND consumed_at > $6
		  AND (fresh_until IS NULL OR fresh_until > $5) AND NOT `+dedicatedKindPredicate+`
		RETURNING `+actionApprovalColumns, id, caller, target, artifactHash, now, now.Add(-maxAge)), now)
	if err == nil {
		return out, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("workitems: reserve action approval: %w", err)
	}
	cur, err := s.getActionApproval(ctx, s.pool, id, "")
	if err != nil {
		return nil, err
	}
	if cur.RequestedBy != caller {
		return nil, fmt.Errorf("workitems: action approval %s: %w", id, ErrApprovalNotFound)
	}
	if isDedicatedKind(cur.ActionKind) {
		return nil, fmt.Errorf("%w: %s", ErrApprovalKindNotSpendable, id)
	}
	switch cur.State {
	case ApprovalExecuted:
		return nil, fmt.Errorf("%w: %s", ErrApprovalExecuted, id)
	case ApprovalInFlight:
		return nil, fmt.Errorf("%w: %s", ErrApprovalInFlight, id)
	case ApprovalDenied:
		return nil, fmt.Errorf("%w: %s", ErrApprovalDenied, id)
	case ApprovalConsumed:
	default:
		return nil, fmt.Errorf("%w: %s is %s", ErrApprovalNotConsumed, id, cur.State)
	}
	if cur.Target != target || cur.ArtifactHash == "" || cur.ArtifactHash != artifactHash {
		return nil, fmt.Errorf("%w: %s", ErrApprovalTargetMismatch, id)
	}
	if err := receiptStaleness(cur, maxAge, now); err != nil {
		return nil, err
	}
	// Consumed, matching and fresh now, but the UPDATE saw otherwise: the
	// request changed between the two statements. Refuse rather than
	// retry; the caller re-presents.
	return nil, fmt.Errorf("%w: %s changed while reserving it", ErrApprovalNotConsumed, id)
}

// SettleActionApproval ends a reservation ReserveActionApproval made: one
// compare-and-set from in_flight to executed when the call succeeded, or
// back to consumed when it did not, so a failed call leaves the human
// approval usable for a retry (still within the receipt age bound, which
// keeps counting from consumed_at). Only the requester settles. A request
// that is not in flight is ErrApprovalNotConsumed (or ErrApprovalExecuted),
// and is left as it is.
func (s *Store) SettleActionApproval(ctx context.Context, id, caller string, succeeded bool) (*ActionApprovalRequest, error) {
	if err := checkText("requested_by", caller, MaxExternalIDBytes, true); err != nil {
		return nil, err
	}
	now := s.now()
	q, args := `UPDATE action_approval_requests SET state='consumed'
		WHERE id=$1 AND state='in_flight' AND requested_by=$2 AND NOT `+dedicatedKindPredicate+`
		RETURNING `+actionApprovalColumns, []any{id, caller}
	if succeeded {
		q, args = `UPDATE action_approval_requests SET state='executed', executed_at=$3
		WHERE id=$1 AND state='in_flight' AND requested_by=$2 AND NOT `+dedicatedKindPredicate+`
		RETURNING `+actionApprovalColumns, []any{id, caller, now}
	}
	out, err := scanActionApproval(s.pool.QueryRow(ctx, q, args...), now)
	if err == nil {
		return out, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("workitems: settle action approval: %w", err)
	}
	cur, err := s.getActionApproval(ctx, s.pool, id, "")
	if err != nil {
		return nil, err
	}
	if cur.RequestedBy != caller {
		return nil, fmt.Errorf("workitems: action approval %s: %w", id, ErrApprovalNotFound)
	}
	if isDedicatedKind(cur.ActionKind) {
		return nil, fmt.Errorf("%w: %s", ErrApprovalKindNotSpendable, id)
	}
	if cur.State == ApprovalExecuted {
		return nil, fmt.Errorf("%w: %s", ErrApprovalExecuted, id)
	}
	return nil, fmt.Errorf("%w: %s is %s, not in flight", ErrApprovalNotConsumed, id, cur.State)
}
