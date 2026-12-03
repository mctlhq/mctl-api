package workitems

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Cloudflare apply grants.
//
// A release.cloudflare_apply approval is the owner's decision that
// cloudflare-apply.yml may be dispatched for one allowlist, and only for the
// portal root with allow_destroy false. Both are constants: a row that names
// any other root or that permits destroy is not this kind of grant, and the
// dispatcher does not read them from the caller either.
//
// The kind lives in the release namespace, so every generic route already
// refuses it. It is created, decided and spent only through the methods
// below. The decision is the same fresh second-factor sign-in a release
// grant records (ReleaseEvidence); the authority basis is its own, so a
// release.grant decision is not this one.
//
// What the row binds, and what the approval page shows, is the exact set of
// tools being enabled and disabled, the reason written onto those entries,
// the sha256 of the allowlist bytes the pull request commits, and that pull
// request. The bytes themselves do not fit a column. The dispatch happens
// only once gitops main's vendored copy hashes to the same sha256: approving
// records the intent, and a mismatch leaves the grant approved.
//
//	execution_id  = base commit of mctl-api main the file was read at
//	target        = canonical JSON of the binding
//	artifact_hash = sha256:<content>
//	args_digest   = CloudflareApplyArgsDigest over all of the above

const (
	// ActionKindCloudflareApply is the grant of one portal allowlist apply.
	ActionKindCloudflareApply = "release.cloudflare_apply"

	// CloudflareApplyPolicyRuleID and CloudflareApplyPolicyVersion are the
	// policy a cloudflare-apply grant is created under (governance.Policies).
	CloudflareApplyPolicyRuleID  = "release.cloudflare_apply.owner"
	CloudflareApplyPolicyVersion = "1"

	// CloudflareApplyAuthorityBasis is the authority the grant is approved
	// under: the owner principal list, a fresh sign-in, a second factor.
	CloudflareApplyAuthorityBasis = "release.cloudflare_apply.owner.fresh_mfa"

	// CloudflareApplyRoot is the only OpenTofu root this grant may name.
	CloudflareApplyRoot = "infrastructure/cloudflare/portal"

	// CloudflareApplyReclaimAfter is how long an in-flight claim blocks a retry.
	CloudflareApplyReclaimAfter = 10 * time.Minute

	cloudflareApplyIdempotencyPrefix = "cloudflare-apply:"
	cloudflareApplyArgsDigestDomain  = "mctl-cloudflare-apply/v1\n"
)

var cloudflareApplyPullRe = regexp.MustCompile(`^https://github\.com/mctlhq/mctl-api/pull/[1-9][0-9]*$`)

// CloudflareApply is one portal allowlist apply. Enable and Disable are
// sorted unique tool names. AllowDestroy is false and Root is
// CloudflareApplyRoot; Validate refuses anything else.
type CloudflareApply struct {
	Root          string
	AllowDestroy  bool
	ContentSHA256 string
	BaseSHA       string
	Enable        []string
	Disable       []string
	Reason        string
	PullRequest   string
}

type cloudflareApplyBody struct {
	AllowDestroy  bool     `json:"allow_destroy"`
	BaseSHA       string   `json:"base_sha"`
	ContentSHA256 string   `json:"content_sha256"`
	Disable       []string `json:"disable"`
	Enable        []string `json:"enable"`
	PullRequest   string   `json:"pull_request"`
	Reason        string   `json:"reason"`
	Root          string   `json:"root"`
}

func (a CloudflareApply) body() cloudflareApplyBody {
	return cloudflareApplyBody{
		AllowDestroy: a.AllowDestroy, BaseSHA: a.BaseSHA, ContentSHA256: a.ContentSHA256,
		Disable: nonNil(a.Disable), Enable: nonNil(a.Enable),
		PullRequest: a.PullRequest, Reason: a.Reason, Root: a.Root,
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Validate refuses a grant that is not the pinned apply of one allowlist.
func (a CloudflareApply) Validate() error {
	switch {
	case a.Root != CloudflareApplyRoot:
		return invalid("cloudflare apply root is fixed at %s", CloudflareApplyRoot)
	case a.AllowDestroy:
		return invalid("cloudflare apply does not permit destroy")
	case !releaseDigestRe.MatchString("sha256:" + a.ContentSHA256):
		return invalid("cloudflare apply content hash is not 64 lower-case hex")
	case !releaseCommitRe.MatchString(a.BaseSHA):
		return invalid("cloudflare apply base commit is not a full lower-case SHA-1")
	case !cloudflareApplyPullRe.MatchString(a.PullRequest):
		return invalid("cloudflare apply pull request is not an mctl-api pull request URL")
	case strings.ContainsAny(a.Reason, "\r\n") || a.Reason == "":
		return invalid("cloudflare apply reason must be one non-empty line")
	}
	if err := sortedTools(a.Enable); err != nil {
		return err
	}
	if err := sortedTools(a.Disable); err != nil {
		return err
	}
	if len(a.Enable)+len(a.Disable) == 0 {
		return invalid("cloudflare apply names no tool")
	}
	off := map[string]struct{}{}
	for _, n := range a.Disable {
		off[n] = struct{}{}
	}
	for _, n := range a.Enable {
		if _, ok := off[n]; ok {
			return invalid("cloudflare apply names %s twice", n)
		}
	}
	return nil
}

func sortedTools(names []string) error {
	for i, n := range names {
		if !toolRefRe.MatchString(n) {
			return invalid("cloudflare apply tool %q is not a tool name", n)
		}
		if i > 0 && names[i-1] >= n {
			return invalid("cloudflare apply tools must be sorted and unique")
		}
	}
	return nil
}

var toolRefRe = regexp.MustCompile(`^mctl_[a-z0-9_]+$`)

// CloudflareApplyTarget is the target column.
func CloudflareApplyTarget(a CloudflareApply) (string, error) {
	if err := a.Validate(); err != nil {
		return "", err
	}
	b, err := marshalCompact(a.body())
	if err != nil {
		return "", err
	}
	if len(b) > MaxApprovalTargetBytes {
		return "", invalid("cloudflare apply does not fit one grant")
	}
	return string(b), nil
}

// CloudflareApplyArgsDigest is sha256 over a fixed encoding of the binding.
func CloudflareApplyArgsDigest(a CloudflareApply) (string, error) {
	if err := a.Validate(); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(cloudflareApplyArgsDigestDomain +
		"root=" + a.Root + "\n" +
		"allow_destroy=false\n" +
		"content_sha256=" + a.ContentSHA256 + "\n" +
		"base_sha=" + a.BaseSHA + "\n" +
		"enable=" + strings.Join(a.Enable, ",") + "\n" +
		"disable=" + strings.Join(a.Disable, ",") + "\n" +
		"reason=" + a.Reason + "\n" +
		"pull_request=" + a.PullRequest + "\n"))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// CloudflareApplyIdempotencyKey is "cloudflare-apply:" + content sha256 + ":"
// + the mctl-api base commit the file was read at (internal/workitems/cloudflare_apply.go).
// Including the base commit makes a later main a new grant, so a pull
// request opened against the old commit is not replayed as if it still
// applied. The cost is a second grant when the same bytes are proposed
// again after main moves. The alternative is the content hash alone, which
// reuses a grant whose base is stale. The store also scopes the key by
// requester. The trade-off is written up on the pull request.
func CloudflareApplyIdempotencyKey(a CloudflareApply) (string, error) {
	if err := a.Validate(); err != nil {
		return "", err
	}
	return cloudflareApplyIdempotencyPrefix + a.ContentSHA256 + ":" + a.BaseSHA, nil
}

// CloudflareApplyIntent is the intent of the grant.
func CloudflareApplyIntent(a CloudflareApply) (ActionIntent, error) {
	target, err := CloudflareApplyTarget(a)
	if err != nil {
		return ActionIntent{}, err
	}
	digest, err := CloudflareApplyArgsDigest(a)
	if err != nil {
		return ActionIntent{}, err
	}
	return ActionIntent{
		ExecutionID:   a.BaseSHA,
		ActionKind:    ActionKindCloudflareApply,
		Target:        target,
		ArgsDigest:    digest,
		PolicyRuleID:  CloudflareApplyPolicyRuleID,
		PolicyVersion: CloudflareApplyPolicyVersion,
		ArtifactHash:  "sha256:" + a.ContentSHA256,
	}, nil
}

// CloudflareApplyOf reads the grant a stored row binds and checks that the
// row reproduces it. A row that fails is not a cloudflare-apply grant.
func CloudflareApplyOf(a *ActionApprovalRequest) (CloudflareApply, error) {
	if a == nil || a.ActionKind != ActionKindCloudflareApply {
		return CloudflareApply{}, invalid("not a %s approval", ActionKindCloudflareApply)
	}
	dec := json.NewDecoder(strings.NewReader(a.Target))
	dec.DisallowUnknownFields()
	var b cloudflareApplyBody
	if err := dec.Decode(&b); err != nil || dec.More() {
		return CloudflareApply{}, invalid("cloudflare apply %s: the target is unreadable", a.ID)
	}
	got := CloudflareApply{
		Root: b.Root, AllowDestroy: b.AllowDestroy, ContentSHA256: b.ContentSHA256, BaseSHA: b.BaseSHA,
		Enable: b.Enable, Disable: b.Disable, Reason: b.Reason, PullRequest: b.PullRequest,
	}
	if got.BaseSHA != a.ExecutionID {
		return CloudflareApply{}, invalid("cloudflare apply %s: the base commit does not match the row", a.ID)
	}
	want, err := CloudflareApplyIntent(got)
	if err != nil {
		return CloudflareApply{}, err
	}
	if a.Target != want.Target || a.ArtifactHash != want.ArtifactHash || a.ArgsDigest != want.ArgsDigest {
		return CloudflareApply{}, invalid("cloudflare apply %s: the row does not reproduce its digests", a.ID)
	}
	return got, nil
}

// CreateCloudflareApplyApproval stores the pending grant, or returns the one
// this requester already holds for the same content and base (created=false).
func (s *Store) CreateCloudflareApplyApproval(ctx context.Context, grant CloudflareApply, in ActionApprovalInput) (*ActionApprovalRequest, bool, error) {
	want, err := CloudflareApplyIntent(grant)
	if err != nil {
		return nil, false, err
	}
	key, err := CloudflareApplyIdempotencyKey(grant)
	if err != nil {
		return nil, false, err
	}
	switch {
	case in.ActionIntent != want:
		return nil, false, invalid("a cloudflare apply approval's intent is derived from its allowlist")
	case in.IdempotencyKey != key:
		return nil, false, invalid("a cloudflare apply approval's idempotency key is derived from its allowlist")
	}
	return s.createActionApproval(ctx, in)
}

// DecideCloudflareApplyApproval decides a pending grant. The row is locked,
// must be a self-consistent cloudflare apply, and must still carry the args
// digest the decider was shown.
func (s *Store) DecideCloudflareApplyApproval(ctx context.Context, in ReleaseDecisionInput) (*ActionApprovalRequest, error) {
	if in.DecidedByPrincipalID == "" {
		return nil, fmt.Errorf("%w: %s", ErrApprovalDeciderUnresolved, in.ID)
	}
	if err := checkText("decided_by", in.DecidedBy, MaxExternalIDBytes, true); err != nil {
		return nil, err
	}
	reason, digest, err := in.Evidence.Encode()
	if err != nil {
		return nil, err
	}
	if len(reason) > MaxApprovalReasonBytes {
		return nil, invalid("cloudflare apply evidence is longer than %d bytes", MaxApprovalReasonBytes)
	}
	to := ApprovalDenied
	if in.Approve {
		to = ApprovalApproved
	}
	var out *ActionApprovalRequest
	err = s.withTx(ctx, "action-approval:"+in.ID, func(tx pgx.Tx) error {
		cur, err := s.getActionApproval(ctx, tx, in.ID, " FOR UPDATE")
		if err != nil {
			return err
		}
		if cur.ActionKind != ActionKindCloudflareApply {
			return fmt.Errorf("%w: %s", ErrApprovalKindNotSpendable, cur.ID)
		}
		if _, err := CloudflareApplyOf(cur); err != nil {
			return err
		}
		if cur.ArgsDigest != in.Evidence.ArgsDigest {
			return fmt.Errorf("%w: %s no longer binds what was shown", ErrApprovalTargetMismatch, cur.ID)
		}
		switch cur.State {
		case ApprovalPending:
		case ApprovalExpired:
			return fmt.Errorf("%w: %s expired at %s", ErrApprovalExpired, cur.ID, cur.ExpiresAt.Format(time.RFC3339))
		default:
			return fmt.Errorf("%w: %s is %s", ErrApprovalAlreadyDecided, cur.ID, cur.State)
		}
		now := s.now()
		out, err = scanActionApproval(tx.QueryRow(ctx, `UPDATE action_approval_requests
			SET state=$2, decided_by=$3, decided_at=$4, reason=$5, decided_by_principal_id=$6,
			    decided_context_digest=$7, authority_basis=$8
			WHERE id=$1 AND state='pending' AND action_kind=$9 RETURNING `+actionApprovalColumns,
			cur.ID, to, in.DecidedBy, now, reason, in.DecidedByPrincipalID, digest, CloudflareApplyAuthorityBasis,
			ActionKindCloudflareApply), now)
		if err != nil {
			return fmt.Errorf("workitems: decide cloudflare apply approval: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CloudflareApplyDecisionOf reads the evidence of a decided grant and checks
// it against the row. A pending row has no decision (nil, nil).
func CloudflareApplyDecisionOf(a *ActionApprovalRequest) (*ReleaseEvidence, error) {
	if _, err := CloudflareApplyOf(a); err != nil {
		return nil, err
	}
	if a.State == ApprovalPending || (a.State == ApprovalExpired && a.DecidedAt == nil) {
		return nil, nil
	}
	if a.AuthorityBasis != CloudflareApplyAuthorityBasis {
		return nil, invalid("cloudflare apply %s was not decided under %s", a.ID, CloudflareApplyAuthorityBasis)
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(a.Reason)))
	dec.DisallowUnknownFields()
	var e ReleaseEvidence
	if err := dec.Decode(&e); err != nil {
		return nil, invalid("cloudflare apply %s: evidence unreadable", a.ID)
	}
	reason, digest, err := e.Encode()
	if err != nil {
		return nil, invalid("cloudflare apply %s: %v", a.ID, err)
	}
	switch {
	case reason != a.Reason:
		return nil, invalid("cloudflare apply %s: evidence is not canonical", a.ID)
	case digest != a.DecidedContextDigest:
		return nil, invalid("cloudflare apply %s: evidence does not reproduce its digest", a.ID)
	case e.ArgsDigest != a.ArgsDigest:
		return nil, invalid("cloudflare apply %s: evidence names another request", a.ID)
	}
	return &e, nil
}

// ClaimCloudflareApplyApproval spends an approved grant for one dispatch:
// one compare-and-set from approved (or a stale in_flight) to in_flight,
// held to the request's own requester and intent hash.
//
// A claim that is never settled is claimable again after
// CloudflareApplyReclaimAfter, so a process that died before GitHub was
// called does not stick the grant. That also covers the narrower case where
// GitHub accepted the dispatch and the settle did not land: the retry
// dispatches again. cloudflare-apply.yml does not refuse a second run, so
// the environment reviewer is what stops the second one from writing.
func (s *Store) ClaimCloudflareApplyApproval(ctx context.Context, id, caller, intentHash string, reclaimAfter time.Duration) (*ActionApprovalRequest, error) {
	if err := checkText("intent_hash", intentHash, MaxApprovalFieldBytes, true); err != nil {
		return nil, err
	}
	if err := checkText("requested_by", caller, MaxExternalIDBytes, true); err != nil {
		return nil, err
	}
	if reclaimAfter <= 0 {
		return nil, invalid("the reclaim bound must be positive")
	}
	now := s.now()
	out, err := scanActionApproval(s.pool.QueryRow(ctx, `UPDATE action_approval_requests
		SET state='in_flight', consumed_at=$4, reserved_at=$4
		WHERE id=$1 AND action_kind=$5 AND requested_by=$2 AND intent_hash=$3
		  AND expires_at > $4 AND (fresh_until IS NULL OR fresh_until > $4)
		  AND (state='approved' OR (state='in_flight' AND reserved_at < $6))
		RETURNING `+actionApprovalColumns, id, caller, intentHash, now, ActionKindCloudflareApply, now.Add(-reclaimAfter)), now)
	if err == nil {
		return out, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("workitems: claim cloudflare apply approval: %w", err)
	}
	cur, err := s.getActionApproval(ctx, s.pool, id, "")
	if err != nil {
		return nil, err
	}
	if cur.RequestedBy != caller {
		return nil, fmt.Errorf("workitems: action approval %s: %w", id, ErrApprovalNotFound)
	}
	if cur.ActionKind != ActionKindCloudflareApply {
		return nil, fmt.Errorf("%w: %s", ErrApprovalKindNotSpendable, id)
	}
	if cur.State == ApprovalInFlight {
		if !cur.ExpiresAt.After(now) {
			return nil, fmt.Errorf("%w: %s", ErrApprovalExpired, id)
		}
		return nil, fmt.Errorf("%w: %s", ErrApprovalInFlight, id)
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
	return nil, fmt.Errorf("%w: %s changed while claiming it", ErrApprovalNotApproved, id)
}

// SettleCloudflareApplyApproval ends the claim: in_flight to executed when
// the dispatch was accepted, or back to approved when it was not.
func (s *Store) SettleCloudflareApplyApproval(ctx context.Context, claim *ActionApprovalRequest, succeeded bool) (*ActionApprovalRequest, error) {
	if claim == nil || claim.ReservedAt == nil || claim.ActionKind != ActionKindCloudflareApply || claim.State != ApprovalInFlight {
		return nil, invalid("a settle needs the in-flight claim it ends")
	}
	now := s.now()
	q := `UPDATE action_approval_requests SET state='approved', consumed_at=NULL, reserved_at=NULL
		WHERE id=$1 AND state='in_flight' AND requested_by=$2 AND action_kind=$3 AND reserved_at=$4
		RETURNING ` + actionApprovalColumns
	args := []any{claim.ID, claim.RequestedBy, ActionKindCloudflareApply, *claim.ReservedAt}
	if succeeded {
		q = `UPDATE action_approval_requests SET state='executed', executed_at=$5
			WHERE id=$1 AND state='in_flight' AND requested_by=$2 AND action_kind=$3 AND reserved_at=$4
			RETURNING ` + actionApprovalColumns
		args = append(args, now)
	}
	out, err := scanActionApproval(s.pool.QueryRow(ctx, q, args...), now)
	if err == nil {
		return out, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("workitems: settle cloudflare apply approval: %w", err)
	}
	cur, err := s.getActionApproval(ctx, s.pool, claim.ID, "")
	if err != nil {
		return nil, err
	}
	if cur.State == ApprovalExecuted {
		return nil, fmt.Errorf("%w: %s", ErrApprovalExecuted, claim.ID)
	}
	return nil, fmt.Errorf("%w: %s is %s, not the claim being settled", ErrApprovalNotConsumed, claim.ID, cur.State)
}
