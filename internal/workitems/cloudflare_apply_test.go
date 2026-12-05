package workitems

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func cfGrant() CloudflareApply {
	return CloudflareApply{
		Root: CloudflareApplyRoot, AllowDestroy: false,
		ContentSHA256: strings.Repeat("ab", 32), BaseSHA: strings.Repeat("c", 40),
		Enable: []string{"mctl_list_tenants"}, Disable: []string{"mctl_whoami"},
		Reason:      "Reads the caller's own tenants and hides the identity probe on the shared portal.",
		PullRequest: "https://github.com/mctlhq/mctl-api/pull/9",
	}
}

func cfInput(s *Store, g CloudflareApply) ActionApprovalInput {
	in, err := CloudflareApplyIntent(g)
	if err != nil {
		panic(err)
	}
	key, err := CloudflareApplyIdempotencyKey(g)
	if err != nil {
		panic(err)
	}
	return ActionApprovalInput{
		ActionIntent: in, RequestedBy: "oidc:cf-apply", RequestedByPrincipalID: "prn_cf",
		IdempotencyKey: key, ExpiresAt: s.now().Add(time.Hour),
		RiskLevel: "high", IntentSource: "cloudflare-apply:" + g.ContentSHA256,
		SideEffect: "write", PolicyDecision: "require_approval", PolicyReasons: []string{CloudflareApplyPolicyRuleID},
	}
}

func cleanCF(t *testing.T, s *Store) {
	t.Helper()
	if _, err := s.pool.Exec(context.Background(),
		`DELETE FROM action_approval_requests WHERE action_kind=$1 AND requested_by=$2`,
		ActionKindCloudflareApply, "oidc:cf-apply"); err != nil {
		t.Fatal(err)
	}
}

func TestCloudflareApplyRefusesGenericPathsAndOtherRoots(t *testing.T) {
	s := newStoreForTest(t)
	cleanCF(t, s)
	t.Cleanup(func() { cleanCF(t, s) })
	ctx := context.Background()
	g := cfGrant()
	in := cfInput(s, g)
	if _, _, err := s.CreateActionApproval(ctx, in); !errors.Is(err, ErrApprovalKindNotCreatable) {
		t.Fatalf("generic create: %v", err)
	}
	bad := g
	bad.AllowDestroy = true
	if _, err := CloudflareApplyIntent(bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("allow_destroy true: %v", err)
	}
	bad = g
	bad.Root = "infrastructure/cloudflare/account"
	if _, err := CloudflareApplyIntent(bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("other root: %v", err)
	}
}

func TestCloudflareApplyClaimDispatchSettle(t *testing.T) {
	s := newStoreForTest(t)
	cleanCF(t, s)
	t.Cleanup(func() { cleanCF(t, s) })
	ctx := context.Background()
	g := cfGrant()
	a, created, err := s.CreateCloudflareApplyApproval(ctx, g, cfInput(s, g))
	if err != nil || !created || a.State != ApprovalPending || a.ActionKind != ActionKindCloudflareApply {
		t.Fatalf("create: created=%v state=%v err=%v", created, a, err)
	}
	got, err := CloudflareApplyOf(a)
	if err != nil || got.PullRequest != g.PullRequest || strings.Join(got.Enable, ",") != "mctl_list_tenants" ||
		strings.Join(got.Disable, ",") != "mctl_whoami" || got.AllowDestroy || got.Root != CloudflareApplyRoot {
		t.Fatalf("Of: %+v %v", got, err)
	}
	if !strings.Contains(a.Target, `"allow_destroy":false`) || !strings.Contains(a.Target, `"mctl_list_tenants"`) {
		t.Fatalf("target does not carry the diff: %s", a.Target)
	}
	again, created, err := s.CreateCloudflareApplyApproval(ctx, g, cfInput(s, g))
	if err != nil || created || again.ID != a.ID {
		t.Fatalf("replay: created=%v id=%s err=%v", created, again.ID, err)
	}

	if _, err := s.DecideReleaseApproval(ctx, ReleaseDecisionInput{
		ID: a.ID, DecidedBy: "oidc:owner", DecidedByPrincipalID: "prn_owner", Approve: true,
		Evidence: cfEvidence(a),
	}); !errors.Is(err, ErrApprovalKindNotSpendable) {
		t.Fatalf("release decide path: %v", err)
	}
	decided, err := s.DecideCloudflareApplyApproval(ctx, ReleaseDecisionInput{
		ID: a.ID, DecidedBy: "oidc:owner", DecidedByPrincipalID: "prn_owner", Approve: true,
		Evidence: cfEvidence(a),
	})
	if err != nil || decided.State != ApprovalApproved {
		t.Fatalf("decide: %v %v", decided, err)
	}
	if ev, err := CloudflareApplyDecisionOf(decided); err != nil || ev == nil || ev.ArgsDigest != a.ArgsDigest {
		t.Fatalf("decision: %+v %v", ev, err)
	}

	claim, err := s.ClaimCloudflareApplyApproval(ctx, a.ID, "oidc:cf-apply", a.IntentHash, CloudflareApplyReclaimAfter)
	if err != nil || claim.State != ApprovalInFlight {
		t.Fatalf("claim: %v %v", claim, err)
	}
	back, err := s.SettleCloudflareApplyApproval(ctx, claim, false)
	if err != nil || back.State != ApprovalApproved {
		t.Fatalf("return to approved: %v %v", back, err)
	}
	claim, err = s.ClaimCloudflareApplyApproval(ctx, a.ID, "oidc:cf-apply", a.IntentHash, CloudflareApplyReclaimAfter)
	if err != nil {
		t.Fatal(err)
	}
	done, err := s.SettleCloudflareApplyApproval(ctx, claim, true)
	if err != nil || done.State != ApprovalExecuted {
		t.Fatalf("executed: %v %v", done, err)
	}
	if _, err := s.ClaimCloudflareApplyApproval(ctx, a.ID, "oidc:cf-apply", a.IntentHash, CloudflareApplyReclaimAfter); !errors.Is(err, ErrApprovalConsumed) {
		t.Fatalf("second spend: %v", err)
	}
}

func cfEvidence(a *ActionApprovalRequest) ReleaseEvidence {
	return ReleaseEvidence{Schema: ReleaseEvidenceSchema, ArgsDigest: a.ArgsDigest,
		Issuer: "https://auth.example", Subject: "owner", ClientID: "release-page", AuthTime: 1_800_000_000, AMR: []string{"mfa"}}
}
