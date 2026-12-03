package main

import (
	"log/slog"
	"os"
	"time"

	mctlapi "github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/ghtoken"
	mctlmcp "github.com/mctlhq/mctl-api/internal/mcp"
	"github.com/mctlhq/mctl-api/internal/portalallowlist"
)

// Cloudflare-apply grants for a portal allowlist change. Dark unless
// CLOUDFLARE_APPLY_GRANTS_ENABLED=true.
//
// The GitHub credential is the mctl-agents App (id 4450852), minted into
// Vault platform/mctl-api/github-app. The mint in mctl-gitops
// cwft-rotate-github-token.yaml currently limits that token to repository
// mctl-gitops with contents:read and actions:write, so it can dispatch
// cloudflare-apply.yml and cannot open a pull request on mctl-api. A 403,
// or a 404 because mctl-api is outside the token's repository list, is
// github_app_missing_permission. Opening that pull request would need
// contents:write and pull-requests:write on mctlhq/mctl-api. This process
// does not widen the token. The approval page reuses the release approval
// ZITADEL client. Its redirect URI is
// <SELF_URL>/release/cloudflare-apply-approvals/callback; mctl-gitops
// registers that URI. This process only builds it from SELF_URL.
func cloudflareApplyOptions(token ghtoken.Source, haveLedger bool) *mctlapi.CloudflareApplyOptions {
	if os.Getenv("CLOUDFLARE_APPLY_GRANTS_ENABLED") != "true" {
		return nil
	}
	if !haveLedger {
		slog.Error("cloudflare-apply grants disabled: the work-items store is not configured")
		return nil
	}
	if token == nil {
		slog.Error("cloudflare-apply grants disabled: no GitHub credential")
		return nil
	}
	return &mctlapi.CloudflareApplyOptions{
		Git:             &portalallowlist.Client{Token: token},
		ReadOnly:        mctlmcp.ReadOnlyToolNames(),
		VouchedMutating: mctlmcp.VouchedMutatingTools(),
		TTL:             72 * time.Hour,
	}
}
