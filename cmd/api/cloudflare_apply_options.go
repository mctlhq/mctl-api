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

const cloudflareApplyPRTokenFileEnv = "CLOUDFLARE_APPLY_PR_TOKEN_FILE" //nolint:gosec // G101: the name of an environment variable, not a credential

// Cloudflare-apply grants for a portal allowlist change. Dark unless
// CLOUDFLARE_APPLY_GRANTS_ENABLED=true.
//
//	CLOUDFLARE_APPLY_PR_TOKEN_FILE  a file holding the GitHub installation
//	                                token that opens the pull request, read
//	                                per use
//
// That token is a separate one, minted for repository mctl-api only with
// contents:write and pull_requests:write. It is not the GITHUB_APP_TOKEN_FILE
// token: that one stays mctl-gitops only and contents:read, because
// installation-token permissions are not per repository, so widening it would
// also give this process writes on mctl-gitops. Without the separate file the
// grants stay off; there is no fallback to the other token. GitHub does not
// remove a permission the mint leaves unnamed, so the mint has to name the
// rest (workflows, actions, issues) at the lowest level and probe the issued
// token. Both live in mctl-gitops cwft-rotate-github-token.yaml.
//
// The same token reads the public mctl-gitops allowlist files. Dispatching
// cloudflare-apply.yml keeps using the workflow dispatcher's credential. A
// 403, or a 404 because mctl-api is outside the token's repository list, is
// github_app_missing_permission. The approval page reuses the release
// approval ZITADEL client. Its redirect URI is
// <SELF_URL>/release/cloudflare-apply-approvals/callback; mctl-gitops
// registers that URI. This process only builds it from SELF_URL.
func cloudflareApplyOptions(haveLedger bool) *mctlapi.CloudflareApplyOptions {
	if os.Getenv("CLOUDFLARE_APPLY_GRANTS_ENABLED") != "true" {
		return nil
	}
	if !haveLedger {
		slog.Error("cloudflare-apply grants disabled: the work-items store is not configured")
		return nil
	}
	path := os.Getenv(cloudflareApplyPRTokenFileEnv)
	if path == "" || path == os.Getenv(githubAppTokenFileEnv) {
		slog.Error("cloudflare-apply grants disabled: a separate token file for mctl-api pull requests is required",
			"want", cloudflareApplyPRTokenFileEnv)
		return nil
	}
	return &mctlapi.CloudflareApplyOptions{
		Git:             &portalallowlist.Client{Token: ghtoken.File(path)},
		ReadOnly:        mctlmcp.ReadOnlyToolNames(),
		VouchedMutating: mctlmcp.VouchedMutatingTools(),
		TTL:             72 * time.Hour,
	}
}
