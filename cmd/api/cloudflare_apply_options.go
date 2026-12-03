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
// The GitHub credential is the same one that dispatches workflows: it needs
// contents and pull requests on mctl-api (to open the allowlist pull request
// and to read gitops) and actions:write on mctl-gitops (the dispatcher
// already requires that). The approval page is the release approval page's
// ZITADEL client and needs the extra redirect URI
// <SELF_URL>/release/cloudflare-apply-approvals/callback.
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
