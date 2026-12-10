// Copyright 2025 MCTL Authors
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

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/mctlhq/mctl-api/internal/domains"
)

// --- Custom Domain Tools ---

func (s *Server) toolListDomains() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_domains",
		mcplib.WithTitleAnnotation("List Domains"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("List custom domains for a team or specific service. Shows domain, auto-generated domain ({team}-{service}.{platform_domain}), status (pending/verified/active), and verification timestamp."),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name"),
		),
		mcplib.WithString("service",
			mcplib.Description("Service name (optional, filters to specific service)"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		team, _ := args["team"].(string)
		service, _ := args["service"].(string)
		path := "/api/v1/domains?team=" + url.QueryEscape(team)
		if service != "" {
			path += "&service=" + url.QueryEscape(service)
		}
		body, err := s.apiGet(ctx, path)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list domains: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolAddCustomDomain() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_add_custom_domain",
		mcplib.WithTitleAnnotation("Add Custom Domain"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription(`Register a custom domain for a service. This step ONLY registers — it does NOT touch ingress or DNS yet, and does NOT trigger the add-custom-domain workflow.

The service must already be deployed (it gets an auto-generated domain: {team}-{service}.{platform_domain}).

Returns a TXT ownership challenge (challenge_record, challenge_value) and the
CNAME target for the fast path. The challenge is minted by THIS call, so it
cannot exist beforehand — tell the user to create it only after seeing this
response:
  {challenge_record} TXT "{challenge_value}"
(or, if not behind a proxy, a CNAME: {domain} CNAME → {team}-{service}.{platform_domain})

Once the record exists, call mctl_verify_domain: a successful verification is
what triggers the add-custom-domain workflow (ingress update + TLS
certificate via HTTP-01). Triggering that workflow right after this call —
before the record can possibly exist — would fail verification on every
first registration.

This is for a tenant's OWN domain (api.mycompany.com). A hostname inside the
platform domain — anything ending in .mctl.ai, and the bare root — is rejected
immediately with a 400. Those are operator changes: add the host to
ingress.hosts and to the matching ingress.tls[].hosts entry in
platform-gitops/services/{team}/{service}/values.yaml and open a PR, the way
tg.mctl.ai and ui.mctl.ai are declared.

Returns the registered domain info, including the TXT challenge to create.
Use mctl_verify_domain next.`),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name"),
		),
		mcplib.WithString("service",
			mcplib.Required(),
			mcplib.Description("Service name"),
		),
		mcplib.WithString("domain",
			mcplib.Required(),
			mcplib.Description("Custom domain to add, e.g. 'api.mycompany.com'"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := make(map[string]string, 3)
		for _, k := range []string{"team", "service", "domain"} {
			v, err := req.RequireString(k)
			if err != nil {
				return mcplib.NewToolResultError(err.Error()), nil
			}
			params[k] = v
		}
		// Register domain in mctl-api's own domain registry. The
		// add-custom-domain workflow is deliberately NOT triggered here —
		// see toolVerifyDomain, which triggers it once the TXT/CNAME check
		// this call's challenge depends on actually passes.
		body, err := s.apiPost(ctx, "/api/v1/domains", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to register domain: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolRemoveCustomDomain() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_remove_custom_domain",
		mcplib.WithTitleAnnotation("Remove Custom Domain"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription("Remove a custom domain from a service. If the domain is registered in mctl-api's domain registry (added via mctl_add_custom_domain), this deletes that registry row — DELETE /api/v1/domains/{id} — which itself triggers the remove-custom-domain workflow to clean up the ingress host and TLS certificate entry before the row disappears. If the hostname is not found in the registry (e.g. a legacy domain added before the registry existed), this falls back to triggering the remove-custom-domain workflow directly, same as before. The auto-generated {team}-{service}.{platform_domain} domain is not affected either way."),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name"),
		),
		mcplib.WithString("service",
			mcplib.Required(),
			mcplib.Description("Service name"),
		),
		mcplib.WithString("domain",
			mcplib.Required(),
			mcplib.Description("Custom domain to remove"),
		),
		mcplib.WithString("confirm",
			mcplib.Description("Type \"yes\" to confirm — only after showing the user what will happen and receiving explicit agreement."),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if r := requireConfirm(args, fmt.Sprintf("remove custom domain %q from %q/%q", args["domain"], args["team"], args["service"])); r != nil {
			return r, nil
		}
		team, _ := args["team"].(string)
		service, _ := args["service"].(string)
		team, service = normalizeIdentifier(team), normalizeIdentifier(service)
		domain, _ := args["domain"].(string)

		// Prefer deleting the registered row: DELETE /api/v1/domains/{id}
		// both removes the registry row and (per handlers_domains.go's
		// DeleteDomain) triggers the remove-custom-domain workflow itself,
		// so this is the same teardown the direct workflow POST below
		// achieves, plus the row cleanup. Look the row up by listing this
		// team/service's domains and matching the hostname, since this tool
		// is only given the hostname, not the row id.
		listPath := "/api/v1/domains?team=" + url.QueryEscape(team) + "&service=" + url.QueryEscape(service)
		listBody, listErr := s.apiGet(ctx, listPath)
		// listWarn carries forward EITHER failure mode that makes the list
		// unusable — the call itself failing, or a 200 whose body doesn't
		// parse into the expected shape — so the fallback note below covers
		// both, not just listErr. A successful-but-unparseable list is
		// otherwise indistinguishable from "no matching row" and silently
		// takes the same fallback path as a genuine miss.
		listWarn := listErr
		if listErr == nil {
			var listResp struct {
				Domains []struct {
					ID     string `json:"id"`
					Domain string `json:"domain"`
				} `json:"domains"`
			}
			if err := json.Unmarshal(listBody, &listResp); err != nil {
				listWarn = fmt.Errorf("parse domains list: %w", err)
			} else {
				wantDomain := normalizeDomain(domain)
				for _, d := range listResp.Domains {
					if normalizeDomain(d.Domain) == wantDomain {
						delBody, delErr := s.apiDelete(ctx, "/api/v1/domains/"+d.ID+"?team="+url.QueryEscape(team))
						if delErr != nil {
							return mcplib.NewToolResultError(fmt.Sprintf("Failed to remove domain: %v", delErr)), nil
						}
						return mcplib.NewToolResultText(string(delBody)), nil
					}
				}
			}
		}

		// Fallback: no matching registry row (a legacy hostname predating
		// the registry, or the list was unusable per listWarn) — trigger
		// the workflow directly, same as this tool always did before the
		// registry existed. An unusable list is indistinguishable here from
		// a genuine "not registered", so listWarn is called out explicitly:
		// otherwise a transient 500 (or an access issue on this team, or an
		// unparseable body) silently takes the legacy-fallback path, tears
		// down ingress, and leaves a real registry row behind pointing at a
		// domain that no longer resolves.
		// The hostname is caller-supplied; normalize it so a legacy host
		// spelled with capitals or a root dot still passes
		// remove-custom-domain's lowercase-only pattern.
		wfParams := map[string]string{
			"team_name":    team,
			"service_name": service,
			"domain":       normalizeDomain(domain),
		}
		body, err := s.apiPost(ctx, "/api/v1/operations/remove-custom-domain/execute", wfParams)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to remove domain: %v", err)), nil
		}
		if listWarn != nil {
			return mcplib.NewToolResultText(fmt.Sprintf("%s\n\nNote: could not consult the domains registry to check for a row to clean up (%v) — this triggered the removal workflow directly without confirming whether a registry row exists for this hostname.", string(body), s.redactUpstream(listWarn))), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

// normalizeIdentifier mirrors normalizeIdentifier in internal/api: trim and
// lowercase a team or service name.
func normalizeIdentifier(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// normalizeDomain mirrors normalizeHostname in internal/api: lowercase,
// trim surrounding whitespace, strip a root dot. Every hostname this
// package submits to a workflow (domain workflows and the deploy-service
// host) goes through it, because the registry patterns on those parameters
// accept only that form.
func normalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

func (s *Server) toolVerifyDomain() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_verify_domain",
		mcplib.WithTitleAnnotation("Verify Domain DNS"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		// Not read-only: a successful check persists status/verified_at
		// (MarkVerified) and, per this handler, triggers the
		// add-custom-domain workflow — an MCP client must not treat this as
		// side-effect-free.
		mcplib.WithDescription("Check if a custom domain's DNS is correctly configured, and — on success — trigger the add-custom-domain workflow (ingress update + TLS certificate). Verifies the TXT ownership challenge (_mctl-challenge.<domain>) that mctl_add_custom_domain returned; also accepts an unproxied CNAME straight to {team}-{service}.{platform_domain} as a fast path. TXT is checked first because Cloudflare and similar proxies rewrite A/CNAME answers but never the TXT record. This is the step that starts the workflow — mctl_add_custom_domain itself only registers and does not trigger it, since the challenge this call verifies cannot exist before that registration returns."),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name"),
		),
		mcplib.WithString("service",
			mcplib.Required(),
			mcplib.Description("Service name"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		team, _ := args["team"].(string)
		service, _ := args["service"].(string)
		team, service = normalizeIdentifier(team), normalizeIdentifier(service)
		// List domains to find IDs, then verify each
		path := "/api/v1/domains?team=" + url.QueryEscape(team) + "&service=" + url.QueryEscape(service)
		body, err := s.apiGet(ctx, path)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list domains: %v", err)), nil
		}

		var resp struct {
			Domains []struct {
				ID     string `json:"id"`
				Domain string `json:"domain"`
				Status string `json:"status"`
			} `json:"domains"`
		}
		if json.Unmarshal(body, &resp) != nil || len(resp.Domains) == 0 { //nolint:nilerr
			return mcplib.NewToolResultText("No custom domains found for " + team + "/" + service), nil
		}

		var results []string
		for _, d := range resp.Domains {
			vBody, vErr := s.apiPost(ctx, "/api/v1/domains/"+d.ID+"/verify?team="+url.QueryEscape(team), nil)
			if vErr != nil {
				results = append(results, fmt.Sprintf("%s: verification failed: %v", d.Domain, vErr))
				continue
			}
			var vResult struct {
				Verified bool `json:"verified"`
			}
			// Only a domain not already domains.StatusActive can still need
			// the workflow: an active row's TXT record stays published (it
			// is never torn down), so it verifies true on every subsequent
			// call. Without this check a routine status poll across a
			// team/service re-triggers add-custom-domain — a GitOps commit
			// and a cert-manager reissue — for every already-active domain,
			// every time.
			//
			// active is not the only repeat case, though: while the
			// workflow is running (the window between MarkVerified setting
			// StatusVerified and the workflow's own PATCH callback moving it
			// to StatusActive — minutes, not seconds, for a GitOps commit +
			// Argo sync + HTTP-01 issuance), a second verify call in that
			// window still sees StatusVerified, verifies true again, and
			// re-triggers. Accepted for now: skipping StatusVerified too
			// would also block the one case that legitimately needs a
			// retry — a domain stuck at StatusVerified because the
			// workflow trigger itself failed (the wfErr branch below).
			// Closing this properly needs a way to tell "already triggered,
			// awaiting callback" apart from "trigger failed, needs retry" —
			// a distinct in-progress status or a trigger timestamp on the
			// row — which is more than this fix is scoped to do.
			if json.Unmarshal(vBody, &vResult) == nil && vResult.Verified && d.Status != domains.StatusActive { //nolint:nilerr
				// d.Domain is the raw store value; a legacy row may still
				// carry capitals or a root dot that add-custom-domain's
				// pattern rejects.
				wfParams := map[string]string{
					"team_name":    team,
					"service_name": service,
					"domain":       normalizeDomain(d.Domain),
				}
				wfBody, wfErr := s.apiPost(ctx, "/api/v1/operations/add-custom-domain/execute", wfParams)
				if wfErr != nil {
					results = append(results, fmt.Sprintf("%s: %s\nworkflow trigger failed: %v", d.Domain, string(vBody), wfErr))
				} else {
					results = append(results, fmt.Sprintf("%s: %s\nworkflow triggered: %s", d.Domain, string(vBody), string(wfBody)))
				}
				continue
			}
			results = append(results, fmt.Sprintf("%s: %s", d.Domain, string(vBody)))
		}
		return mcplib.NewToolResultText(strings.Join(results, "\n")), nil
	}

	return tool, handler
}
