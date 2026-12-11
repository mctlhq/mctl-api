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

package operations

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Registry holds all available platform operations mapped to Argo WorkflowTemplates.
type Registry struct {
	ops map[string]Operation
}

// RiskLevel indicates how dangerous an operation is.
type RiskLevel string

const (
	RiskLow    RiskLevel = "low"
	RiskMedium RiskLevel = "medium"
	RiskHigh   RiskLevel = "high"
)

// Operation defines a platform operation backed by an Argo WorkflowTemplate.
type Operation struct {
	Name             string         `json:"name"`
	DisplayName      string         `json:"displayName"`
	Description      string         `json:"description"`
	WorkflowTemplate string         `json:"workflowTemplate"` // ClusterWorkflowTemplate name
	Parameters       []ParameterDef `json:"parameters"`
	RiskLevel        RiskLevel      `json:"riskLevel"`
	RequiresConfirm  bool           `json:"requiresConfirm"`
	ModifiesPaths    []string       `json:"modifiesPaths"` // gitops paths affected
	// HandlerOnly marks operations that must only be submitted through their
	// dedicated REST handler. The generic POST /api/v1/operations/{name}/execute
	// path refuses them so they can't bypass the owner gate, quota checks,
	// secret scan, or rate limiter that only the dedicated handler enforces.
	HandlerOnly bool `json:"handlerOnly,omitempty"`
	// AdminOnly marks platform-scoped operations that require admin group
	// membership and have no team_name / tenant_name parameter. The generic
	// execute handler bypasses the tenant-access check for these and uses
	// the sentinel team "platform" when constructing the workflow.
	AdminOnly bool `json:"adminOnly,omitempty"`
	// MinRole is the least standing a caller needs on the operation's tenant
	// (mctl-api#478). Every operation declares one: the zero value is not
	// "anyone", it is a misconfiguration the execute path refuses. Platform
	// admins satisfy every MinRole. RoleAdmin is what AdminOnly operations
	// carry; RoleAuthenticated belongs to create-tenant alone.
	MinRole Role `json:"minRole"`
}

// ParameterDef describes a single operation parameter.
type ParameterDef struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"` // "string", "integer", "boolean"
	Required    bool     `json:"required"`
	Default     string   `json:"default,omitempty"`
	Description string   `json:"description,omitempty"`
	Enum        []string `json:"enum,omitempty"`
	Pattern     string   `json:"pattern,omitempty"`
	// MaxLength bounds the value in bytes. Checked before Enum and Pattern.
	// int32 rather than int keeps ParameterDef at 120 bytes, below gocritic's
	// rangeValCopy threshold for the many loops over op.Parameters.
	MaxLength int32 `json:"maxLength,omitempty"`
	Secret    bool  `json:"secret,omitempty"` // true = never echo in logs/responses
	// OmitWhenEmpty marks an optional parameter whose absence must reach Argo
	// as an absence, not as "". ApplyDefaults normally fills every missing
	// parameter with Default, and Executor.Submit forwards the whole map, so a
	// declared parameter with Default "" would OVERRIDE a non-empty default in
	// the ClusterWorkflowTemplate with an empty string. For agent_image that
	// is the container image itself: an unpinned caller would get a pod with
	// no image instead of the CWFT's baked-in default. With this set,
	// ApplyDefaults leaves the key out when the caller omitted it or sent "",
	// so the CWFT's own default applies.
	OmitWhenEmpty bool `json:"-"`
}

// agentImagePattern is the only image an mctl-agents CWFT may be pinned to:
// the mctl-agents GHCR repository, by semver tag or by digest. These are the
// two shapes mctl-agents' registry activity (_image_ref in
// orchestrator/temporal/activities/registry.py) builds from a published
// agent_versions row — "<image_repository>:<version>" or
// "<image_repository>@<image_digest>" — and image_repository is
// ghcr.io/mctlhq/mctl-agents on every row published so far. agent_image
// becomes the pod's container image, so the repository is fixed rather than
// left to the caller.
const agentImagePattern = `^ghcr\.io/mctlhq/mctl-agents(:[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]{1,64})?|@sha256:[0-9a-f]{64})$`

// agentPinParams declares the release-pin pair the mctl-agents DevLoop (and
// the incident responder) send when the agent registry has a released
// version: agent_image, the image the CWFT runs, and agent_version,
// "<agent>@<version>", carried for the record. Both CWFTs declare them with
// agent_image defaulting to the current pin, so both are OmitWhenEmpty: an
// unpinned caller keeps the CWFT default. agent_version is bound to the one
// agent that runs in this operation (mctlhq/mctl-api#372).
func agentPinParams(agent string) []ParameterDef {
	return []ParameterDef{
		{Name: "agent_image", Type: "string", Required: false, OmitWhenEmpty: true,
			Description: "Optional. Released image to run, from the agent registry (ghcr.io/mctlhq/mctl-agents:<version> or @sha256:<digest>). Omit to run the ClusterWorkflowTemplate's default image.",
			Pattern:     agentImagePattern, MaxLength: 256},
		{Name: "agent_version", Type: "string", Required: false, OmitWhenEmpty: true,
			Description: "Optional. Registry release being run, " + agent + "@<version>; recorded only. Omit when agent_image is omitted.",
			Pattern:     `^` + regexp.QuoteMeta(agent) + `@[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]{1,64})?$`, MaxLength: 128},
	}
}

// temporalIDPattern mirrors the usage ledger's own acceptance for these
// values (internal/usage/types.go executionIDPattern,
// docs/model-usage-ledger.md): up to 128 characters from [A-Za-z0-9_.:-],
// starting alphanumeric. Conservative enough to exclude newlines, spaces and
// shell metacharacters on the way into Argo workflow arguments; permissive
// enough to survive a change in how mctl-agents names a workflow id.
const temporalIDPattern = `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`

// correlationIDPattern is the shape already used for work_item_id /
// execution_id on mctl-agents-investigate.
const correlationIDPattern = `^[A-Za-z0-9_-]{1,64}$`

// devLoopCorrelationParamDescriptions carries the description text for each
// correlation identifier the DevLoopWorkflow sends, keyed by parameter name,
// so the wording cannot drift between the operations that share a name.
var devLoopCorrelationParamDescriptions = map[string]string{
	"temporal_workflow_id": "Optional. Id of the DevLoopWorkflow that submitted this run/tick, forwarded for correlation only. Omit means not submitted by a loop, never derive one.",
	"temporal_run_id":      "Optional. Run id of that same DevLoopWorkflow, forwarded for correlation only, so a record this run seals can be told apart from a leftover of an earlier run of the same workflow id.",
	"execution_request_id": "Optional. The mctl-api execution request (xr_...) this run fulfils, forwarded for correlation only: the execution identity is still execution_id.",
	"work_item_id":         "Optional. Canonical WorkItem id, minted by the caller (the dev-loop control plane). Correlation only.",
	"execution_id":         "Optional. Execution identity for this attempt, minted by the same caller alongside work_item_id. Correlation only.",
}

// devLoopCorrelationParamPatterns keys each correlation identifier's Pattern
// by name: the two temporal_* ids use the ledger's permissive shape,
// everything else uses the tighter shape investigate's existing
// work_item_id / execution_id already use.
var devLoopCorrelationParamPatterns = map[string]string{
	"temporal_workflow_id": temporalIDPattern,
	"temporal_run_id":      temporalIDPattern,
	"execution_request_id": correlationIDPattern,
	"work_item_id":         correlationIDPattern,
	"execution_id":         correlationIDPattern,
}

// traceparentParam declares the W3C trace context a traced mctl-agents worker
// sends behind MCTL_TRACE_ARGO_PARAM (mctlhq/mctl-agents#195), so
// StripUndeclared stops dropping it on the way to Argo. The CWFT maps it onto
// the pod's TRACEPARENT env, never into a script (mctlhq/mctl-gitops, the
// investigate and implement templates). Opaque here and correlation only: a
// version-00 traceparent with lowercase hex ids, nothing else, and
// OmitWhenEmpty so an untraced submit keeps its exact arguments.
func traceparentParam() ParameterDef {
	return ParameterDef{
		Name:          "traceparent",
		Type:          "string",
		Required:      false,
		OmitWhenEmpty: true,
		Description:   "Optional. W3C traceparent of the submitting Temporal activity, for execution traces only (mctl-agents#195). Set by a traced DevLoop worker; omit otherwise.",
		Pattern:       `^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`,
	}
}

// devLoopCorrelationParams declares the DevLoopWorkflow's correlation
// identifiers named by names: temporal_workflow_id, temporal_run_id,
// execution_request_id, work_item_id and/or execution_id, exactly as the
// corresponding ClusterWorkflowTemplate declares them
// (mctl-gitops#1345 for mctl-agents-investigate, #1418 for
// mctl-agents-implement and mctl-agents-shepherd). Opaque to mctl-api:
// nothing here resolves, mints or defaults them (mctlhq/mctl-api#426,
// mctlhq/.github#50). Every one is optional and OmitWhenEmpty, so a caller
// that sends none — the directive poller, implement_sweep.py, a manual
// operator trigger — is unaffected and the CWFT's own default applies; see
// the ParameterDef.OmitWhenEmpty comment above for the hazard this avoids
// (registry.go:68-77).
func devLoopCorrelationParams(names ...string) []ParameterDef {
	out := make([]ParameterDef, 0, len(names))
	for _, name := range names {
		out = append(out, ParameterDef{
			Name:          name,
			Type:          "string",
			Required:      false,
			OmitWhenEmpty: true,
			Description:   devLoopCorrelationParamDescriptions[name],
			Pattern:       devLoopCorrelationParamPatterns[name],
		})
	}
	return out
}

// NewRegistry creates the operation registry with all known operations.
func NewRegistry() *Registry {
	r := &Registry{ops: make(map[string]Operation)}
	for i := range builtinOperations {
		r.ops[builtinOperations[i].Name] = builtinOperations[i]
	}
	return r
}

// NewRegistryWithout builds the full registry and removes the named
// operations from it. Exists for tests that simulate an operation missing
// from the registry (e.g. a production misconfiguration where a
// ClusterWorkflowTemplate mapping was never deployed) — callers outside
// this package have no other way to construct a Registry lacking an
// otherwise-builtin operation, since ops is unexported.
func NewRegistryWithout(names ...string) *Registry {
	r := NewRegistry()
	for _, n := range names {
		delete(r.ops, n)
	}
	return r
}

// Get returns an operation by name.
func (r *Registry) Get(name string) (Operation, bool) {
	op, ok := r.ops[name]
	return op, ok
}

// List returns all registered operations.
func (r *Registry) List() []Operation {
	out := make([]Operation, 0, len(r.ops))
	for k := range r.ops {
		out = append(out, r.ops[k])
	}
	return out
}

// ValidateInput checks that all required parameters are present and valid.
func (r *Registry) ValidateInput(op Operation, input map[string]string) []string {
	var errors []string
	for i := range op.Parameters {
		p := &op.Parameters[i]
		val, exists := input[p.Name]
		if p.Required && (!exists || val == "") {
			errors = append(errors, "missing required parameter: "+p.Name)
			continue
		}
		if !exists || val == "" {
			continue
		}
		if p.MaxLength > 0 && len(val) > int(p.MaxLength) {
			errors = append(errors, fmt.Sprintf("%s: must be at most %d bytes", p.Name, p.MaxLength))
			continue
		}
		if len(p.Enum) > 0 {
			found := false
			for _, e := range p.Enum {
				if val == e {
					found = true
					break
				}
			}
			if !found {
				errors = append(errors, p.Name+": must be one of "+joinStrings(p.Enum))
			}
		}
		if p.Pattern != "" {
			if !regexp.MustCompile(p.Pattern).MatchString(val) {
				errors = append(errors, p.Name+": must match pattern "+p.Pattern)
			}
		}
	}
	// create-tenant: a name that collides with a platform namespace is refused
	// here, with a plain validation error, instead of after submission inside
	// the workflow. Executor.Submit repeats the check for callers that do not
	// come through this function.
	if createsTenant(op) && IsReservedTenantName(input["tenant_name"]) {
		errors = append(errors, reservedTenantNameMessage(input["tenant_name"]))
	}
	// preview-deploy: RE2 cannot say "no segment ends in .lock".
	if op.Name == "preview-deploy" {
		for _, seg := range strings.Split(input["git_ref"], "/") {
			if strings.HasSuffix(seg, ".lock") {
				errors = append(errors, "git_ref: must not have a component ending in .lock")
				break
			}
		}
	}
	// A service whose Argo CD Application name (<team>-<component>) is
	// platform-owned is refused for every operation that addresses one,
	// except teardown (see teardownOperations).
	// Executor.Submit repeats this check as well.
	if team, name, reserved := ReservedServiceTarget(op, input); reserved {
		errors = append(errors, reservedServiceApplicationMessage(team, name))
	}
	return errors
}

// StripUndeclared removes every key that the operation does not declare as a
// parameter, returning the filtered input and the names it dropped (sorted, so
// the log line is stable).
//
// ValidateInput only iterates op.Parameters, so an *undeclared* key was never
// validated — and Executor.Submit forwards the whole map to Argo as workflow
// parameters. Any workflow parameter that the template declares but the
// registry does not therefore became settable by any caller of the generic
// /operations/{name}/execute path. That is how config_patch — a raw yq
// expression evaluated against values.yaml by tpl-git-commit, and intended
// only to be built server-side by a dedicated handler (the since-removed
// OpenClaw handler) — was reachable from an arbitrary request body
// (gitops#997).
//
// Filtering here rather than at each call site keeps the property true for
// every operation, including ones added later: the generic path can only ever
// submit parameters the registry describes. Handlers that build their params
// server-side and call Executor.Submit directly are
// deliberately unaffected — they are the legitimate producers of the
// undeclared-but-real workflow parameters.
func (r *Registry) StripUndeclared(op Operation, input map[string]string) (map[string]string, []string) {
	declared := make(map[string]struct{}, len(op.Parameters))
	for _, p := range op.Parameters {
		declared[p.Name] = struct{}{}
	}
	result := make(map[string]string, len(input))
	var dropped []string
	for k, v := range input {
		if _, ok := declared[k]; ok {
			result[k] = v
			continue
		}
		dropped = append(dropped, k)
	}
	sort.Strings(dropped)
	return result, dropped
}

// ApplyDefaults fills in default values for missing parameters. An
// OmitWhenEmpty parameter is never filled, and an empty value for one is
// removed, so the workflow template's own default applies.
func (r *Registry) ApplyDefaults(op Operation, input map[string]string) map[string]string {
	result := make(map[string]string, len(input))
	for k, v := range input {
		result[k] = v
	}
	for _, p := range op.Parameters {
		if p.OmitWhenEmpty {
			if result[p.Name] == "" {
				delete(result, p.Name)
			}
			continue
		}
		if _, exists := result[p.Name]; !exists {
			result[p.Name] = p.Default
		}
	}
	return result
}

func joinStrings(ss []string) string {
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out
}

// Shared parameter patterns. Each mirrors the check the matching
// ClusterWorkflowTemplate in mctl-gitops makes (or should make) on the value.
const (
	// ociTagPattern: rollback, preview and tpl-git-commit image_tag check.
	ociTagPattern = `^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`
	// GitTagPattern is the shape of a git tag that may be built; shared with
	// the CI deploy path.
	GitTagPattern = `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`
	// githubRepoPattern: tpl-git-commit and preview-deploy repo check.
	githubRepoPattern = `^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`
	// RepoPathPattern: deploy-service and preview-deploy dockerfile_path
	// check, shared with ciDockerfilePathRe in the CI deploy path. Every
	// segment starts with one optional dot and then a letter, digit or
	// underscore, so ".docker/Dockerfile" is accepted while "." and ".."
	// segments, empty segments, absolute paths and a leading "-" are refused.
	// Length is bounded by RepoPathMaxLength.
	RepoPathPattern = `^\.?[A-Za-z0-9_][A-Za-z0-9._-]*(/\.?[A-Za-z0-9_][A-Za-z0-9._-]*)*$`
	// RepoPathMaxLength bounds a repository-relative path in bytes.
	RepoPathMaxLength = 256
	// CreatorUserIDPattern mirrors the guard in mctl-gitops
	// wft-create-tenant.yaml, which splices the value into YAML unquoted.
	// Widen both together.
	CreatorUserIDPattern = `^[A-Za-z0-9._@-]{1,256}$`
	// gitRefPattern: each segment starts with an alphanumeric or underscore,
	// has no consecutive or trailing dots; segments joined by single slashes.
	// A segment ending in ".lock" is refused in ValidateInput.
	gitRefPattern = `^[A-Za-z0-9_](\.?[A-Za-z0-9_-])*(/[A-Za-z0-9_](\.?[A-Za-z0-9_-])*)*$`
	// hostnameLabel and hostnameCore: add/remove-custom-domain and
	// deploy-service host check. Label for label the same rule as
	// validateHostname in internal/api, which gates what the domains store
	// holds, so a stored domain (punycode TLDs such as xn--p1ai included) is
	// never refused on its own teardown path. Length is bounded by MaxLength.
	HostnameLabelPattern = `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`
	hostnameCore         = HostnameLabelPattern + `(\.` + HostnameLabelPattern + `)+`
	hostnamePattern      = `^` + hostnameCore + `$`
	// envBlockPattern: newline-separated KEY=value lines; no CR, NUL or other
	// control characters (tab allowed in values).
	envBlockPattern = `^(__CLEAR__|(([A-Za-z_][A-Za-z0-9_]*=[^\x00-\x08\x0a-\x1f\x7f]*)?\n)*([A-Za-z_][A-Za-z0-9_]*=[^\x00-\x08\x0a-\x1f\x7f]*)?)$`
	// quotedTextPattern: create-tenant rejects '"' and newline in text fields.
	quotedTextPattern = `^[^\x00-\x1f\x7f"]*$`
	// identityPattern: an authenticated identity (GitHub login, Dex name,
	// ci:<repo>, agent:<name>).
	identityPattern = `^[^\x00-\x1f\x7f]{1,256}$`
	base64Pattern   = `^[A-Za-z0-9+/]*={0,2}$`
	emailPattern    = `^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$`
	// cpuQuantityPattern / memoryQuantityPattern: Kubernetes quantities,
	// tighter than the template's ^[0-9][0-9A-Za-z.]*$.
	cpuQuantityPattern    = `^[0-9]{1,6}(\.[0-9]{1,3})?m?$`
	memoryQuantityPattern = `^[0-9]{1,9}(\.[0-9]{1,3})?(Ki|Mi|Gi|Ti|k|M|G|T)?$`
	// slugPattern: proposal directory name (some contain dots).
	slugPattern = `^[a-z0-9][a-z0-9.-]{0,120}$`
	// contentDigestPattern: a proposal content digest (mctl-agents#681).
	contentDigestPattern = `^sha256:[0-9a-f]{64}$`
	// approvalRefPattern: an action approval id (aar_...).
	approvalRefPattern = `^aar_[A-Za-z0-9_-]{1,124}$`
)

// mctlAgentsServices is the single source of truth for the services
// mctl-agents knows (mirror of SERVICES in mctl-agents config/settings.py).
// Every service enum in this repository is derived from it.
var mctlAgentsServices = []string{"mctl-web", "mctl-docs", "mctl-api", "mctl-portal", "mctl-agent", "mctl-gitops", "mctl-agents", "mctl-telegram", "mctl-design", "mctl-pairdesk", "mctl-academy", "seerrsense", "portfolio", ".github", "newton-mcp-gateway", "mctl-claude-remote", "mctl-alice", "mctl-support"}

// mctlAgentsSingleServiceServices is the deliberately shorter list of
// rotating service-agent targets for mctl-agents-single-service: only the
// services that have an agents/<svc> scaffold directory in mctl-agents.
// run_service_agent.py exits with "Agent directory not found" for any other
// service, so widening this list turns a 400 at validation into a failed
// workflow. It is NOT derived from mctlAgentsServices.
var mctlAgentsSingleServiceServices = []string{"mctl-web", "mctl-docs", "mctl-api", "mctl-portal", "mctl-agent", "mctl-gitops", "mctl-agents"}

// MctlAgentsSingleServiceServices returns a copy of the single-service list.
func MctlAgentsSingleServiceServices() []string {
	return append([]string(nil), mctlAgentsSingleServiceServices...)
}

// mctlAgentsServiceEnum is mctlAgentsServices plus "" for "all / unused".
var mctlAgentsServiceEnum = append([]string{""}, mctlAgentsServices...)

// MctlAgentsServices returns a copy of the mctl-agents service list (no "").
func MctlAgentsServices() []string { return append([]string(nil), mctlAgentsServices...) }

// MctlAgentsServiceEnum returns a copy of the service list with a leading ""
// meaning "all / unused".
func MctlAgentsServiceEnum() []string { return append([]string(nil), mctlAgentsServiceEnum...) }

// freeTextParameters lists the parameters that stay free text. Each carries a
// MaxLength and a control-character-excluding Pattern. Workflow templates must
// pass them to scripts only through env:, never inline
// (mctlhq/mctl-gitops#992).
var freeTextParameters = map[string]map[string]string{
	"create-tenant":            {"display_name": "human-readable name", "description": "team description"},
	"deploy-service":           {"env_vars": "plaintext KEY=value block; values are arbitrary"},
	"platform-skill-publish":   {"actor": "authenticated identity"},
	"platform-skill-deprecate": {"actor": "authenticated identity"},
	"platform-skill-enable":    {"actor": "authenticated identity"},
	"platform-skill-disable":   {"actor": "authenticated identity"},
	"mctl-agents-approve":      {"approver": "authenticated identity"},
}

// unconstrainedParameters lists parameters exempt from Enum/Pattern.
var unconstrainedParameters = map[string]map[string]string{
	"deploy-service": {"secret_env_vars": "validated by splitSecretParams; never enters the Workflow spec"}, //nolint:gosec // G101: a parameter name, not a credential
}

var builtinOperations = []Operation{
	{
		Name:             "deploy-service",
		DisplayName:      "Release Service",
		Description:      "Deploy a new service or update an existing one. Builds Docker image from source, stores secrets in Vault, commits Helm values to the GitOps repo, and triggers ArgoCD sync. Repo MUST contain a Dockerfile at the configured `dockerfile_path`. For first-time onboarding of a brand-new repo, see https://docs.mctl.ai/guides/scaffolding for Node/Python/Go/static templates and the canonical CI auto-deploy job. WARNING: Ensure health endpoints (/healthz, /readyz) bypass authentication middleware, otherwise Kubernetes liveness/readiness probes will fail with 401 Unauthorized and the pod will crashloop.",
		WorkflowTemplate: "deploy-service",
		RiskLevel:        RiskMedium,
		// RequiresConfirm stays false on purpose. The flag is per operation,
		// and action=deploy is the unattended CI OIDC auto-deploy path
		// (authorizeCIDeploy), which has no human to confirm. First onboard
		// is high risk: a preview onboard is planned from an intent and gated by a
		// server-held owner grant (deploy_apply), not confirm="yes".
		RequiresConfirm: false,
		MinRole:         RoleDeveloper,
		ModifiesPaths:   []string{"platform-gitops/services/{team_name}/{component_name}/"},
		Parameters: []ParameterDef{
			{Name: "action", Type: "string", Required: true, Description: "Operation type", Enum: []string{"onboard", "deploy", "update-config"}},
			{Name: "team_name", Type: "string", Required: true, Description: "Team (workspace) name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "component_name", Type: "string", Required: true, Description: "Service name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "component_type", Type: "string", Default: "base-service", Description: "Chart type", Enum: []string{"base-service", "worker-service"}},
			{Name: "dockerfile_repo", Type: "string", Description: "GitHub repo (owner/name) containing the Dockerfile", Pattern: githubRepoPattern},
			{Name: "git_tag", Type: "string", Description: "Git tag to build (e.g. v1.0.0)", Pattern: GitTagPattern},
			{Name: "port", Type: "string", Default: "8080", Description: "Service port", Pattern: `^[0-9]{1,5}$`},
			{Name: "host", Type: "string", Description: "Ingress hostname (e.g. my-app.example.com). Omit for background workers.", Pattern: `^(none|auto|` + hostnameCore + `)$`, MaxLength: 253},
			{Name: "env_vars", Type: "string", Description: "Plaintext environment variables, newline-separated KEY=value. Free text; passed to the workflow via env only.", Pattern: envBlockPattern, MaxLength: 65536},
			{Name: "secret_env_vars", Type: "string", Description: "Secret environment variables stored in Vault, newline-separated KEY=value. Keys must be environment variable names; values are single-line", Secret: true, MaxLength: 65536},
			{Name: "clear_env", Type: "string", Default: "false", Description: "Clear existing plaintext environment variables", Enum: []string{"true", "false"}},
			{Name: "clear_secrets", Type: "string", Default: "false", Description: "Clear existing secret environment variables", Enum: []string{"true", "false"}},
			{Name: "provision_database", Type: "string", Default: "false", Description: "Also provision a PostgreSQL database", Enum: []string{"true", "false"}},
			{Name: "skip_health_check", Type: "string", Default: "false", Description: "Remove liveness/readiness probes (the post-deploy health gate still runs)", Enum: []string{"true", "false"}},
			{Name: "health_check_path", Type: "string", Default: "", Description: "Override the liveness/readiness probe HTTP path (default: chart default /healthz + /readyz). Empty = unchanged.", Pattern: `^/[A-Za-z0-9._~/-]{0,255}$`},
			{Name: "dockerfile_path", Type: "string", Default: "Dockerfile", Description: "Path to Dockerfile in the repo", Pattern: RepoPathPattern, MaxLength: RepoPathMaxLength},
			{Name: "image_tag", Type: "string", Description: "Explicit image tag override (default: derived from git_tag)", Pattern: ociTagPattern},
			{Name: "autoscaling_enabled", Type: "string", Default: "false", Description: "Enable HPA autoscaling", Enum: []string{"true", "false"}},
			{Name: "min_replicas", Type: "string", Default: "1", Description: "Minimum replica count (autoscaling)", Pattern: `^[0-9]{1,3}$`},
			{Name: "max_replicas", Type: "string", Default: "5", Description: "Maximum replica count (autoscaling)", Pattern: `^[0-9]{1,3}$`},
			{Name: "cpu_threshold", Type: "string", Default: "80", Description: "CPU utilization % to trigger scale-up", Pattern: `^[0-9]{1,3}$`},
			{Name: "service_template", Type: "string", Default: "default", Description: "Service template preset. Any template name from service-templates/ in mctl-gitops. Unknown names fall back to 'default'.", Pattern: `^[a-z0-9][a-z0-9-]{0,62}$`},
		},
	},
	{
		Name:             "create-tenant",
		DisplayName:      "Create Workspace",
		Description:      "Create a new team workspace with Kubernetes namespace, resource quotas, network policies, Vault secret scope, and ArgoCD RBAC. ArgoCD ApplicationSet automatically provisions the namespace.",
		WorkflowTemplate: "create-tenant",
		RiskLevel:        RiskMedium,
		RequiresConfirm:  true,
		MinRole:          RoleAuthenticated,
		// Every path is tenant-scoped: since mctl-gitops#1431, Argo CD RBAC
		// lives in a per-tenant fragment, not in the shared argocd/values.yaml.
		ModifiesPaths: []string{
			"platform-gitops/tenants/{tenant_name}/",
			"platform-gitops/argocd/rbac/tenants/{tenant_name}.csv",
			"platform-gitops/argo-workflows/sso-team-{tenant_name}.yaml",
		},
		Parameters: []ParameterDef{
			// 31, not 63: every operation that takes team_name (deploy and
			// friends) and the portal's Vault secrets routes cap the name at
			// 31, so a longer tenant could be created but never deployed to.
			// Checks that read or delete existing tenants keep accepting 63.
			{Name: "tenant_name", Type: "string", Required: true, Description: "Workspace name (DNS-safe, lowercase, 2-31 characters)", Pattern: "^[a-z0-9][a-z0-9-]{1,30}$"},
			{Name: "display_name", Type: "string", Description: "Human-readable team name. Free text; passed to the workflow via env only.", Pattern: quotedTextPattern, MaxLength: 128},
			{Name: "description", Type: "string", Description: "Team description. Free text; passed to the workflow via env only.", Pattern: quotedTextPattern, MaxLength: 1024},
			{Name: "workspace_profile", Type: "string", Default: "standard", Enum: []string{"standard", "starter"}, Description: "Starter fixes production+preview CPU, memory and PVC-byte quotas; standard preserves administrator/pilot defaults."},
			{Name: "quota_cpu_req", Type: "string", Default: "500m", Description: "CPU request quota", Pattern: cpuQuantityPattern},
			{Name: "quota_cpu_lim", Type: "string", Default: "3", Description: "CPU limit quota", Pattern: cpuQuantityPattern},
			{Name: "quota_memory_req", Type: "string", Default: "1280Mi", Description: "Memory request quota", Pattern: memoryQuantityPattern},
			{Name: "quota_memory_lim", Type: "string", Default: "4Gi", Description: "Memory limit quota", Pattern: memoryQuantityPattern},
			{Name: "quota_pods", Type: "string", Default: "10", Description: "Maximum pods", Pattern: `^[0-9]{1,4}$`},
			// Open by default (owner decision, 2026-10-25), matching the tenant
			// chart's networking.allowInternetEgress, the create-tenant
			// WorkflowTemplate and the Backstage template (mctl-gitops#2140).
			// The chart's allow-internet-egress policy still excludes RFC1918
			// and the node public CIDRs. Pass "false" to keep a workspace
			// closed.
			{Name: "allow_internet_egress", Type: "string", Default: "true", Description: "Allow outbound internet egress from tenant pods (default: true)", Enum: []string{"true", "false"}},
			{Name: "contact_email", Type: "string", Description: "Team contact email", Pattern: emailPattern, MaxLength: 254},
			{Name: "creator_user_id", Type: "string", Description: "Authenticated user ID of the workspace creator (set by the server from the session; never caller-supplied)", Pattern: CreatorUserIDPattern},
			{Name: "creator_principal_id", Type: "string", Description: "Canonical principal of the workspace creator; set by the server from the session", Pattern: `^prn_[0-9A-HJKMNP-TV-Z]{26}$`},
		},
	},
	{
		Name:             "provision-database",
		DisplayName:      "Provision Database",
		Description:      "Create a PostgreSQL database on the shared CNPG cluster. Generates credentials, stores them in Vault, creates CNPG Database resource, and links to the service via ExternalSecret.",
		WorkflowTemplate: "provision-database",
		RiskLevel:        RiskMedium,
		RequiresConfirm:  true,
		MinRole:          RoleDeveloper,
		ModifiesPaths:    []string{"platform-gitops/cnpg-clusters/shared/"},
		Parameters: []ParameterDef{
			{Name: "team_name", Type: "string", Required: true, Description: "Team name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "app_name", Type: "string", Required: true, Description: "Application name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
		},
	},
	{
		Name:             "retire-service",
		DisplayName:      "Retire Service",
		Description:      "Remove a service from the platform. Deletes GitOps manifests, Vault secrets, ArgoCD Application, and Kubernetes resources. This action is irreversible.",
		WorkflowTemplate: "retire-service",
		RiskLevel:        RiskHigh,
		RequiresConfirm:  true,
		MinRole:          RoleOwner,
		ModifiesPaths:    []string{"platform-gitops/services/{team_name}/{component_name}/"},
		Parameters: []ParameterDef{
			{Name: "team_name", Type: "string", Required: true, Description: "Team name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "component_name", Type: "string", Required: true, Description: "Service name to retire", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "component_type", Type: "string", Required: false, Default: "base-service", Description: "Chart type: base-service or worker-service", Enum: []string{"base-service", "worker-service"}},
			{Name: "delete_vault_secrets", Type: "string", Required: false, Default: "true", Description: "Delete Vault secrets for the service", Enum: []string{"true", "false"}},
		},
	},
	{
		Name:             "delete-tenant",
		DisplayName:      "Delete Workspace",
		Description:      "Safely delete a team workspace and all its resources. Retires all services first, then removes namespace, ArgoCD RBAC, and Vault policy.",
		WorkflowTemplate: "delete-tenant-safe",
		RiskLevel:        RiskHigh,
		RequiresConfirm:  true,
		MinRole:          RoleOwner,
		// What delete-tenant-safe removes. The CNPG shared files are the only
		// non-tenant-scoped paths: the tenant's database entries are cut out
		// of them.
		ModifiesPaths: []string{
			"platform-gitops/tenants/{tenant_name}/",
			"platform-gitops/services/{tenant_name}/",
			"platform-gitops/argocd/rbac/tenants/{tenant_name}.csv",
			"platform-gitops/argo-workflows/sso-team-{tenant_name}.yaml",
			"platform-gitops/platform-skills/bindings/tenants/{tenant_name}.yaml",
			"platform-gitops/infra-components/data/cnpg/shared/",
		},
		Parameters: []ParameterDef{
			{Name: "tenant_name", Type: "string", Required: true, Description: "Workspace name to delete", Pattern: "^[a-z0-9][a-z0-9-]{1,62}$"},
			{Name: "delete_customer_account", Type: "string", Required: false, Default: "false", Enum: []string{"true", "false"}, Description: "Also delete the exclusive customer owner account; direct human admin only"},
			{Name: "customer_principal_id", Type: "string", Required: false, Description: "Exact customer owner principal for complete account deletion", Pattern: "^prn_[0-9A-HJKMNP-TV-Z]{26}$"},
		},
	},
	{
		Name:             "rollback-service",
		DisplayName:      "Rollback Service",
		Description:      "Roll back a service to a previously deployed image tag. Updates the image.tag in the GitOps values.yaml and triggers ArgoCD sync. Use mctl_get_service_config to find the current tag before calling this.",
		WorkflowTemplate: "rollback-service",
		RiskLevel:        RiskMedium,
		RequiresConfirm:  false,
		MinRole:          RoleDeveloper,
		ModifiesPaths:    []string{"platform-gitops/services/{team_name}/{component_name}/"},
		Parameters: []ParameterDef{
			{Name: "team_name", Type: "string", Required: true, Description: "Team name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "component_name", Type: "string", Required: true, Description: "Service name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "target_tag", Type: "string", Required: true, Description: "Image tag to roll back to (e.g. '1.2.3')", Pattern: ociTagPattern},
		},
	},
	{
		Name:             "rollback-revision",
		DisplayName:      "Roll Back To A Deployment",
		Description:      "Roll a service back to the state of an earlier deployment: restores the whole values.yaml (image digest included) as it was at that deployment's gitops commit, then runs the health gate. Takes a deployment_id; the deployment must belong to the same workspace and service, have succeeded and been healthy, and carry its commit and digest. Fails closed otherwise. Use mctl_get_deployment to find the id.",
		WorkflowTemplate: "rollback-revision",
		RiskLevel:        RiskMedium,
		RequiresConfirm:  false,
		MinRole:          RoleDeveloper,
		ModifiesPaths:    []string{"platform-gitops/services/{team_name}/{component_name}/"},
		Parameters: []ParameterDef{
			{Name: "team_name", Type: "string", Required: true, Description: "Team name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "component_name", Type: "string", Required: true, Description: "Service name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "deployment_id", Type: "string", Required: true, Description: "Deployment (dep_...) to restore; read from mctl_get_deployment", Pattern: "^dep_[0-9a-f-]{36}$"},
			// Taken from the deployment's record by the execute handler; a body
			// naming either is refused. Optional in the schema, like preview-deploy's
			// server-set params, so clients do not list them as caller inputs; the
			// handler always sets them.
			{Name: "target_commit", Type: "string", Default: "", OmitWhenEmpty: true, Pattern: "^[0-9a-f]{40}$", Description: "Server-set from the deployment record; never accepted from a caller."},
			{Name: "expected_digest", Type: "string", Default: "", OmitWhenEmpty: true, Pattern: "^sha256:[0-9a-f]{64}$", Description: "Server-set from the deployment record; never accepted from a caller."},
		},
	},
	{
		Name:             "promote-deployment",
		DisplayName:      "Promote A Verified Preview To Production",
		Description:      "Pin the image a successful preview ran, by digest, in the service's production values, then run the health gate. Reachable only through POST /api/v1/deploy/promote and /deploy/apply behind an owner's grant: the tag and digest are read from the preview's deployment record, never from a caller.",
		WorkflowTemplate: "promote-deployment",
		RiskLevel:        RiskMedium,
		RequiresConfirm:  false,
		// Only the deploy promote and apply routes submit it, behind an
		// owner's grant; the generic execute path refuses it.
		HandlerOnly:   true,
		MinRole:       RoleDeveloper,
		ModifiesPaths: []string{"platform-gitops/services/{team_name}/{component_name}/"},
		Parameters: []ParameterDef{
			{Name: "team_name", Type: "string", Required: true, Description: "Team name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "component_name", Type: "string", Required: true, Description: "Service name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			// Server-set from the approved promote plan; a body naming either
			// is refused, and the operation itself is not executable without
			// a grant. Optional in the schema so clients do not list them.
			{Name: "image_tag", Type: "string", Default: "", OmitWhenEmpty: true, Pattern: ociTagPattern, Description: "Server-set from the preview's deployment record; never accepted from a caller."},
			{Name: "image_digest", Type: "string", Default: "", OmitWhenEmpty: true, Pattern: "^sha256:[0-9a-f]{64}$", Description: "Server-set from the preview's deployment record; never accepted from a caller."},
		},
	},
	{
		Name:             "preview-deploy",
		DisplayName:      "Deploy Preview Environment",
		Description:      "Deploy an ephemeral preview copy of a service. Supports two modes: (1) existing image — pass image_tag directly; (2) build from branch — pass git_ref + dockerfile_repo and the platform builds the image first. Preview is accessible at {app}-{id}.{platform_domain} and auto-deleted after the TTL.",
		WorkflowTemplate: "preview-deploy",
		RiskLevel:        RiskLow,
		RequiresConfirm:  false,
		MinRole:          RoleDeveloper,
		ModifiesPaths:    []string{},
		Parameters: []ParameterDef{
			{Name: "team_name", Type: "string", Required: true, Description: "Team name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "component_name", Type: "string", Required: true, Description: "Service name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "image_tag", Type: "string", Description: "Image tag to deploy. Required unless git_ref is set — PreparePreviewDeployInput then auto-generates it.", Pattern: ociTagPattern},
			{Name: "ttl_hours", Type: "string", Default: "24", Description: "Preview lifetime in hours (default: 24)", Pattern: `^[0-9]{1,4}$`},
			{Name: "git_ref", Type: "string", Default: "", Pattern: gitRefPattern, MaxLength: 255, Description: "Branch, SHA, or tag to build from. Leave empty to deploy an existing image_tag."},
			{Name: "dockerfile_repo", Type: "string", Default: "", Pattern: githubRepoPattern, Description: "Source repo in org/repo format. Required when git_ref is set."},
			{Name: "dockerfile_path", Type: "string", Default: "Dockerfile", Pattern: RepoPathPattern, Description: "Path to Dockerfile inside dockerfile_repo (default: Dockerfile)", MaxLength: RepoPathMaxLength},
			// Set only by POST /api/v1/deploy/apply from an approved plan
			// (mctl-api#1026); the generic execute path refuses them in a body.
			// OmitWhenEmpty: every other preview-deploy submit must reach Argo
			// without them, so the CWFT's own defaults (generate an id, use the
			// gitops HEAD) apply rather than an empty override.
			{Name: "preview_id", Type: "string", Default: "", OmitWhenEmpty: true, Pattern: "^[a-z0-9]{6}$", Description: "Server-set from an approved deploy plan; never accepted from a caller."},
			{Name: "gitops_ref", Type: "string", Default: "", OmitWhenEmpty: true, Pattern: "^[0-9a-f]{40}$", Description: "Server-set gitops commit of an approved deploy plan; never accepted from a caller."},
			{Name: "compiled_values", Type: "string", Default: "", OmitWhenEmpty: true, Pattern: "^[A-Za-z0-9+/=]+$", MaxLength: 96000, Description: "Server-set values compiled from an approved onboard plan (gzip+base64); never accepted from a caller."},
			{Name: "values_sha256", Type: "string", Default: "", OmitWhenEmpty: true, Pattern: "^[0-9a-f]{64}$", Description: "Server-set sha256 of compiled_values once decompressed; never accepted from a caller."},
		},
	},
	{
		Name:             "preview-delete",
		DisplayName:      "Delete Preview Environment",
		Description:      "Remove a preview environment and all its Kubernetes resources.",
		WorkflowTemplate: "preview-delete",
		RiskLevel:        RiskLow,
		RequiresConfirm:  false,
		MinRole:          RoleDeveloper,
		ModifiesPaths:    []string{},
		Parameters: []ParameterDef{
			{Name: "team_name", Type: "string", Required: true, Description: "Team name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "component_name", Type: "string", Required: true, Description: "Service name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "preview_id", Type: "string", Required: true, Description: "Preview ID returned by preview-deploy", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
		},
	},
	{
		Name:             "smoke-test",
		DisplayName:      "Platform Smoke Test",
		Description:      "End-to-end smoke test: onboard → verify pod → deploy with env+secret → verify Vault/ExternalSecret/pod env → provision DB → verify DB secret → update-config → verify env → retire. Runs in the tests team. onExit handler always retires on failure.",
		WorkflowTemplate: "smoke-test",
		RiskLevel:        RiskLow,
		RequiresConfirm:  false,
		MinRole:          RoleAdmin,
		ModifiesPaths:    []string{},
		Parameters:       []ParameterDef{},
	},
	{
		Name:             "add-custom-domain",
		DisplayName:      "Add Custom Domain",
		Description:      "Add a verified custom domain to a service. Validates ownership via a TXT challenge (_mctl-challenge.<domain>), which keeps working behind proxies like Cloudflare that rewrite CNAME/A answers but not TXT; an unproxied CNAME to the auto-generated domain is also accepted as a fast path. Updates ingress configuration and provisions TLS certificate via HTTP-01 challenge. For a tenant's own domain only: a hostname inside the platform domain is rejected by the workflow and belongs in the service's ingress.hosts in GitOps.",
		WorkflowTemplate: "add-custom-domain",
		RiskLevel:        RiskLow,
		RequiresConfirm:  false,
		MinRole:          RoleDeveloper,
		ModifiesPaths:    []string{"platform-gitops/services/{team_name}/{service_name}/"},
		Parameters: []ParameterDef{
			{Name: "team_name", Type: "string", Required: true, Description: "Team name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "service_name", Type: "string", Required: true, Description: "Service name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "domain", Type: "string", Required: true, Description: "Custom domain to add (e.g. api.mycompany.com)", Pattern: hostnamePattern, MaxLength: 253},
		},
	},
	{
		Name:             "remove-custom-domain",
		DisplayName:      "Remove Custom Domain",
		Description:      "Remove a custom domain from a service. Cleans up ingress hosts and TLS configuration.",
		WorkflowTemplate: "remove-custom-domain",
		RiskLevel:        RiskLow,
		RequiresConfirm:  false,
		MinRole:          RoleOwner,
		ModifiesPaths:    []string{"platform-gitops/services/{team_name}/{service_name}/"},
		Parameters: []ParameterDef{
			{Name: "team_name", Type: "string", Required: true, Description: "Team name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "service_name", Type: "string", Required: true, Description: "Service name", Pattern: "^[a-z0-9][a-z0-9-]{0,30}$"},
			{Name: "domain", Type: "string", Required: true, Description: "Custom domain to remove", Pattern: hostnamePattern, MaxLength: 253},
		},
	},
	{
		Name:             "platform-skill-publish",
		DisplayName:      "Publish Platform Skill",
		Description:      "Create or update a platform-wide skill under platform-gitops/platform-skills/catalog/{skill_name}/. Admin-only. Writes metadata.yaml and SKILL.md through a GitOps workflow.",
		WorkflowTemplate: "platform-skill-publish",
		RiskLevel:        RiskLow,
		RequiresConfirm:  false,
		MinRole:          RoleAdmin,
		AdminOnly:        true,
		HandlerOnly:      true,
		ModifiesPaths:    []string{"platform-gitops/platform-skills/catalog/{skill_name}/"},
		Parameters: []ParameterDef{
			{Name: "skill_name", Type: "string", Required: true, Description: "Skill name", Pattern: "^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$"},
			{Name: "metadata_b64", Type: "string", Required: true, Description: "Base64-encoded metadata JSON", Pattern: base64Pattern, MaxLength: 16384},
			{Name: "content_b64", Type: "string", Required: true, Description: "Base64-encoded SKILL.md content", Pattern: base64Pattern, MaxLength: 350000},
			{Name: "actor", Type: "string", Required: false, Default: "unknown", Description: "User ID of the triggering operator. Free text; passed to the workflow via env only.", Pattern: identityPattern, MaxLength: 256},
		},
	},
	{
		Name:             "platform-skill-deprecate",
		DisplayName:      "Deprecate Platform Skill",
		Description:      "Mark a platform-wide skill status as deprecated in metadata.yaml. Admin-only.",
		WorkflowTemplate: "platform-skill-deprecate",
		RiskLevel:        RiskLow,
		RequiresConfirm:  false,
		MinRole:          RoleAdmin,
		AdminOnly:        true,
		HandlerOnly:      true,
		ModifiesPaths:    []string{"platform-gitops/platform-skills/catalog/{skill_name}/metadata.yaml"},
		Parameters: []ParameterDef{
			{Name: "skill_name", Type: "string", Required: true, Description: "Skill name", Pattern: "^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$"},
			{Name: "actor", Type: "string", Required: false, Default: "unknown", Description: "User ID of the triggering operator. Free text; passed to the workflow via env only.", Pattern: identityPattern, MaxLength: 256},
		},
	},
	{
		Name:             "platform-skill-enable",
		DisplayName:      "Enable Platform Skill for Tenant",
		Description:      "Enable an active tenant-visible platform skill in platform-gitops/platform-skills/bindings/tenants/{tenant}.yaml. Admin-only.",
		WorkflowTemplate: "platform-skill-enable",
		RiskLevel:        RiskLow,
		RequiresConfirm:  false,
		MinRole:          RoleAdmin,
		AdminOnly:        true,
		HandlerOnly:      true,
		ModifiesPaths:    []string{"platform-gitops/platform-skills/bindings/tenants/{tenant_name}.yaml"},
		Parameters: []ParameterDef{
			{Name: "tenant_name", Type: "string", Required: true, Description: "Tenant name", Pattern: "^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$"},
			{Name: "skill_name", Type: "string", Required: true, Description: "Skill name", Pattern: "^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$"},
			{Name: "actor", Type: "string", Required: false, Default: "unknown", Description: "User ID of the triggering operator. Free text; passed to the workflow via env only.", Pattern: identityPattern, MaxLength: 256},
		},
	},
	{
		Name:             "platform-skill-disable",
		DisplayName:      "Disable Platform Skill for Tenant",
		Description:      "Remove a platform skill from platform-gitops/platform-skills/bindings/tenants/{tenant}.yaml. Admin-only.",
		WorkflowTemplate: "platform-skill-disable",
		RiskLevel:        RiskLow,
		RequiresConfirm:  false,
		MinRole:          RoleAdmin,
		AdminOnly:        true,
		HandlerOnly:      true,
		ModifiesPaths:    []string{"platform-gitops/platform-skills/bindings/tenants/{tenant_name}.yaml"},
		Parameters: []ParameterDef{
			{Name: "tenant_name", Type: "string", Required: true, Description: "Tenant name", Pattern: "^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$"},
			{Name: "skill_name", Type: "string", Required: true, Description: "Skill name", Pattern: "^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$"},
			{Name: "actor", Type: "string", Required: false, Default: "unknown", Description: "User ID of the triggering operator. Free text; passed to the workflow via env only.", Pattern: identityPattern, MaxLength: 256},
		},
	},
	// ─── mctl-agents triggers ─────────────────────────────────────────────
	// Six platform-scoped (AdminOnly) operations that submit Workflows in
	// the argo-workflows namespace (mctl-gitops repo holds the CWFTs):
	//   - mctl-agents-run / mctl-agents-mentor-only / mctl-agents-single-service /
	//     mctl-agents-incidents all reference the SAME `mctl-agents-run`
	//     ClusterWorkflowTemplate; only the `mode` (and optional `service`)
	//     parameter changes.
	//   - mctl-agents-implement (Tier 2) references its own
	//     `mctl-agents-implement` ClusterWorkflowTemplate — it opens PRs in
	//     sibling repos, so it carries RiskMedium instead of RiskLow.
	//   - mctl-agents-shepherd (Tier 3) references its own
	//     `mctl-agents-shepherd` ClusterWorkflowTemplate — it drives existing
	//     implementer-PRs through codex review fix loops to merge, so it
	//     carries RiskMedium (merging is irreversible per-PR but reviewable
	//     before the fact).
	// Cost / duration estimates in the Description so the LLM caller can warn
	// the user before triggering.
	{
		Name:             "mctl-agents-run",
		DisplayName:      "Run mctl-agents (full pipeline)",
		Description:      "Trigger the full mctl-agents pipeline: every service-agent (researcher → analyst → spec-writer in parallel) followed by the mentor weekly digest. Same as the daily 06:00 UTC cron. Cost: ~$10 (subscription quota). Duration: ~15 min. Result lands as a chore(agents) commit in mctl-gitops main under platform-gitops/agents-state/.",
		WorkflowTemplate: "mctl-agents-run",
		RiskLevel:        RiskLow,
		RequiresConfirm:  false,
		MinRole:          RoleAdmin,
		AdminOnly:        true,
		ModifiesPaths:    []string{"platform-gitops/agents-state/"},
		Parameters: []ParameterDef{
			{Name: "mode", Type: "string", Required: false, Default: "full", Description: "Run mode (locked to 'full' for this operation)", Enum: []string{"full"}},
			{Name: "service", Type: "string", Required: false, Default: "", Description: "Unused for full mode", Enum: mctlAgentsServiceEnum},
		},
	},
	{
		Name:             "mctl-agents-mentor-only",
		DisplayName:      "Run mctl-agents (mentor only)",
		Description:      "Trigger mentor only — re-aggregates existing proposals across all services into a fresh weekly digest. Skips the expensive service-agent runs. Useful after manually triaging proposals. Cost: ~$1. Duration: ~2 min. Updates _mentor/digest/ in mctl-gitops main.",
		WorkflowTemplate: "mctl-agents-run",
		RiskLevel:        RiskLow,
		RequiresConfirm:  false,
		MinRole:          RoleAdmin,
		AdminOnly:        true,
		ModifiesPaths:    []string{"platform-gitops/agents-state/_mentor/digest/"},
		Parameters: []ParameterDef{
			{Name: "mode", Type: "string", Required: false, Default: "mentor-only", Description: "Run mode (locked to 'mentor-only')", Enum: []string{"mentor-only"}},
			{Name: "service", Type: "string", Required: false, Default: "", Description: "Unused for mentor-only mode", Enum: mctlAgentsServiceEnum},
		},
	},
	{
		Name:             "mctl-agents-single-service",
		DisplayName:      "Run mctl-agents (single service)",
		Description:      "Trigger one service-agent only (no mentor). Useful after large changes in a specific repo when you want fresh proposals without paying for a full run. Cost: ~$1.50. Duration: ~7 min. Updates only that service's inbox/ and proposals/ in mctl-gitops main.",
		WorkflowTemplate: "mctl-agents-run",
		RiskLevel:        RiskLow,
		RequiresConfirm:  false,
		MinRole:          RoleAdmin,
		AdminOnly:        true,
		ModifiesPaths:    []string{"platform-gitops/agents-state/{service}/"},
		Parameters: []ParameterDef{
			{Name: "mode", Type: "string", Required: false, Default: "single-service", Description: "Run mode (locked to 'single-service')", Enum: []string{"single-service"}},
			{Name: "service", Type: "string", Required: true, Description: "Which service-agent to run", Enum: MctlAgentsSingleServiceServices()},
		},
	},
	{
		// Incident responder — same `mctl-agents-run` CWFT, mode=incident-responder.
		// Lists mctl incidents with status=analyzing, filters to TypeGeneric ones
		// older than 30 min (up to 5 per run), diagnoses each via logs, writes an
		// auto-accepted proposal to agents-state/<service>/proposals/incident-<id[:8]>/,
		// and resolves the incident. RiskLow — it writes proposals and resolves
		// incidents, it never opens PRs itself (Tier 2 implementer does, on its
		// own run). Admin-only, same as the sibling mctl-agents triggers.
		Name:             "mctl-agents-incidents",
		DisplayName:      "Run mctl-agents incident responder",
		Description:      "Trigger the incident responder: diagnose TypeGeneric incidents stuck in status=analyzing (older than 30 min) and write auto-accepted proposals for the Tier 2 implementer, then resolve the incident. Same as the every-30-minute cron (15,45 * * * * UTC), on demand. Cost: ~$2 (subscription quota), max 5 incidents per run. Duration: variable, up to ~10 min. Result: proposal directories land in mctl-gitops main under platform-gitops/agents-state/<service>/proposals/incident-<id>/, and matched incidents are resolved.",
		WorkflowTemplate: "mctl-agents-run",
		RiskLevel:        RiskLow,
		RequiresConfirm:  false,
		MinRole:          RoleAdmin,
		AdminOnly:        true,
		ModifiesPaths:    []string{"platform-gitops/agents-state/{service}/proposals/incident-{id}/"},
		Parameters: []ParameterDef{
			{Name: "mode", Type: "string", Required: false, Default: "incident-responder", Description: "Run mode (locked to 'incident-responder')", Enum: []string{"incident-responder"}},
			{Name: "service", Type: "string", Required: false, Default: "", Description: "Unused for incident-responder mode", Enum: mctlAgentsServiceEnum},
			// No release pin, unlike the other mctl-agents operations. The
			// responder is the one mctl-agents-run template holding
			// MCTL_TOKEN, and every release before its session was built
			// without Bash still has a shell, so its image comes only from
			// a literal in gitops (mctlhq/mctl-gitops#1980). Leaving
			// agent_image and agent_version undeclared means StripUndeclared
			// drops them: an mctl-agents release that still sends the
			// registry pin keeps working and runs the gitops image.
		},
	},
	{
		// Tier 2 implementer — turns accepted proposals into PRs in sibling
		// repos. Risk classified as medium (it OPENS PRs as the bot user;
		// PRs themselves are reviewable, so no human-irreversible side
		// effects, but the action is more consequential than the read-only
		// service-agent runs above). Admin-only.
		Name:             "mctl-agents-implement",
		DisplayName:      "Run mctl-agents Tier 2 implementer",
		Description:      "Tier 2 implementer: process at most one accepted proposal after a fail-closed GitHub preflight. Existing branches/PRs are reconciled without invoking the model. Failures move to needs-triage and are never force-retried. Optionally filter by service or slug. Admin-only. Cost: up to one model attempt per run. Updates .status.yaml in mctl-gitops main and may open one PR.",
		WorkflowTemplate: "mctl-agents-implement",
		RiskLevel:        RiskMedium,
		RequiresConfirm:  false,
		MinRole:          RoleAdmin,
		AdminOnly:        true,
		ModifiesPaths:    []string{"platform-gitops/agents-state/{service}/proposals/{slug}/.status.yaml", "mctlhq/{service}/<feat-branch>"},
		Parameters: append([]ParameterDef{
			{Name: "service", Type: "string", Required: false, Default: "", Description: "Optional. Filter to one service. Leave empty to consider all services.", Enum: mctlAgentsServiceEnum},
			{Name: "slug", Type: "string", Required: false, Default: "", Description: "Optional. Filter to one proposal slug (across services unless service is also set).", Pattern: slugPattern},
			{Name: "max_proposals", Type: "string", Required: false, Default: "1", Description: "Safety bound. The API permits exactly one proposal per run.", Enum: []string{"1"}},
			// Release pin (mctlhq/mctl-api#372): the DevLoop's implement step sends
			// it; cwft-mctl-agents-implement declares both.
			// DevLoop correlation identifiers (mctlhq/mctl-api#426,
			// mctlhq/.github#50): dev_loop.py's implement step sends these;
			// cwft-mctl-agents-implement declares all five. Note:
			// cwft-mctl-agents-implement also declares a "force" parameter that
			// mctl-api deliberately does not expose here (see
			// cwftParamsNotSettableViaAPI in registry_cwft_params_test.go).
			traceparentParam(),
		}, append(agentPinParams("implementer"),
			devLoopCorrelationParams("temporal_workflow_id", "temporal_run_id", "execution_request_id", "work_item_id", "execution_id")...)...),
	},
	{
		// Tier 3 PR shepherd — drives existing implementer-PRs through codex
		// review fix loops to merge. Reads .status.yaml entries with status in
		// {implementing, review-fixing}, evaluates decide() against the linked
		// PR's codex review state, and may invoke the implementer with
		// --review-feedback or merge the PR with --match-head-commit. Risk
		// classified as medium (it MERGES PRs as the bot user — irreversible
		// per-PR, but each merge is gated by an upfront codex review and the
		// human-set acceptance gate, so no unsupervised destructive action).
		// Admin-only.
		Name:             "mctl-agents-shepherd",
		DisplayName:      "Run mctl-agents Tier 3 PR shepherd",
		Description:      "Tier 3 PR shepherd: drive existing implementer-PRs through codex review fix loops to merge. Reads .status.yaml entries with status in {implementing, review-fixing} and, per the decide() policy, either invokes the implementer with --review-feedback to push a follow-up commit (review-fixing transition) or merges the PR with --match-head-commit (status=merged). Optionally filter by service or slug; dry_run=true prints decisions without acting. Admin-only. Cost: ~$1–5 per proposal (subscription quota). Duration: 1–10 min per proposal. Updates .status.yaml in mctl-gitops main and may merge PRs in mctlhq/<service>.",
		WorkflowTemplate: "mctl-agents-shepherd",
		RiskLevel:        RiskMedium,
		RequiresConfirm:  false,
		MinRole:          RoleAdmin,
		AdminOnly:        true,
		ModifiesPaths:    []string{"platform-gitops/agents-state/{service}/proposals/{slug}/.status.yaml", "mctlhq/{service}/<feat-branch> (follow-up commits or merge)"},
		Parameters: append([]ParameterDef{
			// `mctl-agents` is intentionally INCLUDED in the shepherd's service
			// enum (and the matching MCP tool enum), aligned with the Tier 2
			// implementer which added `mctl-agents` to its allowlist in
			// mctlhq/mctl-agents PR #11. The implementer's self-improvement
			// pipeline produces PRs in the agents repo itself (e.g. the
			// tier3-shepherd PRs landing now); the shepherd must drive those
			// to merge too. If the implementer's allowlist ever changes,
			// mirror the change here.
			{Name: "service", Type: "string", Required: false, Default: "", Description: "Optional. Filter to one service. Leave empty to consider all services.", Enum: mctlAgentsServiceEnum},
			{Name: "slug", Type: "string", Required: false, Default: "", Description: "Optional. Filter to one proposal slug (across services unless service is also set).", Pattern: slugPattern},
			{Name: "dry_run", Type: "string", Required: false, Default: "false", Description: "Set to 'true' to evaluate decide() for every matched proposal and print the decision WITHOUT calling the implementer or merging anything. Default 'false'.", Enum: []string{"true", "false"}},
			// Release pin (mctlhq/mctl-api#372): the DevLoop's in-loop shepherd tick
			// sends it; cwft-mctl-agents-shepherd declares both.
			// DevLoop correlation identifiers (mctlhq/mctl-api#426,
			// mctlhq/.github#50): dev_loop.py's _shepherd_tick sends these;
			// cwft-mctl-agents-shepherd declares all five.
		}, append(agentPinParams("shepherd"),
			devLoopCorrelationParams("temporal_workflow_id", "temporal_run_id", "execution_request_id", "work_item_id", "execution_id")...)...),
	},
	{
		// Issue-investigator — the issue-driven entry point. Reads a GitHub
		// issue, investigates the target repo, and writes a spec-driven
		// proposal (requirements/design/tasks.md + .status.yaml) under
		// agents-state/. It stops at status=proposed for human approval, so
		// it opens no PR and merges nothing — RiskLow. Admin-only, same as
		// the other mctl-agents triggers. References its own
		// `mctl-agents-investigate` ClusterWorkflowTemplate.
		Name:             "mctl-agents-investigate",
		DisplayName:      "Run mctl-agents issue-investigator",
		Description:      "Issue-driven entry point: take a GitHub issue URL and turn it into a spec-driven proposal (requirements/design/tasks.md) under platform-gitops/agents-state/<service>/proposals/<slug>/ with .status.yaml status=proposed. The investigator reads the issue, clones the target repo read-only to ground the design in real code, and comments the proposal link back on the issue. The proposal then awaits human approval on the DevLoop decide page (the DevLoop then flips .status.yaml to accepted) before the Tier 2 implementer picks it up. Admin-only. Cost: ~$3 (subscription quota). Duration: ~5-10 min. Updates mctl-gitops main with the new proposal directory.",
		WorkflowTemplate: "mctl-agents-investigate",
		RiskLevel:        RiskLow,
		RequiresConfirm:  false,
		MinRole:          RoleAdmin,
		AdminOnly:        true,
		ModifiesPaths:    []string{"platform-gitops/agents-state/{service}/proposals/{slug}/"},
		Parameters: append([]ParameterDef{
			{Name: "issue_url", Type: "string", Required: true, Description: "Full GitHub issue URL under the mctlhq org, e.g. https://github.com/mctlhq/mctl-telegram/issues/123", Pattern: `^https://github\.com/mctlhq/[A-Za-z0-9_.-]+/issues/[0-9]+$`, MaxLength: 256},
			// Resume identifiers (mctlhq/mctl-agents#267). Optional. With
			// MCTL_SUBMIT_CREATES_EXECUTION=on (off by default, mctl-agents#717
			// S3) the execute handler resolves or mints them for a submit that
			// names no execution_id; with it off they are opaque to mctl-api and
			// nothing resolves, mints or defaults them. Declared so StripUndeclared stops dropping them on the way to Argo;
			// the CWFT half is mctlhq/mctl-gitops#1279.
			{Name: "work_item_id", Type: "string", Required: false,
				Description: "Optional. Canonical WorkItem id to resume from (docs/work-context-contract.md, e.g. wi_<uuid>). With MCTL_SUBMIT_CREATES_EXECUTION=on, omitting it makes mctl-api open or join the issue's work item itself; with it off (default), omit for a cold run.",
				Pattern:     `^[A-Za-z0-9_-]{1,64}$`},
			{Name: "execution_id", Type: "string", Required: false,
				Description: "Optional. WorkItemExecution id this run is attributed to (e.g. we_<uuid>). With MCTL_SUBMIT_CREATES_EXECUTION=on, omitting it makes mctl-api create the execution before submitting and a run is never submitted without one (mctl-agents#717); with it off (default), omit for a cold run.",
				Pattern:     `^[A-Za-z0-9_-]{1,64}$`},
			// Release pin (mctlhq/mctl-api#372): the DevLoop resolves the released
			// issue-investigator and sends it; cwft-mctl-agents-investigate declares
			// both. Undeclared, it was stripped and every run used the CWFT default.
			// DevLoop correlation identifiers (mctlhq/mctl-api#426,
			// mctlhq/.github#50): dev_loop.py's investigate step sends these;
			// cwft-mctl-agents-investigate declares all three.
			// Human-input continuation (mctl-api#372 item 3, mctlhq/mctl-agents#473):
			// dev_loop.py sends the accepted answers as a JSON array once a
			// human answered a sealed question. cwft-mctl-agents-investigate
			// declares it since mctlhq/mctl-gitops#1581. Opaque here: the
			// investigator validates every entry (ids, hashes, bounded values)
			// before any clone or model call; this only pins the array shape.
			// OmitWhenEmpty so a run without answers keeps its exact argv.
			{Name: "human_input_responses", Type: "string", Required: false, OmitWhenEmpty: true,
				Description: "Optional. JSON array of accepted human-input answers for a DevLoop continuation (mctl-agents#473). Set only by the DevLoop; omit otherwise.",
				Pattern:     `(?s)^\[.*\]$`, MaxLength: 65536},
			// Owner principal for later-round questions (mctlhq/mctl-agents#684):
			// a continuation pops work_item_id, so dev_loop.py carries the owner's
			// prn_ from its round-1 request and the investigator names it as
			// principal:<prn_> on a further question. cwft-mctl-agents-investigate
			// declares it since mctlhq/mctl-gitops#1949; the investigator accepts
			// the flag from mctl-agents 1.83.0 (#686). OmitWhenEmpty, like the
			// answers it rides with.
			{Name: "work_item_owner_principal_id", Type: "string", Required: false, OmitWhenEmpty: true,
				Description: "Optional. Canonical principal (prn_...) of the work item owner, carried into a DevLoop human-input continuation (mctl-agents#684). Set only by the DevLoop; omit otherwise.",
				Pattern:     `^prn_[0-9A-HJKMNP-TV-Z]{26}$`},
			// Provenance of the dispatched execution request
			// (mctlhq/mctl-agents#573, #904): dev_loop.py sends the request's
			// surface and its authenticated requested_by for a dispatched run,
			// so the sealed ContextSnapshot records the current surface and
			// whether this execution moved surfaces. cwft-mctl-agents-investigate
			// declares them since mctlhq/mctl-gitops#2329; the investigator
			// accepts surface "mcp" from mctl-agents 1.114.0.
			//
			// Shape only, not the vocabulary. The closed surface and actor
			// vocabularies are mctl-agents' (the DevLoop forwards only values
			// that passed them, and the investigator re-checks); a third copy
			// here would drift, and a drifted Enum would fail every dispatched
			// investigate submit with a 400. The patterns keep the values to
			// mctl-api's own label shape (workitems.surfacePattern) and to a
			// bounded principal token. OmitWhenEmpty, so a run without them keeps
			// its exact argv.
			{Name: "surface", Type: "string", Required: false, OmitWhenEmpty: true,
				Description: "Optional. Surface the dispatched execution request was made on (e.g. telegram, mcp). A label, never an identity. Set only by the DevLoop; omit otherwise.",
				Pattern:     `^[a-z][a-z0-9_-]{0,31}$`},
			{Name: "actor_kind", Type: "string", Required: false, OmitWhenEmpty: true,
				Description: "Optional. Kind of actor that made the dispatched execution request (e.g. human). Set only by the DevLoop; omit otherwise.",
				Pattern:     `^[a-z][a-z_-]{0,31}$`},
			{Name: "actor_id", Type: "string", Required: false, OmitWhenEmpty: true,
				Description: "Optional. Authenticated principal that made the dispatched execution request (its requested_by, e.g. github:<login>). Set only by the DevLoop; omit otherwise.",
				Pattern:     `^[A-Za-z0-9][A-Za-z0-9_.:@/+-]{0,255}$`},
			traceparentParam(),
		}, append(agentPinParams("issue-investigator"),
			devLoopCorrelationParams("temporal_workflow_id", "temporal_run_id", "execution_request_id")...)...),
	},
	{
		// Approve step — flips exactly one proposal's .status.yaml from
		// proposed to accepted as an Argo-executed gitops commit under the
		// mctl-gitops-main-writes mutex (mctlhq/mctl-agents#150). Submitted
		// by the Temporal DevLoopWorkflow after its approve() signal, through
		// the action-approval grant a person approved on the DevLoop decide
		// page. A direct submit from a bearer token is refused with 403
		// decide_page_required unless DEVLOOP_BEARER_APPROVE_ENABLED is on
		// (owner decision 2026-11-18; ExecuteOperation). Idempotent: approving an
		// already-accepted proposal is a successful no-op. RiskMedium — the
		// flip authorizes the Tier 2 implementer to spend a model attempt
		// and open a PR for that proposal.
		Name:             "mctl-agents-approve",
		DisplayName:      "Approve mctl-agents proposal",
		Description:      "Approve one proposal: flip platform-gitops/agents-state/<service>/proposals/<slug>/.status.yaml from proposed to accepted via a gitops commit, recording the approver identity. This is the automated form of the old manual .status.yaml edit; the Tier 2 implementer only picks up accepted proposals. Idempotent on already-accepted proposals; any other status fails. Submitted by the DevLoop through the approval grant a person approved on the DevLoop decide page; a direct call from a bearer token is refused with 403 decide_page_required unless the server's break-glass DEVLOOP_BEARER_APPROVE_ENABLED is on, and then only for a human admin acting directly. Cost: none (no model). Duration: <1 min.",
		WorkflowTemplate: "mctl-agents-approve",
		RiskLevel:        RiskMedium,
		RequiresConfirm:  false,
		MinRole:          RoleAdmin,
		AdminOnly:        true,
		ModifiesPaths:    []string{"platform-gitops/agents-state/{service}/proposals/{slug}/.status.yaml"},
		Parameters: []ParameterDef{
			{Name: "service", Type: "string", Required: true, Description: "Service owning the proposal.", Enum: MctlAgentsServices()},
			{Name: "slug", Type: "string", Required: true, Description: "Proposal slug (directory name under proposals/), e.g. issue-42-fix-foo.", Pattern: slugPattern},
			// No Default: "unknown" is not an identity, and a field that manufactures
			// one is worse than an absent field — the implementer refuses an approval
			// naming nobody (gitops#986). Human callers never reach the default anyway:
			// the handler overwrites this with the authenticated caller.
			{Name: "approver", Type: "string", Required: false, Description: "Identity of whoever approved (recorded in .status.yaml and the commit message). Taken from the authenticated caller; only the mctl-agent service principal may relay someone else's. Free text; passed to the workflow via env only.", Pattern: identityPattern, MaxLength: 256},
			// mctl-agents#681: the proposal content digest the approval was
			// decided for. On a grant-authorized approve it is the grant's
			// artifact_hash, set by prepareApprovalGrant and never taken from
			// the body; the workflow refuses to flip content that no longer
			// hashes to it. Empty keeps recording the digest at flip time.
			{Name: "expected_content_digest", Type: "string", Required: false, Description: "Proposal content digest (sha256:<64 hex>) the approval was decided for; the flip refuses content that no longer hashes to it. Required on every approve: a direct caller passes the digest of the content it reviewed (mctl-gitops scripts/proposal-content-digest.py), a delegated approve gets it from the approval grant. Declared optional only because the grant fills it in after validation; the execute handler refuses a non-grant approve without it (approval_content_unbound).", Pattern: contentDigestPattern},
			// Approval provenance: the id of the action approval this approve
			// spends, so the workflow can name the exact grant it acts on. Set
			// by prepareApprovalGrant from the grant it verified and is about
			// to consume; refused in a request body on every path. Omitted, not
			// sent as "", off the grant path, so the argument is present only
			// when a grant was spent.
			{Name: "approval_ref", Type: "string", Required: false, Description: "Id (aar_...) of the action approval this approve spends. Set by the server from the approval grant on a delegated approve; never accepted from a request body.", Pattern: approvalRefPattern, OmitWhenEmpty: true},
		},
	},
	{
		// Reconcile sweep — projects authoritative GitHub PR state back onto
		// .status.yaml for every non-terminal proposal, as an Argo-executed
		// gitops commit under the mctl-gitops-main-writes mutex. The CWFT is
		// self-sufficient (clone-gitops -> run_shepherd --reconcile ->
		// commit-and-push), so callers pass no findings: it re-reads state in
		// the pod that actually has the clone.
		//
		// Exists so Temporal's ReconcileWorkflow can act on the drift it
		// detects instead of only logging it (mctlhq/mctl-agents#270). The
		// worker has no gitops checkout and no deploy key by design, so every
		// write it wants has to come back through here.
		//
		// RiskMedium, not RiskLow: this is not purely a projection. For a
		// proposal whose .status.yaml lost its `pr` field, reconcile_one
		// runs the implementer's preflight and may OPEN the canonical PR for
		// an already-pushed branch (allow_pr_create=not dry_run). It never
		// runs a model, never merges, and never force-retries.
		Name:             "mctl-agents-reconcile",
		DisplayName:      "Run mctl-agents reconcile sweep",
		Description:      "Reconcile pass: read canonical GitHub PR state for every non-terminal proposal and project it onto platform-gitops/agents-state/<service>/proposals/<slug>/.status.yaml (merged PR -> merged, closed-unmerged -> rejected, conflicted open PR -> needs-triage). Discovers canonical feat/agents-* PRs even when .status.yaml lost its pr field, and may open that one PR for a branch a prior attempt pushed before dying. Never runs a model, applies code fixes, or merges. Optionally filter by service; dry_run=true prints every decision and writes nothing. Admin-only. Cost: none (no model). Duration: ~3-5 min for a full sweep.",
		WorkflowTemplate: "mctl-agents-reconcile",
		RiskLevel:        RiskMedium,
		RequiresConfirm:  false,
		MinRole:          RoleAdmin,
		AdminOnly:        true,
		ModifiesPaths:    []string{"platform-gitops/agents-state/{service}/proposals/{slug}/.status.yaml", "mctlhq/{service}/<feat-branch> (PR creation only, for an already-pushed branch)"},
		Parameters: []ParameterDef{
			{Name: "service", Type: "string", Required: false, Default: "", Description: "Optional. Reconcile only this service. Leave empty to sweep every service.", Enum: mctlAgentsServiceEnum},
			{Name: "dry_run", Type: "string", Required: false, Default: "false", Description: "Set to 'true' to print every would-be flip without writing .status.yaml or opening any PR. Default 'false'.", Enum: []string{"true", "false"}},
		},
	},
}
