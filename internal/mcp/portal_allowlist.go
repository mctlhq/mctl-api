package mcp

// mutatingOnPortal names the tools that change platform state and are
// nevertheless exposed on the shared portal, by owner decision 2026-09-12
// (mctlhq/.github#35). Until then the rule here was "read-only only", which
// made the decision unmakeable rather than unmade; it is now makeable and
// written down, one line per tool, in reviewed Go.
//
// What this list is NOT: permission. The portal switch is per-server and
// user-blind, so it decides visibility only -- the mctl API's own
// authentication, team scope and role checks are what decide whether the
// call succeeds. A name here means "a client on the portal may see and
// attempt this", never "a client on the portal may do this".
//
// Adding a name is the decision being asked for. The value says what the
// tool changes, in the words of someone who would have to undo it.
// mctl_propose_allowlist_change reads this map and refuses to disable a
// name that is still in it: dropping the vouch is a reviewed Go change,
// not an allowlist edit.
var mutatingOnPortal = map[string]string{
	"mctl_abandon_dev_loop":                 "ends a running DevLoop for good",
	"mctl_acknowledge_incident":             "incident state other operators read",
	"mctl_add_custom_domain":                "tenant routing intent, plus a DNS ownership challenge",
	"mctl_ask_support":                      "creates a support task in mctl-support and spends the tenant's model budget (task cap 0.50 USD)",
	"mctl_approve_dev_loop":                 "releases a running DevLoop to act on a repository",
	"mctl_create_agent":                     "adds an agent record that can later run",
	"mctl_create_preview":                   "provisions a preview environment and consumes quota",
	"mctl_create_tenant":                    "namespace, quota and gitops scaffolding",
	"mctl_delete_preview":                   "destroys a preview environment",
	"mctl_delete_tenant":                    "namespace, database and gitops entries -- the most destructive call here",
	"mctl_deploy_service":                   "what runs in production for a team and service",
	"mctl_deprecate_platform_skill":         "what tenants are offered going forward",
	"mctl_disable_tenant_skill":             "removes a capability from a tenant agent",
	"mctl_enable_tenant_skill":              "grants a capability to a tenant agent",
	"mctl_erpact_create_site":               "a site, its database and disk on tenant erpact's shared bench; owner-only, capped at 10",
	"mctl_grant_repo_access":                "repository authorization for a tenant",
	"mctl_promote_agent":                    "which agent version tenants resolve to",
	"mctl_propose_release_window":           "asks for an Argo CD deny sync window and, once the owner approved it on an MFA page, opens a gitops pull request and queues it for merge",
	"mctl_propose_window_removal":           "asks for the removal of an Argo CD deny sync window and, once the owner approved it on an MFA page, opens a gitops pull request deleting it and queues it for merge",
	"mctl_provision_database":               "creates persistent state and wires credentials",
	"mctl_publish_agent_version":            "makes an agent version runnable",
	"mctl_publish_platform_skill":           "offers a skill to every tenant",
	"mctl_remove_custom_domain":             "withdraws routing for a hostname",
	"mctl_resolve_incident":                 "closes an incident other operators and alerts read",
	"mctl_retire_service":                   "removes a service's workloads and gitops entry",
	"mctl_rollback_agent":                   "what tenants run",
	"mctl_rollback_service":                 "production image tag",
	"mctl_scale_service":                    "replica count, and therefore cluster capacity",
	"mctl_submit_review_assertion":          "adds a manual advisory review receipt to an open review request; it never satisfies independent assurance",
	"mctl_sync_repos":                       "what the platform believes it owns",
	"mctl_trigger_agents_run":               "starts model spend and repository writes",
	"mctl_trigger_approve":                  "flips a proposal to accepted, which is what unblocks the implementer",
	"mctl_trigger_implementer":              "writes code and opens a pull request",
	"mctl_trigger_incident_responder":       "acts on live platform state",
	"mctl_trigger_issue":                    "starts the DevLoop: investigation, proposal, then code",
	"mctl_trigger_mentor_only":              "comments on work in the repository",
	"mctl_trigger_portal_server_auth_apply": "starts a run that can rewrite the portal's own upstream OAuth scope -- gated by a human approval on the far side",
	"mctl_trigger_reconcile":                "may move workflow and proposal state",
	"mctl_trigger_shepherd":                 "pushes fixes and can merge pull requests",
	"mctl_trigger_single_service":           "same spend and writes, scoped to one service",
	"mctl_verify_domain":                    "on success triggers the ingress and certificate workflow",
}
