# Incident database rollout

The API checks the incident schema at startup. It can return 503 for incidents while other endpoints work. Run the owner migration before starting the new replicas. Preserve the additive schema and drain old writers, including replicas that still perform startup DDL.

For a full Helm install or upgrade, set `alertsMigration.mode=hook`, `alertsMigration.digest` to the approved sha256 image digest and `alertsMigration.ownerSecret` to a dedicated, pre-existing Secret with key `url`. The Job and Deployment use the same pinned image. Provide any configured postgresCA Secret before the hook. Never import the owner Secret into application pods. Match the database and trusted search path selected by ALERT_DB_URL or the AUDIT_DB_URL fallback. Provision application table and sequence grants separately. The migration uses the API TLS policy.

For Argo CD selective sync or a chart pin without the hook, use the standalone migration Job first. Check its completion, digest and target. Set `alertsMigration.mode=external` and `alertsMigration.digest` to the verified standalone Job image digest only after that verification when using this chart. Do not run both paths. Helm cannot see URLs supplied through envFrom. Configure the mode explicitly for these deployments too. Empty mode is for installations without an incident database.

Keep image promotion gated on an authenticated incident read per replica. Before rollout test the exact PostgreSQL major version. Unexpected trigger, column or index definitions require owner review. A failed migration must block rollout. Avoid rolling back to a writer that replays evidence.

## Changing the revision function

The preflight check rejects an unknown function body before running DDL. Ship any future body change as a versioned owner migration that verifies the previous definition and installs the new definition under the migration lock. Coordinate runtime compatibility before rollout. Keep the post-migration check enabled.
