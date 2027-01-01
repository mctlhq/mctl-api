# Access log

mctl-api writes one JSON record to stdout for every authenticated request,
successful reads included, and one for every MCP tool call that reaches a
tool. A record has
`"msg":"access"` and `"log_type":"access"`:

```
{namespace="mctl-api"} | json | log_type="access"
```

| Field | Records | Meaning |
|---|---|---|
| `kind` | all | `http` or `mcp_tool` |
| `user`, `principal`, `principal_type` | all | the authenticated caller |
| `auth_method`, `token_kind` | all | how it authenticated |
| `oauth_client_id`, `execution_id` | when present | OAuth client, agent execution |
| `client_ip`, `user_agent`, `request_id` | all | origin of the request |
| `loopback` | MCP reads | the REST request a tool made in-process; same origin and request id as the outer call |
| `listener`, `method`, `route`, `status` | `http` | router, HTTP method, route pattern, status sent |
| `panic` | `http`, when the handler panicked | `true` |
| `on_behalf_of_user`, `on_behalf_of_principal` | relays and delegations | the human a surface or agent acted for |
| `mcp_server`, `tool`, `status` | `mcp_tool` | tool name and `ok`, `error` or `panic` |

Never recorded: tokens, other headers, path values, query values, request or
response bodies, tool arguments and results.
The user agent and the request id are the caller's own text: one that repeats
the request's bearer token, or holds something shaped like a credential, is
recorded as `redacted`. A secret of no known shape cannot be recognised.

Not covered: `/healthz`, `/readyz`, `/metrics`, and the routes that do not use
the bearer middleware (OAuth endpoints, webhooks, browser approval pages, the
agent run token exchange). A request the bearer middleware itself refuses is
not an authenticated request and has no record.

A call to a tool the caller cannot see (an owner-only tool, or an unknown
name) is answered "not found" before any tool code, so it has only the `http`
record of its `POST /mcp`.

## Client address

| Variable | Meaning |
|---|---|
| `TRUSTED_PROXY_HOSTS` | Cluster Service names, `name.namespace.svc.cluster.local` (the headless Service of the ingress), whose addresses may set `X-Forwarded-For`; resolved every 10s. Anything else (an address, a range, a URL, a bare word, an outside host name) is logged as an error and never looked up. A lookup that fails twice in a row within one refresh drops the addresses until it succeeds again. Names are looked up rooted, without the resolver's search list. Log lines name an entry by its position in the setting, never by its text |
| `TRUSTED_PROXY_CIDRS` | the same, as fixed ranges |
| `TRUSTED_EDGE_CIDRS` | CDN ranges; `Cf-Connecting-Ip` is read only when the address the ingress saw is inside one |

While the ingress name does not resolve, no forwarding header is believed
through it: the recorded client is the ingress pod and per-IP rate limits are
shared by everyone behind that pod. The failure is logged as
`trusted proxy lookup failed`.

A private, shared, loopback or link-local address identifies no caller. With a
proxy declared (`TRUSTED_PROXY_HOSTS` or `TRUSTED_PROXY_CIDRS`), new OAuth
clients from such addresses count against one bucket of 300 per hour per
process, instead of 60 per client: the ingress may be unrecognised (a failed
or outdated lookup, a replaced pod, a stale range). A repeat of a stored
client does not count. With no proxy declared they have no hourly limit.

A link-local address, as a peer or as an `X-Forwarded-For` entry, is a proxy
only by `TRUSTED_PROXY_CIDRS`, never by name: a DNS answer names no interface.

`X-Forwarded-For` is read from the right. An entry that is not an IP address
ends the walk, and the proxy is then recorded. An address in both
`TRUSTED_EDGE_CIDRS` and a proxy setting is treated as the edge.

A pod that leaves the name stays trusted until the next refresh sees it (10s,
plus any caching by the resolver).
