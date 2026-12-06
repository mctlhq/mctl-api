// Copyright 2026 MCTL Authors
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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/collab"
)

// Agent Connect collaboration tools (mctl-api#1239, slice M1e1 of #1230).
// Eleven thin tools over the collaboration REST API, registered only in the
// isolated Connect registry. Each calls the REST route back over loopback
// with the caller's own Connect bearer. None can confirm, accept, decline or
// activate anything: those are decided on the decide pages by a person.

// Route classes.
const (
	collabClassRead       = "read"
	collabClassRequest    = "request"
	collabClassDeescalate = "deescalate"
)

// collabRoute is one REST route a Connect tool can reach.
type collabRoute struct {
	tool   string
	method string
	path   string // template with {id} / {prn}
	class  string
}

// collabToolRoutes is the single source of what the eleven tools can reach.
// The tools of a feature list theirs in collabSnapshotRoutes and
// collabInboxRoutes.
var collabToolRoutes = []collabRoute{
	{"mctl_list_collab_projects", http.MethodGet, "/api/v1/collab/projects", collabClassRead},
	{"mctl_get_collab_project", http.MethodGet, "/api/v1/collab/projects/{id}", collabClassRead},
	{"mctl_list_collab_invitations", http.MethodGet, "/api/v1/collab/invitations", collabClassRead},
	{"mctl_list_collab_grants", http.MethodGet, "/api/v1/collab/grants", collabClassRead},
	{"mctl_check_collab_access", http.MethodGet, "/api/v1/collab/projects/{id}/access", collabClassRead},
	{"mctl_get_collab_identity", http.MethodGet, "/api/v1/collab/identity", collabClassRead},
	{"mctl_create_collab_project", http.MethodPost, "/api/v1/collab/projects", collabClassRequest},
	{"mctl_request_collab_invitation", http.MethodPost, "/api/v1/collab/projects/{id}/invitations", collabClassRequest},
	{"mctl_request_collab_grant", http.MethodPost, "/api/v1/collab/projects/{id}/grants", collabClassRequest},
	{"mctl_revoke_collab_grant", http.MethodDelete, "/api/v1/collab/grants/{id}", collabClassDeescalate},
	{"mctl_leave_collab_project", http.MethodDelete, "/api/v1/collab/projects/{id}/members/{prn}", collabClassDeescalate},
}

// Id shapes, mirroring internal/collab/ids.go (unexported there).
var (
	collabProjectIDRe = regexp.MustCompile(`^cprj_[0-9A-HJKMNP-TV-Z]{26}$`)
	collabGrantIDRe   = regexp.MustCompile(`^cgr_[0-9A-HJKMNP-TV-Z]{26}$`)
	collabPrincipalRe = regexp.MustCompile(`^prn_[0-9A-HJKMNP-TV-Z]{26}$`)
)

var (
	collabInvitationIDRe = regexp.MustCompile(`^cinv_[0-9A-HJKMNP-TV-Z]{26}$`)
	collabSnapshotIDRe   = regexp.MustCompile(`^csn_[0-9A-HJKMNP-TV-Z]{26}$`)
	collabRequestIDRe    = regexp.MustCompile(`^creq_[0-9A-HJKMNP-TV-Z]{26}$`)
)

// collabDecidePage is the page of one kind of record: the path prefix and the
// shape of the record id after it.
type collabDecidePage struct {
	prefix string
	id     *regexp.Regexp
}

// collabDecidePages lists the tools whose record a person decides on a page.
// Such a tool's response must carry a decide_url of its own page, at its top
// level; no other tool, whatever its route class, may return one anywhere. The
// host is fixed.
var collabDecidePages = map[string]collabDecidePage{
	"mctl_request_collab_invitation": {"/collab/invitations/", collabInvitationIDRe},
	"mctl_request_collab_grant":      {"/collab/grants/", collabGrantIDRe},
	"mctl_stage_collab_snapshot":     {"/collab/publications/", collabSnapshotIDRe},
	"mctl_stage_collab_reply":        {"/collab/replies/", collabRequestIDRe},
}

const collabRequestNote = `The record stays pending. The person must open the returned decide_url and sign in to confirm it; this tool cannot confirm, accept or activate anything.`

// collabDecideNotes replaces collabRequestNote, the block appended to the answer
// of a tool with a decide page, for the tools that need other words.
var collabDecideNotes = map[string]string{
	"mctl_stage_collab_snapshot": collabStageNote,
	"mctl_stage_collab_reply":    collabReplyNote,
}

func collabDecideNote(tool string) string {
	if note, ok := collabDecideNotes[tool]; ok {
		return note
	}
	return collabRequestNote
}

// collabStringArg reads a required string argument.
func collabStringArg(req mcplib.CallToolRequest, name string) (string, *mcplib.CallToolResult) {
	raw, present := req.GetArguments()[name]
	if !present {
		return "", mcplib.NewToolResultError("missing required argument: " + name)
	}
	str, ok := raw.(string)
	if !ok {
		return "", mcplib.NewToolResultError(name + " must be a string")
	}
	if strings.TrimSpace(str) == "" {
		return "", mcplib.NewToolResultError("missing required argument: " + name)
	}
	return str, nil
}

// collabShapedArg reads a required string argument that must match re.
func collabShapedArg(req mcplib.CallToolRequest, name string, re *regexp.Regexp) (string, *mcplib.CallToolResult) {
	v, errRes := collabStringArg(req, name)
	if errRes != nil {
		return "", errRes
	}
	if !re.MatchString(v) {
		return "", mcplib.NewToolResultError(name + " is not a valid id")
	}
	return v, nil
}

// collabExpiryArg reads expires_at and checks it is RFC 3339; the value is
// returned as given.
func collabExpiryArg(req mcplib.CallToolRequest) (string, *mcplib.CallToolResult) {
	v, errRes := collabStringArg(req, "expires_at")
	if errRes != nil {
		return "", errRes
	}
	if _, err := time.Parse(time.RFC3339, v); err != nil {
		return "", mcplib.NewToolResultError("expires_at must be RFC 3339")
	}
	return v, nil
}

// collabPath fills a route template with validated ids, each path-escaped.
func collabPath(template string, vars map[string]string) string {
	out := template
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{"+k+"}", url.PathEscape(v))
	}
	return out
}

func collabRouteFor(tool string) collabRoute {
	for _, table := range [][]collabRoute{collabToolRoutes, collabSnapshotRoutes, collabInboxRoutes} {
		for _, r := range table {
			if r.tool == tool {
				return r
			}
		}
	}
	panic("collab: no route for tool " + tool) // programming error, caught by tests
}

// collabDecideURLValid reports whether raw is exactly the decide page of one
// record of the kind the tool creates: https, the Connect host with no port,
// no userinfo, query or fragment, and a path that is the page prefix plus a
// well-formed record id. A prefix match alone would accept any path under
// /collab/ and any query string.
func collabDecideURLValid(raw, tool string) bool {
	if strings.ContainsAny(raw, "#?") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != auth.ConnectHost || u.User != nil ||
		u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" {
		return false
	}
	page, ok := collabDecidePages[tool]
	if !ok {
		return false
	}
	id, ok := strings.CutPrefix(u.Path, page.prefix)
	return ok && page.id.MatchString(id)
}

// collabDecideURLs reads every member of a REST body that is named decide_url,
// in any spelling of the case, a repeated one included: top holds the values of
// the top-level object, nested reports one anywhere deeper. An empty body has
// none. A body that is not exactly one JSON value is an error: what it carries
// was not observed.
func collabDecideURLs(body []byte) (top []any, nested bool, err error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, false, nil
	}
	if !json.Valid(body) {
		return nil, false, errors.New("not one JSON value")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber() // no number is out of range here
	// object[i] tells whether the i-th open container is an object; wantKey
	// whether the next token of the innermost object is a member name.
	var object []bool
	wantKey := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return top, nested, nil
		}
		if err != nil {
			return nil, false, err
		}
		if name, ok := tok.(string); ok && wantKey {
			wantKey = false
			if !strings.EqualFold(name, "decide_url") {
				continue
			}
			var v any
			if err := dec.Decode(&v); err != nil {
				return nil, false, err
			}
			if len(object) == 1 {
				top = append(top, v)
			} else {
				nested = true
			}
		} else if d, ok := tok.(json.Delim); ok && (d == '{' || d == '[') {
			object = append(object, d == '{')
			wantKey = d == '{'
			continue
		} else if ok {
			object = object[:len(object)-1]
		}
		wantKey = len(object) > 0 && object[len(object)-1]
	}
}

// collabCheckDecideURL refuses a REST body with a decide_url that is not, at the
// top level, the decide page of a record of the kind the tool creates, and one
// that cannot be read for it. A tool without a page therefore relays none.
// needURL also refuses a body without one.
func collabCheckDecideURL(body []byte, tool string, needURL bool) *mcplib.CallToolResult {
	top, nested, err := collabDecideURLs(body)
	if err != nil {
		return mcplib.NewToolResultError("collab_decide_url_untrusted: the response could not be read for a decide_url")
	}
	untrusted := nested
	for _, v := range top {
		s, ok := v.(string)
		untrusted = untrusted || !ok || !collabDecideURLValid(s, tool)
	}
	if untrusted {
		return mcplib.NewToolResultError("collab_decide_url_untrusted: the response decide_url is not a Connect decide page")
	}
	if needURL && len(top) == 0 {
		return mcplib.NewToolResultError("collab_decide_url_untrusted: the response carries no decide_url")
	}
	return nil
}

// collabCall runs one table route and shapes the tool result.
func (s *Server) collabCall(ctx context.Context, rt collabRoute, vars map[string]string, query url.Values, body any) (*mcplib.CallToolResult, error) {
	path := collabPath(rt.path, vars)
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	out, err := s.connectCall(ctx, rt.method, path, body)
	if err != nil {
		return mcplib.NewToolResultError(err.Error()), nil
	}
	_, needURL := collabDecidePages[rt.tool]
	if errRes := collabCheckDecideURL(out, rt.tool, needURL); errRes != nil {
		return errRes, nil
	}
	if needURL {
		// The first block is the REST body unchanged; the second is a fixed
		// reminder that reaches the model on every call, not only in the tool
		// description, so a decide_url is never mistaken for a decision.
		return &mcplib.CallToolResult{Content: []mcplib.Content{
			mcplib.NewTextContent(string(out)),
			mcplib.NewTextContent(collabDecideNote(rt.tool)),
		}}, nil
	}
	return mcplib.NewToolResultText(string(out)), nil
}

var (
	collabProjectIDArg = mcplib.WithString("project_id", mcplib.Required(), mcplib.Description(`Collaboration project id ("cprj_...").`))
	collabKeyArg       = collabKeySchema("")
)

// collabKeySchema is the idempotency_key argument; rule states what a call
// refuses in a key beyond its length.
func collabKeySchema(rule string) mcplib.ToolOption {
	return mcplib.WithString("idempotency_key", mcplib.Required(), mcplib.Description(fmt.Sprintf(
		"A key you choose for this one request, at most %d bytes%s; a retry with the same key returns the original.",
		collab.MaxIdempotencyKeyBytes, rule)))
}

// collabPrintableKeyArg is collabKeyArg of the calls that also refuse control
// characters.
var collabPrintableKeyArg = collabKeySchema(", without control characters")

// collabExpirySchema is the expires_at argument of a record that lives at most
// ttl.
func collabExpirySchema(ttl time.Duration) mcplib.ToolOption {
	return mcplib.WithString("expires_at", mcplib.Required(), mcplib.Description(fmt.Sprintf(
		"When the record expires, RFC 3339: in the future and at most %d days ahead.", int(ttl/(24*time.Hour)))))
}

// collabOperationSchema is the operation argument: the operations the store of
// this registry allows. Asking is one only where the inbox is mounted, as the
// store allows it only there. The enum informs the client; the API decides.
func collabOperationSchema(inbox bool, what string) mcplib.ToolOption {
	ops := []string{collab.OperationQuery}
	meaning := collab.OperationQuery + " reads the project's shared context"
	if inbox {
		ops = append(ops, collab.OperationAsk)
		meaning += "; " + collab.OperationAsk + " asks the project owner questions and also needs a live " +
			collab.OperationQuery + " grant"
	}
	return mcplib.WithString("operation", mcplib.Required(), mcplib.Enum(ops...),
		mcplib.Description(what+" "+meaning+"."))
}

// collabTools builds the eleven Connect tools from collabToolRoutes. inbox says
// whether the question inbox is mounted, which adds an operation.
func (s *Server) collabTools(inbox bool) []server.ServerTool {
	var tools []server.ServerTool
	add := func(t mcplib.Tool, h server.ToolHandlerFunc) {
		tools = append(tools, server.ServerTool{Tool: t, Handler: h})
	}

	noArgs := func(tool mcplib.Tool) {
		rt := collabRouteFor(tool.Name)
		add(tool, func(ctx context.Context, _ mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
			return s.collabCall(ctx, rt, nil, nil, nil)
		})
	}
	noArgs(mcplib.NewTool("mctl_list_collab_projects",
		mcplib.WithTitleAnnotation("Collaboration projects"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("Read-only. The collaboration projects you own or belong to.")))
	noArgs(mcplib.NewTool("mctl_list_collab_invitations",
		mcplib.WithTitleAnnotation("Collaboration invitations"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("Read-only. Invitations you sent or received.")))
	noArgs(mcplib.NewTool("mctl_list_collab_grants",
		mcplib.WithTitleAnnotation("Collaboration grants"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("Read-only. Grants you were given or made.")))
	noArgs(mcplib.NewTool("mctl_get_collab_identity",
		mcplib.WithTitleAnnotation("Collaboration identity"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("Read-only. Your own principal id and display name.")))

	rt1 := collabRouteFor("mctl_get_collab_project")
	add(mcplib.NewTool("mctl_get_collab_project",
		mcplib.WithTitleAnnotation("Collaboration project"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("Read-only. One collaboration project you can see."),
		collabProjectIDArg),
		func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
			id, errRes := collabShapedArg(req, "project_id", collabProjectIDRe)
			if errRes != nil {
				return errRes, nil
			}
			return s.collabCall(ctx, rt1, map[string]string{"id": id}, nil, nil)
		})

	rt2 := collabRouteFor("mctl_check_collab_access")
	add(mcplib.NewTool("mctl_check_collab_access",
		mcplib.WithTitleAnnotation("Collaboration access check"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("Read-only. Whether you may perform an operation in a project, and why."),
		collabProjectIDArg, collabOperationSchema(inbox, "The operation to check.")),
		func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
			id, errRes := collabShapedArg(req, "project_id", collabProjectIDRe)
			if errRes != nil {
				return errRes, nil
			}
			op, errRes := collabStringArg(req, "operation")
			if errRes != nil {
				return errRes, nil
			}
			return s.collabCall(ctx, rt2, map[string]string{"id": id}, url.Values{"operation": {op}}, nil)
		})

	rt3 := collabRouteFor("mctl_create_collab_project")
	add(mcplib.NewTool("mctl_create_collab_project",
		mcplib.WithTitleAnnotation("Create collaboration project"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription("Creates a collaboration project owned by you in a tenant where you are an owner. A retried call can create a second project."),
		mcplib.WithString("tenant", mcplib.Required(), mcplib.Description("Tenant (workspace) name.")),
		mcplib.WithString("title", mcplib.Required(), mcplib.Description(fmt.Sprintf(
			"Project title, 1 to %d characters.", collab.MaxProjectTitleRunes))),
	), func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		tenant, errRes := collabStringArg(req, "tenant")
		if errRes != nil {
			return errRes, nil
		}
		title, errRes := collabStringArg(req, "title")
		if errRes != nil {
			return errRes, nil
		}
		return s.collabCall(ctx, rt3, nil, nil, map[string]string{"tenant": tenant, "title": title})
	})

	rt4 := collabRouteFor("mctl_request_collab_invitation")
	add(mcplib.NewTool("mctl_request_collab_invitation",
		mcplib.WithTitleAnnotation("Request collaboration invitation"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription("Requests an invitation to one of your projects. "+collabRequestNote),
		collabProjectIDArg,
		mcplib.WithString("recipient_principal", mcplib.Required(), mcplib.Description(`Principal id of the invitee ("prn_...").`)),
		collabExpirySchema(collab.MaxInvitationTTL), collabKeyArg,
	), func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		id, errRes := collabShapedArg(req, "project_id", collabProjectIDRe)
		if errRes != nil {
			return errRes, nil
		}
		rcpt, errRes := collabShapedArg(req, "recipient_principal", collabPrincipalRe)
		if errRes != nil {
			return errRes, nil
		}
		exp, errRes := collabExpiryArg(req)
		if errRes != nil {
			return errRes, nil
		}
		key, errRes := collabStringArg(req, "idempotency_key")
		if errRes != nil {
			return errRes, nil
		}
		return s.collabCall(ctx, rt4, map[string]string{"id": id}, nil, map[string]string{
			"recipient_principal": rcpt, "expires_at": exp, "idempotency_key": key})
	})

	rt5 := collabRouteFor("mctl_request_collab_grant")
	add(mcplib.NewTool("mctl_request_collab_grant",
		mcplib.WithTitleAnnotation("Request collaboration grant"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription("Requests a grant of one operation to a member of one of your projects. "+collabRequestNote),
		collabProjectIDArg,
		mcplib.WithString("grantee_principal", mcplib.Required(), mcplib.Description(`Principal id of the grantee ("prn_...").`)),
		collabOperationSchema(inbox, "The operation to grant."),
		collabExpirySchema(collab.MaxGrantTTL), collabKeyArg,
	), func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		id, errRes := collabShapedArg(req, "project_id", collabProjectIDRe)
		if errRes != nil {
			return errRes, nil
		}
		grantee, errRes := collabShapedArg(req, "grantee_principal", collabPrincipalRe)
		if errRes != nil {
			return errRes, nil
		}
		op, errRes := collabStringArg(req, "operation")
		if errRes != nil {
			return errRes, nil
		}
		exp, errRes := collabExpiryArg(req)
		if errRes != nil {
			return errRes, nil
		}
		key, errRes := collabStringArg(req, "idempotency_key")
		if errRes != nil {
			return errRes, nil
		}
		return s.collabCall(ctx, rt5, map[string]string{"id": id}, nil, map[string]string{
			"grantee_principal": grantee, "operation": op, "expires_at": exp, "idempotency_key": key})
	})

	rt6 := collabRouteFor("mctl_revoke_collab_grant")
	add(mcplib.NewTool("mctl_revoke_collab_grant",
		mcplib.WithTitleAnnotation("Revoke collaboration grant"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription("Revokes a grant. De-escalation only; needs no decide page."),
		mcplib.WithString("grant_id", mcplib.Required(), mcplib.Description(`Grant id ("cgr_...").`)),
	), func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		id, errRes := collabShapedArg(req, "grant_id", collabGrantIDRe)
		if errRes != nil {
			return errRes, nil
		}
		return s.collabCall(ctx, rt6, map[string]string{"id": id}, nil, nil)
	})

	rt7 := collabRouteFor("mctl_leave_collab_project")
	add(mcplib.NewTool("mctl_leave_collab_project",
		mcplib.WithTitleAnnotation("Leave collaboration project"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription("Removes you from a project. De-escalation only; needs no decide page."),
		collabProjectIDArg,
	), func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		id, errRes := collabShapedArg(req, "project_id", collabProjectIDRe)
		if errRes != nil {
			return errRes, nil
		}
		var prn string
		if u := auth.UserFromContext(ctx); u != nil {
			prn = u.PrincipalID()
		}
		if prn == "" || !collabPrincipalRe.MatchString(prn) {
			return mcplib.NewToolResultError("collab_principal_unavailable: the caller has no principal"), nil
		}
		return s.collabCall(ctx, rt7, map[string]string{"id": id, "prn": prn}, nil, nil)
	})
	return tools
}
