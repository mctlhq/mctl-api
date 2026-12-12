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

package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/mctlhq/mctl-api/internal/auth/cimd"
)

const BridgeReadScope = "bridge:read"

// BridgeReadPolicy restricts one downstream resource to a single owner and CIMD client.
type BridgeReadPolicy struct {
	OwnerPrincipal string `json:"owner_principal"`
	ClientID       string `json:"client_id"`
}

// DownstreamResource is one MCP server that trusts this authorization
// server (mctlhq/mctl-api#1062, line I of mctlhq/.github#236): clients ask
// for a token with RFC 8707 resource = Resource, and the server verifies it
// offline through the JWKS. Such a token is never accepted by this API.
type DownstreamResource struct {
	// Resource is the exact RFC 8707 resource and the aud minted for it,
	// e.g. https://tg.mctl.ai/mcp.
	Resource string `json:"resource"`
	// AdminOnly restricts minting to platform-admin principals
	// (ADMIN_PRINCIPALS), checked at code issue and on every token, so a
	// principal removed from the admins stops getting tokens at its next
	// refresh.
	AdminOnly  bool              `json:"admin_only,omitempty"`
	BridgeRead *BridgeReadPolicy `json:"bridge_read,omitempty"`
}

// ErrInvalidScope is returned when a Bridge grant requests a different scope.
var ErrInvalidScope = errors.New("invalid_scope")

// ErrDownstreamPrincipal: a token for a downstream resource was requested
// for a caller it may not be minted for (no principal, or not an admin for
// an admin-only resource). Nothing is minted.
var ErrDownstreamPrincipal = errors.New("principal may not get a token for this resource")

// ParseDownstreamResources parses OAUTH_MCP_RESOURCES: a JSON array of
// DownstreamResource. Empty or whitespace is no resources. Unknown fields
// are refused, so a typo such as "adminOnly" cannot silently open an
// admin-only resource to everyone.
func ParseDownstreamResources(raw string) ([]DownstreamResource, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var out []DownstreamResource
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("OAUTH_MCP_RESOURCES must be a JSON array of downstream resources: %w", err)
	}
	if dec.More() {
		return nil, errors.New("OAUTH_MCP_RESOURCES has trailing data after the JSON array")
	}
	for i := range out {
		out[i].Resource = strings.TrimSpace(out[i].Resource)
	}
	return out, nil
}

// ValidateDownstreamResources refuses a registry that would mint a token
// nobody can verify or that collides with another audience: every entry is
// an absolute https URL without a fragment, names neither this API nor the
// support or Glovo resource, and appears once. Downstreams verify through
// the JWKS, so an entry needs asymmetric signing; an admin-only entry needs
// IsAdminPrincipal. Call it after the support and Glovo resources and
// ConfigureSigning are set.
func (s *OAuthServer) ValidateDownstreamResources() error {
	if len(s.DownstreamResources) == 0 {
		return nil
	}
	if s.signingAlg != JWTAlgEdDSA && s.signingAlg != JWTAlgES256 {
		return errors.New("OAUTH_MCP_RESOURCES needs asymmetric signing (OAUTH_JWT_SIGNING_ALG EdDSA or ES256): downstreams verify through the JWKS")
	}
	seen := map[string]bool{}
	bridgeReadFound := false
	for _, d := range s.DownstreamResources {
		r := d.Resource
		u, err := url.Parse(r)
		if r == "" || err != nil || !u.IsAbs() || u.Scheme != "https" || u.Host == "" || u.Fragment != "" || strings.Contains(r, "#") {
			return fmt.Errorf("OAUTH_MCP_RESOURCES entry %q must be an absolute https URL without a fragment", r)
		}
		n := normalizeIssuer(r)
		switch {
		case s.namesThisAPI(n):
			return fmt.Errorf("OAUTH_MCP_RESOURCES entry %q names this API (its audience, base URL or /mcp endpoint)", r)
		case s.SupportResource != "" && n == normalizeIssuer(s.SupportResource):
			return fmt.Errorf("OAUTH_MCP_RESOURCES entry %q equals OAUTH_SUPPORT_RESOURCE", r)
		case s.GlovoResource != "" && n == normalizeIssuer(s.GlovoResource):
			return fmt.Errorf("OAUTH_MCP_RESOURCES entry %q equals GLOVO_MCP_RESOURCE", r)
		case s.GlovoLinkResource != "" && n == normalizeIssuer(s.GlovoLinkResource):
			return fmt.Errorf("OAUTH_MCP_RESOURCES entry %q equals GLOVO_LINK_RESOURCE", r)
		case seen[n]:
			return fmt.Errorf("OAUTH_MCP_RESOURCES lists %q twice", r)
		}
		seen[n] = true
		if d.AdminOnly && s.IsAdminPrincipal == nil {
			return fmt.Errorf("OAUTH_MCP_RESOURCES entry %q is admin_only but no admin principals are configured", r)
		}
		if d.BridgeRead != nil {
			p := d.BridgeRead
			if bridgeReadFound || d.AdminOnly || n == normalizeIssuer(ConnectResource) ||
				u.RawQuery != "" || u.ForceQuery || u.User != nil ||
				!ValidPrincipalID(p.OwnerPrincipal) || boundedClientID(p.ClientID) == "" ||
				!s.CIMDAdvertised() || !s.IsCIMDClient(p.ClientID) {
				return fmt.Errorf("OAUTH_MCP_RESOURCES entry %q has an invalid bridge_read policy", r)
			}
			bridgeReadFound = true
		}
	}
	return nil
}

func (s *OAuthServer) bridgeReadPolicy(resource string) *BridgeReadPolicy {
	d, _ := s.downstreamResource(normalizeIssuer(resource))
	return d.BridgeRead
}

// BridgeReadEnabled reports whether OAuth discovery should advertise bridge:read.
func (s *OAuthServer) BridgeReadEnabled() bool {
	for _, resource := range s.DownstreamResources {
		if resource.BridgeRead != nil {
			return true
		}
	}
	return false
}

// CheckBridgeReadRequest checks the optional resource-specific scope and exact client.
// Other resources keep the legacy handling of requested scopes, which ignores
// them, with one exception: a request for nothing but bridge:read is refused.
// bridge:read next to other names is ignored too, since a client may ask for
// every scope in scopes_supported.
func (s *OAuthServer) CheckBridgeReadRequest(resource, clientID string, scopes []string) error {
	p := s.bridgeReadPolicy(resource)
	if p == nil {
		if s.BridgeReadEnabled() && onlyBridgeRead(scopes) {
			return ErrInvalidScope
		}
		return nil
	}
	if clientID != p.ClientID || !s.IsCIMDClient(clientID) {
		return ErrInvalidClient
	}
	// Scope values are space-delimited lists (RFC 6749 section 3.3): an
	// empty list asks for the default, which is bridge:read here.
	if len(strings.Fields(strings.Join(scopes, " "))) > 0 && !onlyBridgeRead(scopes) {
		return ErrInvalidScope
	}
	return nil
}

// onlyBridgeRead reports whether scopes name bridge:read and nothing else.
func onlyBridgeRead(scopes []string) bool {
	names := strings.Fields(strings.Join(scopes, " "))
	for _, name := range names {
		if name != BridgeReadScope {
			return false
		}
	}
	return len(names) > 0
}

func (s *OAuthServer) checkBridgeReadGrant(resource, principalID, clientID, method string, scopes []string) error {
	if err := s.CheckBridgeReadRequest(resource, clientID, scopes); err != nil {
		return err
	}
	p := s.bridgeReadPolicy(resource)
	if p == nil {
		return nil
	}
	if method != cimd.AuthMethodPrivateKeyJWT {
		return ErrInvalidClient
	}
	if principalID != p.OwnerPrincipal {
		return ErrDownstreamPrincipal
	}
	return nil
}

// bridgeGrantPrefix tags the resource a refresh session stores for a grant
// whose consent was for bridge:read: "bridge:read <resource>". The scope is
// thus bound to the grant, in the existing column, rather than re-derived
// from whatever policy the resource has at refresh. A build that predates
// the tag cannot resolve the tagged value as a resource and refuses the
// session (invalid_target, without spending it), so a rollback fails closed.
const bridgeGrantPrefix = BridgeReadScope + " "

// grantResource is the resource a code or refresh session stores for a
// grant on resource, tagged when the grant is a Bridge one.
func grantResource(resource string, bridge bool) string {
	if bridge {
		return bridgeGrantPrefix + resource
	}
	return resource
}

// splitGrantResource undoes grantResource. Every untagged value, which is
// every session issued before the tag or for another resource, comes back
// as it was.
func splitGrantResource(stored string) (resource string, bridge bool) {
	if r, ok := strings.CutPrefix(stored, bridgeGrantPrefix); ok {
		return r, true
	}
	return stored, false
}

// errBridgeGrantChanged refuses a grant whose bound scope no longer matches
// its resource: a grant made without bridge:read on a resource that has a
// Bridge policy now, or a Bridge grant whose policy (or resource) was
// removed. Either takes fresh consent; it maps to invalid_grant.
var errBridgeGrantChanged = errors.New("the grant's scope does not match its resource's current policy")

// ConsentScope is the scope a consent for resource asks the human for, read
// from the resource's policy when the consent page is drawn: BridgeReadScope
// for a resource with a Bridge policy, else "" (the legacy grant).
func (s *OAuthServer) ConsentScope(resource string) string {
	if s.bridgeReadPolicy(resource) != nil {
		return BridgeReadScope
	}
	return ""
}

// ErrConsentScopeChanged refuses a consent decision whose recorded scope is
// not the one the resource's policy asks for now: the policy was added or
// removed while the page was open, or the record predates the scope (it
// has none) and the resource now needs bridge:read. The human must start
// the authorization again and see what is asked.
var ErrConsentScopeChanged = errors.New("the access requested changed since the consent page was shown")

// CheckConsentScope is checked when a consent is approved, before any code
// or grant is written. A consent for a resource without a Bridge policy,
// recorded without a scope, always passes, as it did before.
func (s *OAuthServer) CheckConsentScope(resource, scope string) error {
	if scope != "" && scope != BridgeReadScope {
		return ErrConsentScopeChanged
	}
	if s.ConsentScope(resource) != scope {
		return ErrConsentScopeChanged
	}
	return nil
}

// checkBridgeGrantBinding refuses a grant on resource whose consent did
// (bridge) or did not include bridge:read unless the resource's current
// policy agrees. A grant for any resource without a Bridge policy, made
// without bridge:read, always passes.
func (s *OAuthServer) checkBridgeGrantBinding(resource string, bridge bool) error {
	if (s.bridgeReadPolicy(resource) != nil) != bridge {
		return errBridgeGrantChanged
	}
	return nil
}

// downstreamResource returns the registry entry whose resource equals the
// normalized value n.
func (s *OAuthServer) downstreamResource(n string) (DownstreamResource, bool) {
	for _, d := range s.DownstreamResources {
		if n == normalizeIssuer(d.Resource) {
			return d, true
		}
	}
	return DownstreamResource{}, false
}

// audNamesDownstream reports whether any aud value is a downstream resource.
func (s *OAuthServer) audNamesDownstream(a audience) bool {
	for _, v := range a {
		if _, ok := s.downstreamResource(normalizeIssuer(v)); ok {
			return true
		}
	}
	return false
}

// checkDownstreamPrincipal refuses to mint aud for principalID when aud is a
// downstream resource the principal may not hold. A downstream keys its
// user by principal, so a token without one is refused too. It returns
// whether aud is a downstream resource.
func (s *OAuthServer) checkDownstreamPrincipal(aud, principalID string) (bool, error) {
	d, ok := s.downstreamResource(normalizeIssuer(aud))
	if !ok {
		return false, nil
	}
	if principalID == "" || !ValidPrincipalID(principalID) {
		return true, fmt.Errorf("%w: no principal", ErrDownstreamPrincipal)
	}
	if d.AdminOnly && (s.IsAdminPrincipal == nil || !s.IsAdminPrincipal(principalID)) {
		return true, fmt.Errorf("%w: %s is admin-only", ErrDownstreamPrincipal, d.Resource)
	}
	return true, nil
}
