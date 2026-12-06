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

package api

import (
	"fmt"
	"log/slog"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/mctlhq/mctl-api/internal/auth"
)

// "Google only" on the Glovo resources (stages D and E of the Glovo
// self-service onboarding design, section 5.1, decision D5).
//
// The rule: a code for the Glovo MCP resource or the Glovo link resource is
// issued only to a customers-organization identity proven through Google.
// Shadow mode only writes down what the rule would decide. Enforce mode
// starts the Google customer sign-in directly for these two resources and
// refuses every other sign-in at the upstream callback, before a principal is
// resolved and before a consent page or a code exists. Other resources are
// never looked at.
//
// The token endpoint is not covered: neither a token nor a stored session
// records the provider it was signed in with, so a code or a refresh session
// that existed before enforce was switched on lives out its own lifetime
// (docs/glovo-link-resource.md).

// GlovoGoogleOnlyMode is GLOVO_GOOGLE_ONLY_MODE.
type GlovoGoogleOnlyMode string

const (
	// GlovoGoogleOnlyOff is the default: nothing is evaluated or logged.
	GlovoGoogleOnlyOff GlovoGoogleOnlyMode = "off"
	// GlovoGoogleOnlyShadow evaluates the rule for every Glovo-resource
	// sign-in and logs the decision. It refuses nothing.
	GlovoGoogleOnlyShadow GlovoGoogleOnlyMode = "shadow"
	// GlovoGoogleOnlyEnforce refuses every sign-in on a Glovo resource that
	// is not proven to be a Google customer.
	// cmd/api refuses to boot in this mode when no Google customer could
	// sign in (validateGlovoGoogleOnly).
	GlovoGoogleOnlyEnforce GlovoGoogleOnlyMode = "enforce"
)

// ParseGlovoGoogleOnlyMode reads GLOVO_GOOGLE_ONLY_MODE. Empty is off.
// Anything unknown is an error, so the boot is refused rather than a typo
// quietly read as off.
func ParseGlovoGoogleOnlyMode(s string) (GlovoGoogleOnlyMode, error) {
	switch m := GlovoGoogleOnlyMode(s); m {
	case "":
		return GlovoGoogleOnlyOff, nil
	case GlovoGoogleOnlyOff, GlovoGoogleOnlyShadow, GlovoGoogleOnlyEnforce:
		return m, nil
	default:
		return "", fmt.Errorf("GLOVO_GOOGLE_ONLY_MODE must be off, shadow or enforce, not %q", s)
	}
}

// The provider kinds of a sign-in, as the guard sees them. They say how the
// signed-in identity was proven, which is not the upstream label of the
// sign-in metric.
const (
	// glovoSigninGoogle is a customers-organization identity whose token
	// carries the identity hook's Google proof.
	glovoSigninGoogle = "google"
	// glovoSigninGitHub is a customers-organization identity whose token
	// carries the identity hook's GitHub proof.
	glovoSigninGitHub = "github"
	// glovoSigninStaff is a ZITADEL identity of any other organization:
	// staff and partner accounts. The token does not say how such a user
	// authenticated, so a password, a passkey and an instance-level IdP are
	// all this one kind.
	glovoSigninStaff = "staff"
	// glovoSigninGitHubLegacy is the direct GitHub upstream, which never
	// passes through ZITADEL.
	glovoSigninGitHubLegacy = "github_legacy"
	// glovoSigninUnknown is a provider that could not be determined. It is
	// neither a pass nor a refusal.
	glovoSigninUnknown = "unknown"
)

// The decisions the shadow log carries. Unknown is its own value: a provider
// that could not be observed is never reported as a pass or as a refusal.
const (
	glovoWouldRefuseFalse   = "false"
	glovoWouldRefuseTrue    = "true"
	glovoWouldRefuseUnknown = "unknown"
)

// zitadelSigninProviderKind classifies a completed ZITADEL sign-in.
// customer is the proof readSigninCustomer returned: nil when the verified
// token names another organization.
//
// Without a configured customers organization the callback never reads the
// token's organization, so whether this is a customers identity was not
// observed: unknown, never staff.
func zitadelSigninProviderKind(customersOrgID string, customer *auth.CustomerProof) string {
	switch {
	case customersOrgID == "":
		return glovoSigninUnknown
	case customer == nil:
		return glovoSigninStaff
	case customer.Provider == auth.ProviderGoogle:
		return glovoSigninGoogle
	case customer.Provider == auth.ProviderGitHub:
		return glovoSigninGitHub
	}
	return glovoSigninUnknown
}

// glovoGoogleOnlyWouldRefuse is the rule: only a Google-proven customers
// identity passes. Each known kind is listed, so a kind added later is
// unknown until someone decides it, not a silent pass or refusal.
func glovoGoogleOnlyWouldRefuse(provider string) string {
	switch provider {
	case glovoSigninGoogle:
		return glovoWouldRefuseFalse
	case glovoSigninGitHub, glovoSigninStaff, glovoSigninGitHubLegacy:
		return glovoWouldRefuseTrue
	}
	return glovoWouldRefuseUnknown
}

// maskedPrincipalID is a principal id as the shadow log shows it: the last
// four characters only, enough for an operator who already knows their own
// id to recognise it and not enough to recover one. A value that is not a
// well-formed principal id is never echoed.
func maskedPrincipalID(id string) string {
	switch {
	case id == "":
		return "none"
	case !auth.ValidPrincipalID(id):
		return "invalid"
	}
	return "prn_***" + id[len(id)-4:]
}

var glovoGoogleOnlyShadow = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "oauth_glovo_google_only_shadow_total",
	Help: "Glovo-resource sign-ins evaluated by the Google-only guard in shadow mode, by resource kind, provider kind and the decision it would have made.",
}, []string{"resource", "provider", "would_refuse"})

func init() { prometheus.MustRegister(glovoGoogleOnlyShadow) }

// observeGlovoGoogleOnly records what the Google-only rule would decide for
// a sign-in that is about to be completed. It returns nothing on purpose:
// in shadow mode the caller has no decision to act on. Off, and every
// resource that is not one of the two Glovo resources, do nothing at all.
func (h *Handlers) observeGlovoGoogleOnly(resource, provider, principalID string) {
	if h.opts.GlovoGoogleOnly != GlovoGoogleOnlyShadow {
		return
	}
	kind := h.glovoResourceKind(resource)
	if kind == "" {
		return
	}
	wouldRefuse := glovoGoogleOnlyWouldRefuse(provider)
	glovoGoogleOnlyShadow.WithLabelValues(kind, provider, wouldRefuse).Inc()
	slog.Info("oauth: glovo google-only shadow", "mode", string(GlovoGoogleOnlyShadow),
		"would_refuse", wouldRefuse, "provider", provider, "resource", kind, "principal", maskedPrincipalID(principalID))
}

// glovoResourceKind is "mcp" or "link" for the two Glovo resources and ""
// for every other one.
func (h *Handlers) glovoResourceKind(resource string) string {
	o := h.opts.OAuthServer
	switch {
	case o.IsGlovoFlow(resource):
		return "mcp"
	case o.IsGlovoLinkFlow(resource):
		return "link"
	}
	return ""
}

// glovoGoogleOnlyEnforced is the resource kind the rule is enforced on for
// this request, or "" when nothing is enforced: another resource, or a mode
// other than enforce.
func (h *Handlers) glovoGoogleOnlyEnforced(resource string) string {
	if h.opts.GlovoGoogleOnly != GlovoGoogleOnlyEnforce {
		return ""
	}
	return h.glovoResourceKind(resource)
}

// glovoGoogleRequired is the sign-in metric result of a refusal.
const glovoGoogleRequired = "google_required"

// glovoGoogleRequiredDescription is what the refused person is told.
const glovoGoogleRequiredDescription = "Glovo accepts Google sign-in only: start the connection again and sign in with your Google account"

var glovoGoogleOnlyRefused = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "oauth_glovo_google_only_refused_total",
	Help: "Glovo-resource sign-ins refused by the Google-only guard in enforce mode, by resource kind and provider kind.",
}, []string{"resource", "provider"})

func init() { prometheus.MustRegister(glovoGoogleOnlyRefused) }

// startGlovoGoogleOnly is the upstream of an enforced Glovo authorization:
// the ZITADEL customers sign-in at Google, chosen here from the resource. No
// chooser is drawn and upstream= is not read, so no request can pick another
// way in. ok is false, with the response written, when this server cannot
// offer that sign-in; it never falls back to another one.
func (h *Handlers) startGlovoGoogleOnly(w http.ResponseWriter, redirectURI, state string) (customerIdP string, ok bool) {
	if h.opts.OAuthUpstream.allows(auth.UpstreamZitadel) {
		customerIdP = h.oauthZitadel.customerIdPID(oauthUpstreamCustomerGoogle)
	}
	if customerIdP == "" {
		slog.Error("oauth: glovo google-only is enforced but Google customer sign-in is not available")
		oauthError(w, redirectURI, state, "server_error", "Google sign-in, which Glovo requires, is not available right now")
		return "", false
	}
	return customerIdP, true
}

// refuseGlovoNonGoogle applies the rule to a completed upstream sign-in. It
// reports true, with the refusal written, when the resource is enforced and
// the provider is not proven to be Google: an unknown provider is refused
// like any other, since it was not observed to be Google.
func (h *Handlers) refuseGlovoNonGoogle(w http.ResponseWriter, resource, provider, redirectURI, state string) bool {
	kind := h.glovoGoogleOnlyEnforced(resource)
	if kind == "" || glovoGoogleOnlyWouldRefuse(provider) == glovoWouldRefuseFalse {
		return false
	}
	glovoGoogleOnlyRefused.WithLabelValues(kind, provider).Inc()
	slog.Info("oauth: glovo google-only refused", "provider", provider, "resource", kind)
	oauthError(w, redirectURI, state, "access_denied", glovoGoogleRequiredDescription)
	return true
}
