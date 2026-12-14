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

// federation_config.go parses MCTL_OIDC_PROVIDERS and builds the legacy Dex
// shim (design.md "Configuration and swappability", "Cut-over"). Called from
// cmd/api/main.go's loadConfig/config.validate (shape validation, in the
// style of OAUTH_PREREGISTERED_CLIENTS) and from main() itself to build the
// real Registry passed to Middleware via WithFederationRegistry.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"

	"github.com/mctlhq/mctl-api/internal/surfaceid"
)

// OIDCProviderConfigEntry is one entry of the MCTL_OIDC_PROVIDERS JSON array
// (design.md "Configuration and swappability").
type OIDCProviderConfigEntry struct {
	Name                string   `json:"name"`
	Issuer              string   `json:"issuer"`
	Audiences           []string `json:"audiences"`
	AudienceEnforcement string   `json:"audience_enforcement,omitempty"`
	SubjectClaim        string   `json:"subject_claim,omitempty"`
	DisplayClaims       []string `json:"display_claims,omitempty"`
	GroupsClaim         string   `json:"groups_claim,omitempty"`
	Kind                string   `json:"kind,omitempty"`
	// GrantGroups opts this entry's groups claim into User.Groups (tenant
	// access). Unset means false: see OIDCProviderSpec.GrantGroups. A
	// pointer so BuildFederationRegistry can refuse it on the trusted Dex
	// slot, where it would not apply, rather than silently ignore an
	// explicit "grant_groups": false there.
	GrantGroups *bool `json:"grant_groups,omitempty"`
	// CustomersOrgID names the ZITADEL organization of self-service
	// customers (OIDCProviderSpec.CustomersOrgID).
	CustomersOrgID string `json:"customers_org_id,omitempty"`
	// SubjectAudiences grants extra accepted audiences to single subjects
	// (OIDCProviderSpec.SubjectAudiences).
	SubjectAudiences map[string][]string `json:"subject_audiences,omitempty"`
	// ServiceSubjects maps exact machine subjects to the one audience each
	// must present, and resolves them to kind service on this otherwise
	// human entry (OIDCProviderSpec.ServiceSubjects).
	ServiceSubjects ServiceSubjects `json:"service_subjects,omitempty"`
}

// ServiceSubjects is the service_subjects value. It decodes like a
// map[string]string but refuses a repeated key, which encoding/json would
// resolve silently to the last one.
type ServiceSubjects map[string]string

// UnmarshalJSON decodes a JSON object of string values, refusing duplicate
// keys, null and any other shape.
func (s *ServiceSubjects) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("service_subjects must be an object of subject to audience")
	}
	out := ServiceSubjects{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := kt.(string)
		var aud string
		if err := dec.Decode(&aud); err != nil {
			return fmt.Errorf("service_subjects audience for a subject must be a string: %w", err)
		}
		if _, dup := out[key]; dup {
			return fmt.Errorf("service_subjects lists subject %q twice", key)
		}
		out[key] = aud
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	*s = out
	return nil
}

func (e OIDCProviderConfigEntry) spec() OIDCProviderSpec {
	return OIDCProviderSpec{
		Name:                e.Name,
		Issuer:              e.Issuer,
		Audiences:           e.Audiences,
		AudienceEnforcement: AudienceEnforcement(e.AudienceEnforcement),
		SubjectClaim:        e.SubjectClaim,
		DisplayClaims:       e.DisplayClaims,
		GroupsClaim:         e.GroupsClaim,
		Kind:                e.Kind,
		GrantGroups:         e.GrantGroups != nil && *e.GrantGroups,
		CustomersOrgID:      e.CustomersOrgID,
		SubjectAudiences:    e.SubjectAudiences,
		ServiceSubjects:     e.ServiceSubjects,
	}
}

// zitadelOrgIDRE is the shape of a ZITADEL resource id.
var zitadelOrgIDRE = regexp.MustCompile(`^[0-9]{1,32}$`)

// ValidZitadelID reports whether s has the shape of a ZITADEL resource id
// (an organization, an IdP). Anything else must never reach a scope
// string, where a space would add a scope of its own.
func ValidZitadelID(s string) bool { return zitadelOrgIDRE.MatchString(s) }

// ParseOIDCProviders decodes and validates the MCTL_OIDC_PROVIDERS value.
// Unset or blank means no explicitly configured providers -- only the legacy
// Dex shim applies. A malformed value, an entry with no name/issuer/
// audiences, an invalid audience_enforcement, a name colliding with a
// reserved name or a registered surface, or two entries sharing a name or a
// normalized issuer all refuse with an error naming the offending entry
// (requirements.md "Issuer and audience validation", "Registry and
// routing").
func ParseOIDCProviders(raw string) ([]OIDCProviderConfigEntry, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if raw == "null" {
		// Decodes to a nil slice and would read as "no providers"; far more
		// likely a templating accident than a decision (same reasoning as
		// OAUTH_PREREGISTERED_CLIENTS, main.go's parsePreregisteredClients).
		return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: null is not a provider list (unset the variable for none)")
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var out []OIDCProviderConfigEntry
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: trailing data after the JSON array")
	}

	seenNames := map[string]bool{}
	seenIssuers := map[string]string{}
	for i := range out {
		e := &out[i]
		if e.Name == "" {
			return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: an entry has no name")
		}
		if e.Issuer == "" {
			return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q has no issuer", e.Name)
		}
		if len(e.Audiences) == 0 {
			return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q has no audiences (required; the SkipClientIDCheck branch is not reachable from this variable)", e.Name)
		}
		switch AudienceEnforcement(e.AudienceEnforcement) {
		case "", AudienceEnforce, AudienceAudit:
		default:
			return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q has invalid audience_enforcement %q (must be \"audit\" or \"enforce\")", e.Name, e.AudienceEnforcement)
		}
		switch e.Kind {
		case "", KindHuman, KindAgent, KindService:
		default:
			return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q has invalid kind %q (must be %q, %q, or %q)", e.Name, e.Kind, KindHuman, KindAgent, KindService)
		}
		if e.CustomersOrgID != "" && (!zitadelOrgIDRE.MatchString(e.CustomersOrgID) || (e.Kind != "" && e.Kind != KindHuman)) {
			return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q has customers_org_id %q: it must be a ZITADEL organization id on a human entry", e.Name, e.CustomersOrgID)
		}
		if reservedProviderNames[e.Name] {
			return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q uses reserved provider name %q", e.Name, e.Name)
		}
		if err := validSubjectAudiences(e); err != nil {
			return nil, err
		}
		if err := validServiceSubjects(e); err != nil {
			return nil, err
		}
		if surfaceid.IsSurface(e.Name) {
			return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q collides with a registered surface name", e.Name)
		}
		if seenNames[e.Name] {
			return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: provider name %q listed twice", e.Name)
		}
		seenNames[e.Name] = true
		iss := normalizeIssuer(e.Issuer)
		if other, dup := seenIssuers[iss]; dup {
			return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: entries %q and %q both claim issuer %q", other, e.Name, iss)
		}
		seenIssuers[iss] = e.Name
	}
	// One service subject, one entry: the same id listed on two entries would
	// be two trust decisions about one machine user.
	serviceOwner := map[string]string{}
	for i := range out {
		for subject := range out[i].ServiceSubjects {
			if other, dup := serviceOwner[subject]; dup && other != out[i].Name {
				return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: service subject %q is listed on both entry %q and entry %q", subject, other, out[i].Name)
			}
			serviceOwner[subject] = out[i].Name
		}
	}
	return out, nil
}

// validSubjectAudiences refuses a subject_audiences map that would widen
// more than one named subject or never match: an empty map, an empty or
// padded subject, an empty list, an empty or padded audience, or a subject
// claim other than sub. Not on the "dex" slot, whose audience handling is
// the legacy shim's.
func validSubjectAudiences(e *OIDCProviderConfigEntry) error {
	if e.SubjectAudiences == nil {
		return nil
	}
	if e.Name == ProviderDex {
		return fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q may not set subject_audiences", e.Name)
	}
	if len(e.SubjectAudiences) == 0 {
		return fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q has an empty subject_audiences (omit it instead)", e.Name)
	}
	if c := strings.TrimSpace(e.SubjectClaim); c != "" && c != "sub" {
		// The map is keyed by the subject claim. Only `sub` is the issuer's
		// immutable identifier; a claim like email or preferred_username can
		// be taken by another user, who would inherit the extra audience.
		return fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q may set subject_audiences only with the default subject claim sub", e.Name)
	}
	for subject, auds := range e.SubjectAudiences {
		if strings.TrimSpace(subject) == "" || subject != strings.TrimSpace(subject) {
			return fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q has a subject_audiences key that is empty or padded", e.Name)
		}
		if len(auds) == 0 {
			return fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q grants subject %q no audience", e.Name, subject)
		}
		for _, a := range auds {
			if strings.TrimSpace(a) == "" || a != strings.TrimSpace(a) {
				// Matched exactly against the token's aud: a padded value
				// would pass here and never match at runtime.
				return fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q grants subject %q an empty or padded audience", e.Name, subject)
			}
		}
	}
	return nil
}

// validServiceSubjects refuses a service_subjects map that is empty, names a
// subject or audience that is empty, padded or a wildcard, sits on the dex
// slot, a non-human entry (already something else) or an entry with a mutable
// subject claim, or lists a subject that subject_audiences also lists. It
// does NOT refuse customers_org_id on the same entry (owner decision
// 2026-11-17): a listed service subject skips the customers checks, every
// other subject keeps them (OIDCProviderSpec.ServiceSubjects). A "null"
// value already failed decoding.
func validServiceSubjects(e *OIDCProviderConfigEntry) error {
	if e.ServiceSubjects == nil {
		return nil
	}
	if e.Name == ProviderDex {
		return fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q may not set service_subjects", e.Name)
	}
	if len(e.ServiceSubjects) == 0 {
		return fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q has an empty service_subjects (omit it instead)", e.Name)
	}
	if e.Kind != "" && e.Kind != KindHuman {
		return fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q has kind %q: service_subjects applies only to a human entry", e.Name, e.Kind)
	}
	if c := strings.TrimSpace(e.SubjectClaim); c != "" && c != "sub" {
		return fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q may set service_subjects only with the default subject claim sub", e.Name)
	}
	for subject, aud := range e.ServiceSubjects {
		if strings.TrimSpace(subject) == "" || subject != strings.TrimSpace(subject) {
			return fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q has a service_subjects key that is empty or padded", e.Name)
		}
		if strings.ContainsAny(subject, "*?[") {
			return fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q has a service_subjects key with a wildcard character: exact subjects only", e.Name)
		}
		if strings.TrimSpace(aud) == "" || aud != strings.TrimSpace(aud) {
			return fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q pins service subject %q to an empty or padded audience", e.Name, subject)
		}
		if _, both := e.SubjectAudiences[subject]; both {
			return fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q lists subject %q in both subject_audiences and service_subjects", e.Name, subject)
		}
	}
	return nil
}

// FederationProvidersConfig groups the raw inputs BuildFederationRegistry
// needs beyond the already-constructed validator/oauth server: the legacy
// Dex env vars and the new MCTL_OIDC_PROVIDERS value.
type FederationProvidersConfig struct {
	OIDCProvidersRaw string
	DexIssuerURL     string
	DexClientID      string
	// GitHubActionsRaw is MCTL_GITHUB_ACTIONS_OIDC (mctl-api#530). Unset
	// leaves the GitHub Actions provider unregistered.
	GitHubActionsRaw string
	// CustomersGoogleOrgID is the customers organization whose Google IdP is
	// configured (mctl-api#1079), or "". Only the MCTL_OIDC_PROVIDERS entry
	// with that customers_org_id accepts Google customer tokens.
	CustomersGoogleOrgID string
}

// BuildFederationRegistry builds the full production Registry: the three
// static-secret providers, the local-OAuth provider (if oauth is non-nil),
// the GitHub PAT provider (if validator is non-nil), every explicit
// MCTL_OIDC_PROVIDERS entry, and -- unless an explicit entry already claims
// the Dex issuer -- the legacy Dex shim synthesized from
// DexIssuerURL/DexClientID (requirements.md "IF an explicit provider entry
// claims the same issuer as the legacy Dex shim").
//
// A malformed MCTL_OIDC_PROVIDERS value, or a registry invariant violated by
// the combined provider set (duplicate name/issuer, a reserved name, a
// surfaceid collision, more than one opaque provider), is returned as an
// error -- these are the conditions requirements.md says must refuse boot.
// A single OIDC provider entry (explicit or the legacy shim) that cannot
// reach its issuer over the network at boot is NOT one of them: it is
// logged and that one provider is simply omitted, the same graceful
// degradation cmd/api/main.go already gives Dex today
// (main.go:97-107 "A Dex init failure only logs a warning").
func BuildFederationRegistry(ctx context.Context, cfg FederationProvidersConfig, validator *GitHubValidator, resolver TenantResolver, oauth *OAuthServer) (*Registry, error) {
	entries, err := ParseOIDCProviders(cfg.OIDCProvidersRaw)
	if err != nil {
		return nil, err
	}
	ghActions, err := ParseGitHubActionsOIDC(cfg.GitHubActionsRaw)
	if err != nil {
		return nil, err
	}

	surfaces := surfaceTokens()
	usageWriter := usageWriterToken()
	evidenceWriter := evidenceWriterToken()
	registryPublisher := registryPublisherToken()
	supportProducer := supportIncidentProducerToken()
	dialogsStatusToken, dialogsStatusTeams := dialogsStatusConfig()
	securityProviders := securityProviderTokens()
	bridgeProviders := bridgeProviderTokens()
	glovoWorker := glovoWorkerToken()
	glovoFacade := glovoFacadeToken()
	static := []Provider{
		newServiceTokenProvider(func() string { return strings.TrimSpace(os.Getenv("MCTL_AGENT_SERVICE_TOKEN")) }),
		newSurfaceProvider(func() map[string]string { return surfaces }),
		newUsageWriterProvider(func() string { return usageWriter }),
		newEvidenceWriterProvider(func() string { return evidenceWriter }),
		newRegistryPublisherProvider(func() string { return registryPublisher }),
		newSupportIncidentProducerProvider(func() string { return supportProducer }),
		newDialogsStatusProvider(func() string { return dialogsStatusToken }, func() []string { return dialogsStatusTeams }),
		newSecurityProviderProvider(func() map[string]string { return securityProviders }),
		newBridgeProviderProvider(func() map[string]string { return bridgeProviders }),
		newGlovoWorkerProvider(func() string { return glovoWorker }),
		newGlovoFacadeProvider(func() string { return glovoFacade }),
	}

	var jwtProviders []Provider
	if oauth != nil && oauth.BaseURL != "" {
		jwtProviders = append(jwtProviders, newLocalOAuthProvider(oauth))
	} else if oauth != nil {
		slog.Warn("oauth server has empty BaseURL; local-oauth provider disabled")
	}

	dexIssuer := normalizeIssuer(cfg.DexIssuerURL)
	dexClaimedExplicitly := false
	for i := range entries {
		e := &entries[i]
		// The provider NAME is the identity namespace, so an entry named
		// "dex" replaces the shim whatever its issuer: that is how an
		// operator repoints Dex while existing external_identities rows with
		// provider='dex' keep resolving (docs/federation.md). "dex" is the
		// one name ParseOIDCProviders leaves unreserved for exactly this.
		// An entry under a DIFFERENT name on the Dex issuer is not that
		// replacement: the shim is still synthesized under "dex", and
		// NewRegistry refuses boot with a duplicate-issuer error naming
		// both, rather than silently re-namespacing every Dex identity.
		if e.Name == ProviderDex {
			dexClaimedExplicitly = true
		}
		spec := e.spec()
		spec.CustomersGoogle = cfg.CustomersGoogleOrgID != "" && e.CustomersOrgID == cfg.CustomersGoogleOrgID
		// Unfiltered "admins" (LegacyDexGroups) only for the trusted Dex
		// slot: "dex" on the issuer already configured in DEX_ISSUER_URL.
		// That keeps the documented audit canary (an explicit "dex" entry on
		// the Dex issuer) from silently stripping admin from every Dex
		// caller, while "dex" on any other issuer is a new trust decision
		// and gets the filtered behaviour.
		spec.LegacyDexGroups = e.Name == ProviderDex && dexIssuer != "" && normalizeIssuer(e.Issuer) == dexIssuer
		if spec.LegacyDexGroups && e.GrantGroups != nil {
			// The trusted Dex slot passes its groups unfiltered, admins
			// included, whatever grant_groups says. An explicit value here
			// (most dangerously false) would read as a decision the code
			// does not honour, so it is refused rather than ignored.
			return nil, fmt.Errorf("MCTL_OIDC_PROVIDERS: entry %q is the trusted Dex slot (issuer = DEX_ISSUER_URL), whose groups always pass unfiltered; remove grant_groups from it", e.Name)
		}
		p, err := newOIDCProviderFn(ctx, spec)
		if err != nil {
			slog.Warn("oidc provider init failed; provider disabled", "name", e.Name, "issuer", e.Issuer, "error", err)
			continue
		}
		jwtProviders = append(jwtProviders, p)
	}

	switch {
	case dexIssuer == "":
		// No legacy issuer configured at all: nothing to synthesize.
	case dexClaimedExplicitly:
		slog.Info("dex provider: using explicit MCTL_OIDC_PROVIDERS entry, legacy shim not synthesized", "issuer", cfg.DexIssuerURL)
	default:
		shimSpec := OIDCProviderSpec{Name: ProviderDex, Issuer: cfg.DexIssuerURL, Kind: KindHuman, LegacyDexGroups: true}
		if cfg.DexClientID != "" {
			shimSpec.Audiences = []string{cfg.DexClientID}
			shimSpec.AudienceEnforcement = AudienceEnforce
		} else {
			shimSpec.SkipAudienceCheck = true
			slog.Warn("DEX_CLIENT_ID is empty; dex audience check is skipped (compatibility) -- set DEX_CLIENT_ID to enable it", "issuer", cfg.DexIssuerURL)
		}
		p, err := newOIDCProviderFn(ctx, shimSpec)
		if err != nil {
			slog.Warn("dex OIDC init failed — JWT auth disabled for dex", "issuer", cfg.DexIssuerURL, "error", err)
		} else {
			slog.Info("dex provider: using legacy DEX_ISSUER_URL/DEX_CLIENT_ID shim", "issuer", cfg.DexIssuerURL)
			jwtProviders = append(jwtProviders, p)
		}
	}

	if ghActions != nil {
		// Same degradation as an OIDC entry: an unreachable issuer at boot
		// leaves the provider out, and its tokens are then unclaimed (401).
		p, err := newGitHubActionsProviderFn(ctx, *ghActions)
		if err != nil {
			slog.Warn("github actions provider init failed; provider disabled", "error", err)
		} else {
			slog.Info("github actions provider enabled", "audience", ghActions.Audience, "repository_owners", ghActions.RepositoryOwners, "branches", ghActions.Branches)
			jwtProviders = append(jwtProviders, p)
		}
	}

	var opaque []Provider
	if validator != nil {
		opaque = append(opaque, newGitHubProvider(validator, legacyGroupSource{validator: validator, resolver: resolver}))
	}

	return NewRegistry(static, jwtProviders, opaque)
}
