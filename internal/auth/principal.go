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
	"context"
	"errors"
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
)

// Canonical principals, phase 1 (mctl-api#373).
//
// Every authenticated caller also carries an opaque, mctl-api-issued
// principal id (prn_<ulid>), resolved from the external identity the caller
// proved: never from a login's spelling. Phase 1 only RECORDS it. Nothing
// authorizes on it yet; User.ID and User.Groups still decide access. The one
// exception is a disabled principal, which is refused at authentication.

// External identity providers.
const (
	// ProviderGitHub: subject is the numeric GitHub user id. The login is
	// display only, because logins can be renamed and then reused.
	ProviderGitHub = "github"
	// ProviderGoogle: subject is the Google account's OIDC subject, which
	// never changes or moves to another account (mctl-api#1079). Only a
	// customers-organization ZITADEL token whose identity hook proved it
	// yields one; no provider may mint into it.
	ProviderGoogle = "google"
	// ProviderDex: issuer is the token's iss, subject its sub.
	ProviderDex = "dex"
	// ProviderService: subject is "mctl-agent", "surface:<name>", the usage
	// writer "service:mctl-agents-usage", the evidence writer
	// "service:mctl-agents-evidence" or the registry publisher
	// "service:mctl-agents-registry-publisher".
	ProviderService = "service"
	// ProviderDev: the dev-mode caller (AUTH_REQUIRED=false) only.
	ProviderDev = "dev"
	// ProviderAgent: subject is "agent:<name>" (mctl-api#376). Reserved in
	// the federation registry (federation.go's reservedProviderNames) so no
	// configured external provider can mint into this namespace; the only
	// producer is an agent run token resolved by auth.Middleware.
	ProviderAgent = "agent"
	// ProviderGitHubActions: subject is the immutable numeric repository id
	// of a GitHub Actions OIDC token, display "ci:<owner>/<repo>"
	// (mctl-api#530). Reserved like ProviderAgent: only the dedicated
	// provider in provider_github_actions.go may mint into it.
	ProviderGitHubActions = "github-actions"
	// ProviderPrincipal: subject is a canonical principal id that a local
	// OAuth token was minted for, a principal with no GitHub login
	// (mctl-api#377, principal mode). Reserved: no provider may mint into
	// it, since userFromVerified takes its subject as the principal itself.
	ProviderPrincipal = "principal"
)

// Principal kinds.
const (
	KindHuman   = "human"
	KindAgent   = "agent"
	KindService = "service"
)

// Identity is what authentication proved about a caller, in the form the
// principal store keys on.
type Identity struct {
	Provider string
	Issuer   string
	Subject  string
	// Display is informational (a login, a preferred_username). It is never
	// used to decide which principal an identity belongs to, except for the
	// GitHub login-only case below.
	Display string
	Kind    string
	// Customer is set only on a ZITADEL identity of the customers
	// organization (customer.go). The resolver then keys the principal on
	// the GitHub id or Google subject it carries and links this identity to
	// it, instead of provisioning a principal for the ZITADEL subject.
	Customer *CustomerProof
}

// GitHubLoginOnly reports an identity whose GitHub login was proven earlier
// (a local OAuth JWT minted after the GitHub callback, or a relayed human),
// but whose numeric id is not at hand. The resolver maps it through the
// login recorded for a known GitHub identity, or asks GitHub for the id.
func (i Identity) GitHubLoginOnly() bool {
	return i.Provider == ProviderGitHub && i.Subject == "" && i.Display != ""
}

// PrincipalResolver maps a proven identity to its canonical principal id,
// provisioning one where the rules allow it.
type PrincipalResolver interface {
	ResolvePrincipal(ctx context.Context, id Identity) (string, error)
}

var (
	// ErrPrincipalDisabled: the identity belongs to a disabled principal.
	// Refused at authentication already in phase 1.
	ErrPrincipalDisabled = errors.New("principal is disabled")
	// ErrIdentityRefused: an identity no rule may provision, such as the
	// dev identity when authentication is required.
	ErrIdentityRefused = errors.New("identity is not accepted")
)

// PrincipalID is the caller's canonical principal id, or "" when it could
// not be resolved (phase 1 degrades rather than refusing; see
// AttachPrincipal).
func (u *User) PrincipalID() string {
	if u == nil {
		return ""
	}
	return u.principalID
}

// ViaPrincipalID is the principal of the surface that relayed this request,
// or "" when the caller acted directly.
func (u *User) ViaPrincipalID() string {
	if u == nil {
		return ""
	}
	return u.viaPrincipalID
}

// Identity is the external identity this caller proved, and false when it
// proved none the principal model records.
func (u *User) Identity() (Identity, bool) {
	switch {
	case u == nil:
		return Identity{}, false
	case u.agent != "":
		// Checked first, ahead of every other discriminator (mctl-api#376
		// tasks.md A1): NewAgentUser never sets service/surface/usageWriter,
		// so this case is unreachable together with any of them today, but
		// ordering it first keeps that a property of this switch rather
		// than an assumption about how the constructors behave.
		return Identity{Provider: ProviderAgent, Subject: u.ID, Display: u.agent, Kind: KindAgent}, true
	case u.service:
		return Identity{Provider: ProviderService, Subject: ServiceUserID, Display: ServiceUserID, Kind: KindService}, true
	case u.surface != "":
		return Identity{Provider: ProviderService, Subject: u.ID, Display: u.ID, Kind: KindService}, true
	case u.usageWriter:
		return Identity{Provider: ProviderService, Subject: UsageWriterUserID, Display: UsageWriterUserID, Kind: KindService}, true
	case u.evidenceWriter:
		return Identity{Provider: ProviderService, Subject: EvidenceWriterUserID, Display: EvidenceWriterUserID, Kind: KindService}, true
	case u.glovoWorker:
		return Identity{Provider: ProviderService, Subject: GlovoWorkerUserID, Display: GlovoWorkerUserID, Kind: KindService}, true
	case u.glovoFacade:
		return Identity{Provider: ProviderService, Subject: GlovoFacadeUserID, Display: GlovoFacadeUserID, Kind: KindService}, true
	case u.glovoControlWorker:
		return Identity{Provider: ProviderService, Subject: GlovoControlWorkerUserID, Display: GlovoControlWorkerUserID, Kind: KindService}, true
	case u.registryPublisher:
		return Identity{Provider: ProviderService, Subject: RegistryPublisherUserID, Display: RegistryPublisherUserID, Kind: KindService}, true
	case u.supportIncidentProducer:
		return Identity{Provider: ProviderService, Subject: SupportIncidentProducerUserID, Display: SupportIncidentProducerUserID, Kind: KindService}, true
	case u.dialogsStatus:
		return Identity{Provider: ProviderService, Subject: DialogsStatusUserID, Display: DialogsStatusUserID, Kind: KindService}, true
	case u.securityProvider != "":
		return Identity{Provider: ProviderService, Subject: u.ID, Display: u.ID, Kind: KindService}, true
	case u.orchestratorDevLoop:
		return Identity{Provider: u.oidcProviderName, Issuer: u.oidcIssuer, Subject: u.oidcSubject, Display: OrchestratorDevLoopUserID, Kind: KindService}, true
	case u.bridgeProvider != "":
		return Identity{Provider: ProviderService, Subject: u.ID, Display: u.ID, Kind: KindService}, true
	case u.ci:
		return Identity{Provider: ProviderGitHubActions, Issuer: GitHubActionsIssuer, Subject: u.ciRepositoryID, Display: u.ID, Kind: KindService}, true
	case u.dev:
		return Identity{Provider: ProviderDev, Subject: u.ID, Display: u.ID, Kind: KindHuman}, true
	case u.dexSubject != "":
		return Identity{Provider: ProviderDex, Issuer: u.dexIssuer, Subject: u.dexSubject, Display: u.ID, Kind: KindHuman}, true
	case u.oidcSubject != "":
		return Identity{Provider: u.oidcProviderName, Issuer: u.oidcIssuer, Subject: u.oidcSubject, Display: u.ID, Kind: u.oidcKind, Customer: u.oidcCustomer}, true
	case u.githubLogin && u.githubID > 0:
		return Identity{Provider: ProviderGitHub, Subject: strconv.FormatInt(u.githubID, 10), Display: u.ID, Kind: KindHuman}, true
	case u.githubLogin:
		return Identity{Provider: ProviderGitHub, Display: u.ID, Kind: KindHuman}, true
	case u.tokenPrincipal:
		// A principal with no GitHub login, proven by a local token minted
		// for it (principal mode only).
		return Identity{Provider: ProviderPrincipal, Subject: u.principalID, Display: u.ID, Kind: KindHuman}, true
	}
	return Identity{}, false
}

// AttachPrincipal resolves u's principal and records it on u. A nil resolver
// or a caller with no recordable identity leaves u unchanged.
//
// ErrPrincipalDisabled and ErrIdentityRefused are returned as they are, for
// the caller to refuse the request. Any other error means the principal
// could not be resolved (the store is unavailable, GitHub did not answer):
// the caller proceeds without a principal id, because in phase 1 nothing
// authorizes on it.
func AttachPrincipal(ctx context.Context, pr PrincipalResolver, u *User) error {
	if u == nil {
		return nil
	}
	err := attachPrincipalID(ctx, pr, u)
	u.principalUnresolved = err != nil && !errors.Is(err, ErrPrincipalDisabled) && !errors.Is(err, ErrIdentityRefused)
	return err
}

// PrincipalUnresolved reports that this caller's principal could not be
// resolved because the principal store did not answer (AttachPrincipal
// degraded), as opposed to a caller that has no principal to resolve.
func (u *User) PrincipalUnresolved() bool {
	return u != nil && u.principalUnresolved
}

func attachPrincipalID(ctx context.Context, pr PrincipalResolver, u *User) error {
	if u.tokenPrincipal {
		return checkTokenPrincipal(ctx, pr, u)
	}
	if pr == nil {
		return nil
	}
	id, ok := u.Identity()
	if !ok {
		return nil
	}
	principal, err := pr.ResolvePrincipal(ctx, id)
	if err != nil {
		return err
	}
	u.principalID = principal
	if u.tokenPID != "" && u.tokenPID != principal {
		tokenPrincipalMismatch.Inc()
	}
	return nil
}

// PrincipalChecker reports whether a principal a token names may still act:
// nil when it is active, ErrPrincipalDisabled when disabled (a merged-away
// principal is disabled), ErrIdentityRefused when no such principal exists,
// any other error when it could not be read.
type PrincipalChecker interface {
	CheckPrincipal(ctx context.Context, principalID string) error
}

// HumanPrincipalChecker is PrincipalChecker for a principal that must also
// be a human: a principal of another kind is ErrIdentityRefused.
type HumanPrincipalChecker interface {
	CheckHumanPrincipal(ctx context.Context, principalID string) error
}

// checkTokenPrincipal keeps the principal a local token was minted for only
// if it is still active. On any failure the principal is cleared, so the
// caller carries none and principal mode refuses it: a token's claim is
// never trusted unchecked.
func checkTokenPrincipal(ctx context.Context, pr PrincipalResolver, u *User) error {
	checker, ok := pr.(PrincipalChecker)
	if !ok {
		u.principalID = ""
		return errors.New("no principal store to check the token's principal against")
	}
	if err := checker.CheckPrincipal(ctx, u.principalID); err != nil {
		u.principalID = ""
		return err
	}
	return nil
}

// tokenPrincipalMismatch counts local tokens whose pid claim names another
// principal than the one their identity resolves to. Outside principal mode
// only, where the claim is not used: it must stay at zero before the
// switch makes the claim the authority.
var tokenPrincipalMismatch = prometheus.NewCounter(prometheus.CounterOpts{
	Name: "oauth_token_principal_mismatch_total",
	Help: "Local OAuth tokens whose pid claim differs from the principal their identity resolves to (outside principal mode).",
})

func init() { prometheus.MustRegister(tokenPrincipalMismatch) }
