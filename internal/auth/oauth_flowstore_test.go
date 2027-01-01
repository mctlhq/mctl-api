package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/auth/cimd"
	"github.com/mctlhq/mctl-api/internal/auth/flowstore"
)

// The writer omits Resource for the default API resource and writes it as a
// non-empty string otherwise; both decode as written. Only top-level members
// count towards a duplicate.
func TestDecodeCodeEntryStoredResource(t *testing.T) {
	const valid = `{"ClientID":"c","RedirectURI":"https://client.example/cb","CodeChallenge":"ch"`
	for payload, want := range map[string]string{
		valid + `}`: "",
		valid + `,"Resource":"https://bridge.fixture.invalid/mcp"}`: "https://bridge.fixture.invalid/mcp",
		valid + `,"resource":"https://bridge.fixture.invalid/mcp"}`: "https://bridge.fixture.invalid/mcp",
		valid + `,"Other":{"Resource":"a","resource":"b"}}`:         "",
	} {
		e, err := decodeCodeEntry([]byte(payload))
		if err != nil || e.Resource != want {
			t.Fatalf("decodeCodeEntry(%s) = %q, %v; want %q", payload, e.Resource, err, want)
		}
	}
}

// A code is kept over a refused scope only while its grant could still be
// redeemed with an acceptable one.
func TestCodeGrantStillEligible(t *testing.T) {
	const (
		resource = "https://bridge.fixture.invalid/mcp"
		client   = "https://chatgpt.com/oauth/client.json"
		pkjwt    = cimd.AuthMethodPrivateKeyJWT
	)
	server := func(t *testing.T) *OAuthServer {
		o, _ := newDownstreamServer(t)
		o.CIMD = cimd.NewResolver(cimd.Options{AllowedHosts: []string{"chatgpt.com"}})
		o.DownstreamResources = append(o.DownstreamResources, DownstreamResource{
			Resource:   resource,
			BridgeRead: &BridgeReadPolicy{OwnerPrincipal: testUserPID, ClientID: client},
		})
		return o
	}
	policy := func(o *OAuthServer) *DownstreamResource {
		return &o.DownstreamResources[len(o.DownstreamResources)-1]
	}
	for _, tc := range []struct {
		name   string
		change func(o *OAuthServer, e *authCodeEntry, method *string)
		want   bool
	}{
		{"current Bridge grant", nil, true},
		{"admin-only, owner is an admin", func(o *OAuthServer, e *authCodeEntry, _ *string) {
			policy(o).AdminOnly, policy(o).BridgeRead.OwnerPrincipal, e.PrincipalID = true, testAdminPID, testAdminPID
		}, true},
		{"admin-only, owner is not an admin", func(o *OAuthServer, _ *authCodeEntry, _ *string) {
			policy(o).AdminOnly = true
		}, false},
		{"owner changed", func(o *OAuthServer, _ *authCodeEntry, _ *string) {
			policy(o).BridgeRead.OwnerPrincipal = testAdminPID
		}, false},
		{"no principal", func(_ *OAuthServer, e *authCodeEntry, _ *string) { e.PrincipalID = "" }, false},
		{"policy client changed", func(o *OAuthServer, _ *authCodeEntry, _ *string) {
			policy(o).BridgeRead.ClientID = client + "/other"
		}, false},
		{"no private_key_jwt", func(_ *OAuthServer, _ *authCodeEntry, method *string) { *method = "" }, false},
		{"resource no longer exact", func(_ *OAuthServer, e *authCodeEntry, _ *string) { e.Resource += "/" }, false},
		{"policy removed", func(o *OAuthServer, _ *authCodeEntry, _ *string) { policy(o).BridgeRead = nil }, false},
		{"policy added after consent", func(_ *OAuthServer, e *authCodeEntry, _ *string) { e.Scope = "" }, false},
		{"unknown bound scope", func(_ *OAuthServer, e *authCodeEntry, _ *string) { e.Scope = "mctl" }, false},
		{"default API resource", func(_ *OAuthServer, e *authCodeEntry, method *string) {
			e.Resource, e.Scope, e.PrincipalID, *method = "", "", "", ""
		}, true},
		{"downstream resource without a policy", func(o *OAuthServer, e *authCodeEntry, method *string) {
			policy(o).BridgeRead, e.Scope, *method = nil, "", ""
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := server(t)
			e := authCodeEntry{ClientID: client, PrincipalID: testUserPID, Resource: resource, Scope: BridgeReadScope}
			method := pkjwt
			if tc.change != nil {
				tc.change(o, &e, &method)
			}
			if got := o.codeGrantStillEligible(e, method); got != tc.want {
				t.Fatalf("codeGrantStillEligible = %v, want %v", got, tc.want)
			}
		})
	}
}

// memFlowStore is a shared in-memory flowstore.Store: two OAuthServers
// holding the same instance behave like two replicas on one database.
type memFlowStore struct {
	mu      sync.Mutex
	entries map[string][]byte
	exp     map[string]time.Time
	putErr  error
	takeErr error
}

func newMemFlowStore() *memFlowStore {
	return &memFlowStore{entries: map[string][]byte{}, exp: map[string]time.Time{}}
}

func (m *memFlowStore) Put(_ context.Context, kind, key string, payload []byte, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.putErr != nil {
		return m.putErr
	}
	k := kind + "\x00" + key
	if _, dup := m.entries[k]; dup {
		return errors.New("duplicate key")
	}
	m.entries[k], m.exp[k] = payload, time.Now().Add(ttl)
	return nil
}

func (m *memFlowStore) Take(_ context.Context, kind, key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.takeErr != nil {
		return nil, false, m.takeErr
	}
	k := kind + "\x00" + key
	p, ok := m.entries[k]
	exp := m.exp[k]
	delete(m.entries, k)
	delete(m.exp, k)
	if !ok || !time.Now().Before(exp) {
		return nil, false, nil
	}
	return p, true, nil
}

func (m *memFlowStore) TakeIf(_ context.Context, kind, key string, keep func([]byte) error) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.takeErr != nil {
		return nil, false, m.takeErr
	}
	k := kind + "\x00" + key
	p, ok := m.entries[k]
	live := ok && time.Now().Before(m.exp[k])
	if live {
		if err := keep(p); err != nil {
			return nil, false, err
		}
	}
	delete(m.entries, k)
	delete(m.exp, k)
	return p, live, nil
}

func (m *memFlowStore) PutOnce(_ context.Context, kind, key string, payload []byte, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.putErr != nil {
		return false, m.putErr
	}
	k := kind + "\x00" + key
	if _, ok := m.entries[k]; ok && time.Now().Before(m.exp[k]) {
		return false, nil
	}
	m.entries[k], m.exp[k] = payload, time.Now().Add(ttl)
	return true, nil
}

func (m *memFlowStore) GC(context.Context) error { return nil }

var (
	_ flowstore.Store            = (*memFlowStore)(nil)
	_ flowstore.ConditionalTaker = (*memFlowStore)(nil)
)

// takeOnlyStore hides memFlowStore's TakeIf, like a store that cannot
// decide atomically.
type takeOnlyStore struct{ flowstore.Store }

func twoReplicas(t *testing.T) (a, b *OAuthServer, st *memFlowStore) {
	t.Helper()
	st = newMemFlowStore()
	a, b = newTestOAuthServer(t), newTestOAuthServer(t)
	a.FlowStore, b.FlowStore = st, st
	return a, b, st
}

func TestFlowStorePendingAuthCrossesReplicas(t *testing.T) {
	a, b, _ := twoReplicas(t)
	ctx := context.Background()
	if err := a.StorePendingOIDCAuth(ctx, "z-state", PendingOIDCAuth{
		Upstream: UpstreamZitadel, ClientID: "client-1", RedirectURI: "https://client.example/callback",
		CodeChallenge: "ch", ClientState: "cs", Nonce: "n", Verifier: "v",
	}); err != nil {
		t.Fatalf("StorePendingOIDCAuth: %v", err)
	}
	p, ok, err := b.LoadPendingAuth(ctx, "z-state")
	if err != nil || !ok {
		t.Fatalf("LoadPendingAuth on the other replica = %v, %v; want found", ok, err)
	}
	if p.Upstream != UpstreamZitadel || p.ClientID != "client-1" || p.Nonce != "n" || p.Verifier != "v" || p.ClientState != "cs" {
		t.Fatalf("pending = %+v; fields lost in the round trip", p)
	}
	if _, ok, err := a.LoadPendingAuth(ctx, "z-state"); ok || err != nil {
		t.Fatalf("second load = %v, %v; a state must be consumed once across replicas", ok, err)
	}
}

func TestFlowStoreCodeCrossesReplicas(t *testing.T) {
	a, b, _ := twoReplicas(t)
	code, err := a.IssueCode(context.Background(), "dmitrii", "", "client-1", "https://client.example/callback",
		testPKCEChallenge(t, "verifier-1"), []string{"my-team"})
	if err != nil {
		t.Fatalf("IssueCode: %v", err)
	}
	access, _, err := b.ExchangeCode(context.Background(), code, "verifier-1", "client-1", "https://client.example/callback")
	if err != nil {
		t.Fatalf("ExchangeCode on the other replica: %v", err)
	}
	if got := mustIssuedGroups(t, b, access); len(got) != 1 || got[0] != "my-team" {
		t.Fatalf("groups = %v, want [my-team]", got)
	}
	if _, _, err := a.ExchangeCode(context.Background(), code, "verifier-1", "client-1", "https://client.example/callback"); err == nil ||
		!strings.Contains(err.Error(), "invalid or expired") {
		t.Fatalf("replayed code = %v; want invalid or expired", err)
	}
}

// The principal an authorization code was issued for must survive the trip
// through the shared flow store: a code redeemed on another replica that
// lost it would mint a token principal mode refuses on every request.
func TestFlowStoreCodeCarriesThePrincipalAcrossReplicas(t *testing.T) {
	const prn = "prn_01JTESTAAAAAAAAAAAAAAAAAAA"
	for _, login := range []string{"dmitrii", ""} { // GitHub-linked, then ZITADEL-only
		t.Run(fmt.Sprintf("login=%q", login), func(t *testing.T) {
			a, b, _ := twoReplicas(t)
			a.PrincipalMode, b.PrincipalMode = true, true
			code, err := a.IssueCode(context.Background(), login, prn, "client-1", "https://client.example/callback",
				testPKCEChallenge(t, "verifier-1"), nil)
			if err != nil {
				t.Fatalf("IssueCode: %v", err)
			}
			access, refresh, err := b.ExchangeCode(context.Background(), code, "verifier-1", "client-1", "https://client.example/callback")
			if err != nil {
				t.Fatalf("ExchangeCode on the other replica: %v", err)
			}
			payload, err := verifyJWT(access, b.JWTSecret, b.BaseURL)
			if err != nil || payload.PID != prn {
				t.Fatalf("pid = %q, %v; want %s", payload.PID, err, prn)
			}
			if _, _, err := b.RefreshAccessToken(refresh, "client-1"); err != nil {
				t.Fatalf("the refresh token lost the principal: %v", err)
			}
		})
	}
}

// A store that cannot be read is a server error, never "invalid state" or
// "invalid code": the client must not be told its grant is bad when it was
// the database that failed.
func TestFlowStoreFailuresAreServerErrors(t *testing.T) {
	ctx := context.Background()

	a, _, st := twoReplicas(t)
	st.putErr = errors.New("db down")
	if err := a.StorePendingAuth(ctx, "s", "c", "https://client.example/callback", "ch", ""); !errors.Is(err, ErrServerError) {
		t.Fatalf("StorePendingAuth on put failure = %v; want ErrServerError", err)
	}
	if _, err := a.IssueCode(context.Background(), "u", "", "c", "https://client.example/callback", "ch", nil); !errors.Is(err, ErrServerError) {
		t.Fatalf("IssueCode on put failure = %v; want ErrServerError", err)
	}

	a, _, st = twoReplicas(t)
	st.takeErr = errors.New("db down")
	if _, ok, err := a.LoadPendingAuth(ctx, "s"); ok || !errors.Is(err, ErrServerError) {
		t.Fatalf("LoadPendingAuth on take failure = %v, %v; want ErrServerError", ok, err)
	}
	if _, _, err := a.ExchangeCode(context.Background(), "code", "v", "c", "https://client.example/callback"); !errors.Is(err, ErrServerError) {
		t.Fatalf("ExchangeCode on take failure = %v; want ErrServerError", err)
	}
}

func TestFlowStoreUndecodablePayloadIsServerError(t *testing.T) {
	a, _, st := twoReplicas(t)
	_ = st.Put(context.Background(), flowstore.KindCode, "code", []byte("not json"), time.Minute)
	if _, _, err := a.ExchangeCode(context.Background(), "code", "v", "c", "https://client.example/callback"); !errors.Is(err, ErrServerError) {
		t.Fatalf("ExchangeCode on corrupt payload = %v; want ErrServerError", err)
	}
}

func TestFlowStoreKeepsCodeAndStateApart(t *testing.T) {
	a, _, _ := twoReplicas(t)
	ctx := context.Background()
	code, err := a.IssueCode(context.Background(), "u", "", "c", "https://client.example/callback", "ch", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := a.LoadPendingAuth(ctx, code); ok || err != nil {
		t.Fatalf("a code redeemed as a state = %v, %v; want not found", ok, err)
	}
}

// The client's state is returned byte for byte, even when it is not UTF-8,
// which encoding/json would otherwise rewrite.
func TestFlowStoreClientStateRoundTripsBytes(t *testing.T) {
	a, b, _ := twoReplicas(t)
	ctx := context.Background()
	raw := "st\xff\xfe-\x00ok"
	if err := a.StorePendingOIDCAuth(ctx, "z", PendingOIDCAuth{Upstream: UpstreamZitadel, ClientState: raw}); err != nil {
		t.Fatal(err)
	}
	p, ok, err := b.LoadPendingAuth(ctx, "z")
	if err != nil || !ok || p.ClientState != raw {
		t.Fatalf("ClientState = %q, %v, %v; want %q", p.ClientState, ok, err, raw)
	}
}

// deadlineStore records whether each call's context carried a deadline.
type deadlineStore struct {
	*memFlowStore
	calls   int
	missing []string
}

func (d *deadlineStore) Put(ctx context.Context, kind, key string, p []byte, ttl time.Duration) error {
	d.calls++
	if _, ok := ctx.Deadline(); !ok {
		d.missing = append(d.missing, "put "+kind)
	}
	return d.memFlowStore.Put(ctx, kind, key, p, ttl)
}

func (d *deadlineStore) Take(ctx context.Context, kind, key string) ([]byte, bool, error) {
	d.calls++
	if _, ok := ctx.Deadline(); !ok {
		d.missing = append(d.missing, "take "+kind)
	}
	return d.memFlowStore.Take(ctx, kind, key)
}

func (d *deadlineStore) TakeIf(ctx context.Context, kind, key string, keep func([]byte) error) ([]byte, bool, error) {
	d.calls++
	if _, ok := ctx.Deadline(); !ok {
		d.missing = append(d.missing, "take-if "+kind)
	}
	return d.memFlowStore.TakeIf(ctx, kind, key, keep)
}

// Every shared-store round trip is bounded, even when the caller's context
// has no deadline: a hung database must not hold a sign-in open forever.
func TestFlowStoreCallsAreBounded(t *testing.T) {
	s := newTestOAuthServer(t)
	st := &deadlineStore{memFlowStore: newMemFlowStore()}
	s.FlowStore = st
	ctx := context.Background()
	_ = s.StorePendingAuth(ctx, "s", "client-1", "https://client.example/callback", "ch", "")
	_, _, _ = s.LoadPendingAuth(ctx, "s")
	code, _ := s.IssueCode(ctx, "u", "", "client-1", "https://client.example/callback", testPKCEChallenge(t, "v"), nil)
	if _, _, err := s.ExchangeCode(ctx, code, "v", "client-1", "https://client.example/callback"); err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	// Both directions: every call is checked, and all four reached the store.
	if st.calls != 4 {
		t.Fatalf("store calls = %d, want 4 (two puts, two takes)", st.calls)
	}
	if len(st.missing) != 0 {
		t.Fatalf("store calls without a deadline: %v", st.missing)
	}
}

// takeCodeIf leaves a code unspent when keep refuses it, in memory and in a
// shared store that can decide atomically; a store that cannot spends it.
func TestTakeCodeIfKeepsRefusedCode(t *testing.T) {
	errNo := errors.New("refused")
	for _, mode := range []string{"memory", "shared", "take-only"} {
		t.Run(mode, func(t *testing.T) {
			o := newTestOAuthServer(t)
			switch mode {
			case "shared":
				o.FlowStore = newMemFlowStore()
			case "take-only":
				o.FlowStore = takeOnlyStore{newMemFlowStore()}
			}
			ctx := context.Background()
			code, err := o.IssueCode(ctx, "alice", testUserPID, "c", testRedirect, "ch", nil)
			if err != nil {
				t.Fatal(err)
			}
			_, ok, err := o.takeCodeIf(ctx, code, func(e authCodeEntry) error {
				if e.ClientID != "c" {
					t.Errorf("keep saw client %q", e.ClientID)
				}
				return errNo
			})
			if !errors.Is(err, errNo) || ok {
				t.Fatalf("refused take = %v, %v; want the keep error", ok, err)
			}
			e, ok, err := o.takeCodeIf(ctx, code, func(authCodeEntry) error { return nil })
			if mode == "take-only" {
				if ok || err != nil {
					t.Fatalf("take-only store kept a refused code: %v, %v", ok, err)
				}
				return
			}
			if err != nil || !ok || e.ClientID != "c" {
				t.Fatalf("retry = %+v, %v, %v; want the code", e, ok, err)
			}
			if _, ok, err := o.takeCodeIf(ctx, code, func(authCodeEntry) error { return nil }); ok || err != nil {
				t.Fatalf("third take = %v, %v; a code is redeemed once", ok, err)
			}
		})
	}
}

// A stored null or client-less code, or one with a malformed resource, is a
// failed read on both take paths, never a zero-value code that fails later
// as a client mismatch or passes for the default API resource.
func TestTakeCodeMalformedEntryIsAFailedRead(t *testing.T) {
	const valid = `{"ClientID":"c","RedirectURI":"https://client.example/cb","CodeChallenge":"ch",`
	for _, payload := range []string{"null", " null ", "{}",
		`{"ClientID":"c","RedirectURI":null,"CodeChallenge":"ch"}`,
		`{"ClientID":"c","RedirectURI":"https://client.example/cb","CodeChallenge":null}`,
		valid + `"Resource":null}`,
		valid + `"Resource":""}`,
		valid + `"Resource":7}`,
		valid + `"Resource":false}`,
		valid + `"Resource":["https://bridge.fixture.invalid/mcp"]}`,
		valid + `"Resource":{}}`,
		valid + `"resource":null}`,
		valid + `"Resource":"https://bridge.fixture.invalid/mcp","Resource":null}`,
		// Two Resource members, whatever their values, order or spelling.
		valid + `"Resource":"https://a.fixture.invalid/mcp","Resource":"https://a.fixture.invalid/mcp"}`,
		valid + `"Resource":"https://a.fixture.invalid/mcp","Resource":"https://b.fixture.invalid/mcp"}`,
		valid + `"Resource":null,"Resource":"https://a.fixture.invalid/mcp"}`,
		valid + `"Resource":"","Resource":"https://a.fixture.invalid/mcp"}`,
		valid + `"resource":"https://a.fixture.invalid/mcp","Resource":"https://b.fixture.invalid/mcp"}`,
		valid + `"Resource":"https://a.fixture.invalid/mcp","RESOURCE":"https://b.fixture.invalid/mcp"}`,
		valid + `"Resource":"https://a.fixture.invalid/mcp","rEsOuRcE":null}`,
		// The second name spelled with a JSON escape (\x5c is a backslash).
		valid + `"Resource":"https://a.fixture.invalid/mcp",` + "\"\x5cu0052esource\":\"https://b.fixture.invalid/mcp\"}",
		valid + `"Resource":"https://a.fixture.invalid/mcp","Re` + "ſ" + `ource":"https://b.fixture.invalid/mcp"}`,
		`{"Resource":"https://a.fixture.invalid/mcp",` + valid[1:] + `"resource":"https://b.fixture.invalid/mcp"}`,
	} {
		for _, path := range []string{"take", "take-if"} {
			t.Run(path+" "+strings.ReplaceAll(payload, "/", "_"), func(t *testing.T) {
				o := newTestOAuthServer(t)
				st := newMemFlowStore()
				o.FlowStore = st
				ctx := context.Background()
				if err := st.Put(ctx, flowstore.KindCode, "k", []byte(payload), time.Minute); err != nil {
					t.Fatal(err)
				}
				var err error
				if path == "take" {
					_, _, err = o.takeCode(ctx, "k")
				} else {
					_, _, err = o.takeCodeIf(ctx, "k", func(authCodeEntry) error {
						t.Error("keep called on a malformed entry")
						return nil
					})
				}
				if !errors.Is(err, ErrServerError) {
					t.Fatalf("err = %v; want ErrServerError", err)
				}
			})
		}
	}
}
