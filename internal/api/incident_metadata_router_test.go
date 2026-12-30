package api

import (
	"context"
	"encoding/json"
	"github.com/mctlhq/mctl-api/internal/alerts"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

type incidentMetadataTenant struct{}

func (incidentMetadataTenant) GetTenantsForUser(login string) ([]string, error) {
	if login == "outside" {
		return []string{"other"}, nil
	}
	return []string{"erpact"}, nil
}
func TestIncidentMetadataRouter(t *testing.T) {

	t.Setenv("AUTH_REQUIRED", "true")
	t.Setenv("MCTL_SUPPORT_INCIDENT_PRODUCER_TOKEN", "local-support-metadata-fixture-0000000000000000000")
	ctx := context.Background()
	s := newTestAlertStore(t)
	a := &alerts.Alert{ID: "review-metadata", Source: "manual", Type: "workflow_failed", Tenant: "erpact", Status: "open", Severity: "warning", Summary: "fixture", Evidence: []alerts.Evidence{{Type: "logs", Content: "fixture", CollectedAt: time.Now()}}}
	_, err := s.Create(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	read := func() *alerts.Alert {
		x, e := s.Get(ctx, a.ID)
		if e != nil {
			t.Fatal(e)
		}
		return x
	}
	orig := read()
	env := newSupportEnv(t)
	env.oauth.TenantResolver = incidentMetadataTenant{}
	mw := auth.Middleware(auth.NewGitHubValidator(nil), incidentMetadataTenant{}, nil, env.oauth)
	log := audit.NewLogger()
	router := NewRouter(Options{AuthMiddleware: mw, OAuthServer: env.oauth, GitReader: erpactRoles(), AuditLog: log, AlertStore: s})
	token := func(name string) string {
		code, e := env.oauth.IssueCodeWithAuthMethod(ctx, name, "", "client", testClientRedirect, testChallenge(), nil, "", "")
		if e != nil {
			t.Fatal(e)
		}
		rec := env.post("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {testVerifier}, "client_id": {"client"}, "redirect_uri": {testClientRedirect}})
		var res struct {
			Token string `json:"access_token"`
		}
		if json.Unmarshal(rec.Body.Bytes(), &res) != nil || res.Token == "" {
			t.Fatal("token", rec.Code)
		}
		return res.Token
	}
	call := func(tok, path, body string, want int) {
		t.Helper()
		method := "POST"
		if path == "" {
			method = "PATCH"
		}
		r := httptest.NewRequest(method, "/api/v1/incidents/"+a.ID+path, strings.NewReader(body))
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s got %d want %d %.140s", method, path, w.Code, want, w.Body.String())
		}
		x := read()
		if len(x.Evidence) != 1 || x.Evidence[0].ID != orig.Evidence[0].ID {
			t.Fatal("evidence changed")
		}
	}
	for _, c := range []struct {
		name, tok string
		n         int
	}{{"anonymous", "", 401}, {"support", "local-support-metadata-fixture-0000000000000000000", 403}, {"audience", env.token(t, testSupportResource), 401}, {"viewer", token("vic-viewer"), 403}, {"no-role", token("nora-norole"), 403}, {"foreign", token("outside"), 403}} {
		t.Log(c.name, c.n)
		for _, p := range []string{"", "/ack", "/resolve"} {
			call(c.tok, p, "{}", c.n)
		}
	}
	if read().Revision != orig.Revision {
		t.Fatal("denied mutation")
	}
	dev, owner := token("dan-dev"), token("olga-owner")
	rejectInvalidResolve := func() {
		before, entries := read(), len(log.List(1000))
		for _, body := range []string{
			"{\"reas\xffon\":\"done\"}", "{\"reason\":\"bad\xff\"}", strings.Repeat(" ", 1<<20) + "{}",
			`{"reason":"a\u0000b"}`, `{"reas\udc00on":"done"}`, `{"reason":"\ud800"}`,
			`{"reason":"done","reason":123}`, `{"reason":"a","Reason":"b"}`,
			`{"reason":null}`, `{"reason":42}`, `null`, `[]`, `{"reason":"done"`,
			`{"reason":"done"} {}`, `{} trailing`, `{"other":}`,
		} {
			call(owner, "/resolve", body, 400)
			if !reflect.DeepEqual(read(), before) || len(log.List(1000)) != entries {
				t.Fatalf("invalid resolve changed state or audit for %s", body)
			}
		}
	}
	rejectInvalidResolve()
	entriesBefore := len(log.List(1000))
	for _, body := range []string{
		`{"status":"resolved","Status":null,"analysis":"checked"}`,
		`{"analysis":"x","anal\u0079sis":"y"}`, `{"pr_url":"a","PR_URL":"b"}`,
		`null`, `{} {}`, `{"status":"resolved","status":"open"}`,
	} {
		call(dev, "", body, 400)
	}
	for _, field := range []string{"analysis", "proposed_fix", "pr_url", "confidence", "status"} {
		call(dev, "", `{"`+field+`":"a\u0000b"}`, 400)
	}
	if !reflect.DeepEqual(read(), orig) || len(log.List(1000)) != entriesBefore {
		t.Fatal("invalid patch changed state or audit")
	}
	call(dev, "", `{"analysis":"checked"}`, 200)
	call(dev, "/ack", "", 200)
	call(owner, "/resolve", `{"reason":"done"}`, 200)
	x := read()
	if x.Status != "resolved" || x.ResolvedBy == "" || x.AcknowledgedBy == "" {
		t.Fatal("bad lifecycle")
	}
	before := len(log.List(1000))
	call(dev, "/ack", "", 409)
	for _, status := range []string{"acknowledged", "open", "analyzing", "fix_proposed", "suppressed", "invalid"} {
		call(dev, "", `{"analysis":"discard","status":"`+status+`"}`, 409)
	}
	if !reflect.DeepEqual(read(), x) || len(log.List(1000)) != before {
		t.Fatal("rejected requests changed state or audit")
	}
	rejectInvalidResolve()
	call(owner, "/resolve", "", 200)
	call(owner, "/resolve", "  ", 200)
	call(owner, "/resolve", `{"other":{"field":true}}`, 200)
	if !reflect.DeepEqual(read(), x) {
		t.Fatal("repeat changed state")
	}
	call(dev, "/resolve", `{"reason":"additional"}`, 200)
	if y := read(); y.ResolvedBy != x.ResolvedBy || !y.ResolvedAt.Equal(*x.ResolvedAt) || !strings.Contains(y.Analysis, "additional") {
		t.Fatal("repeat reason")
	}
	call(owner, "/resolve", `{"reason":"Imported: \ufffd � \ud83d\ude00 \\u0000"}`, 200)
	if !strings.Contains(read().Analysis, `Imported: � � 😀 \u0000`) {
		t.Fatal("valid Unicode or literal escape lost")
	}
	t.Log("resolved: ACK and PATCH refused, audit and row unchanged, repeat reason retained resolver")
	a.ID = "second-metadata"
	_, err = s.Create(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	orig = read()
	call(dev, "", `{"status":"acknowledged"}`, 200)
	if y := read(); y.AcknowledgedBy == "" || y.AcknowledgedAt == nil {
		t.Fatal("missing PATCH attribution")
	}
	firstAck := read()
	call(owner, "", `{"status":"acknowledged","analysis":"note"}`, 200)
	echo := read()
	if firstAck.AcknowledgedBy != echo.AcknowledgedBy || !firstAck.AcknowledgedAt.Equal(*echo.AcknowledgedAt) || echo.Analysis != "note" {
		t.Fatal("PATCH changed original acknowledgement")
	}
	entries := log.List(100)
	if len(entries) == 0 || entries[0].Operation != "incident-update" || entries[0].Status != "succeeded" || !strings.Contains(entries[0].UserID, "olga-owner") {
		t.Fatal("missing editor audit")
	}
	t.Log("same-status PATCH preserved acknowledgement and audited the editor")
	call(owner, "/ack", "", 200)
	if read().AcknowledgedBy == firstAck.AcknowledgedBy {
		t.Fatal("explicit re-ACK lost actor")
	}
	call(owner, "", `{"status":"suppressed"}`, 200)
	x = read()
	call(dev, "/ack", "", 409)
	call(dev, "", `{"status":"acknowledged"}`, 409)
	call(dev, "/resolve", "", 409)
	if !reflect.DeepEqual(read(), x) {
		t.Fatal("suppressed changed")
	}
	t.Log("PATCH acknowledgement attributed, suppressed terminal")
}
