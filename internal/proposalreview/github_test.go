package proposalreview

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProposalReviewS1Evidence(t *testing.T) {
	var golden struct {
		Files    map[string]string
		Raw      json.RawMessage `json:"raw_issue"`
		Digest   string          `json:"content_digest"`
		Hash     string          `json:"issue_hash"`
		Evidence string
	}
	payload, err := os.ReadFile("testdata/s1-evidence.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(payload, &golden); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for name, data := range golden.Files {
		files[name] = []byte(data)
	}
	g := GitHub{client: &http.Client{Transport: testTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != issuePath(testWorkflow) || r.Header.Get("Authorization") != "" {
			t.Fatal("unexpected issue request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(golden.Raw)))}, nil
	})}}
	issue, err := g.Issue(t.Context(), issuePath(testWorkflow))
	if err != nil {
		t.Fatal(err)
	}
	evidence, hash, err := encodeEvidence(files, &issue.Evidence)
	if err != nil || evidence != golden.Evidence || hash != golden.Hash || contentDigest(files) != golden.Digest {
		t.Fatal("evidence or digest differs from the S1 fixture")
	}
	used := len(evidence) + len(files[statusFile])
	for _, extra := range []int{0, 1} {
		files["tasks.md"] = []byte(golden.Files["tasks.md"] + strings.Repeat("x", maxEvidenceBytes-used+extra))
		_, _, err = encodeEvidence(files, &issue.Evidence)
		if (err != nil) != (extra == 1) {
			t.Fatal("evidence limit boundary mismatch")
		}
	}
}

func TestProposalReviewAnonymousPagination(t *testing.T) {
	for _, tc := range []struct {
		name      string
		wantActor int64
		fail      bool
	}{
		{"events", 8, false}, {"events", 0, true}, {"labels", 0, true}, {"labels", 0, false},
	} {
		t.Run(fmt.Sprintf("%s/%v", tc.name, tc.fail), func(t *testing.T) {
			requests := 0
			g := GitHub{client: &http.Client{Transport: testTransport(func(r *http.Request) (*http.Response, error) {
				requests++
				if r.Header.Get("Authorization") != "" || r.URL.Path != issuePath(testWorkflow)+"/"+tc.name {
					t.Fatal("issue metadata read was not anonymous")
				}
				event := func(id int) string {
					return fmt.Sprintf(`[{"id":%d,"event":"labeled","created_at":"2026-12-07T12:00:00Z","label":{"name":"review"},"actor":{"id":%d}}]`, id, id)
				}
				response := &http.Response{StatusCode: 200, Header: make(http.Header)}
				body := event(8)
				if tc.name == "labels" {
					body = `[{"name":"other"}]`
				}
				if requests == 1 {
					body = event(7)
					if tc.name == "labels" {
						body = `[{"name":"review"}]`
					}
					response.Header.Set("Link", `<https://api.github.com/example?page=2>; rel="next"`)
				} else if tc.fail {
					response.StatusCode = 502
				}
				response.Body = io.NopCloser(strings.NewReader(body))
				return response, nil
			})}, token: func() (string, error) { t.Fatal("anonymous read resolved a credential"); return "", nil }}
			if tc.name == "events" {
				id, err := g.LabelActor(context.Background(), issuePath(testWorkflow), "ReView")
				if (err != nil) != tc.fail || id != tc.wantActor {
					t.Fatalf("actor=%d, error %v", id, err)
				}
			} else {
				found, err := g.HasLabel(t.Context(), issuePath(testWorkflow), "ReView")
				if (err != nil) != tc.fail || found == tc.fail {
					t.Fatalf("label found=%v, error %v", found, err)
				}
			}
			if requests != 2 {
				t.Fatalf("read %d pages", requests)
			}
		})
	}
}

func TestPlannerBudgetStopsAnonymousPagination(t *testing.T) {
	requests := 0
	g := GitHub{client: &http.Client{Transport: testTransport(func(*http.Request) (*http.Response, error) {
		requests++
		response := &http.Response{StatusCode: 200, Header: make(http.Header),
			Body: io.NopCloser(strings.NewReader(`[{"name":"review"}]`))}
		response.Header.Set("Link", `<https://api.github.com/example?page=2>; rel="next"`)
		return response, nil
	})}, reserveAnonymous: func(context.Context) error {
		if requests == 0 {
			return nil
		}
		return errAnonymousBudget
	}}
	found, err := g.HasLabel(t.Context(), issuePath(testWorkflow), "review")
	if found || !errors.Is(err, errAnonymousBudget) || requests != 1 {
		t.Fatalf("after allowance: found=%v requests=%d error=%v", found, requests, err)
	}
}
