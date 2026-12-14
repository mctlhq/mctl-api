package api

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/mctlhq/mctl-api/internal/temporalclient"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

type verifySourceFunc func(temporalclient.SourceRun) bool

func (f verifySourceFunc) ConfirmSourceRun(_ context.Context, r temporalclient.SourceRun) bool {
	return f(r)
}

func TestSourceLauncher(t *testing.T) {
	for _, tc := range []string{"dispatch", "lost", "closed", "reload", "unpinned", "other-run", "disabled", "changed", "missing", "advance", "implement"} {
		t.Run(tc, func(t *testing.T) {
			first := uuid.NewString()
			suffix := "#run_" + first
			if tc == "unpinned" {
				suffix = ""
			}
			if tc == "other-run" {
				suffix = "#run_" + uuid.NewString()
			}
			e, _, spec, id, execution := privateSourceFixture(t, suffix)
			ctx := t.Context()
			h := e.h
			h.opts.SourceSchemaRequired = tc != "disabled"
			h.opts.SourcePolicyFile = filepath.Join(t.TempDir(), "policy.yaml")
			p := SourceLaunchPermit{Action: "dispatch", Binding: id, Execution: execution, Scope: "investigate", Namespace: "ns", First: first, Current: first, WorkflowType: "private", Queue: "queue"}
			if tc == "implement" {
				p.Scope = "implement"
			}
			write := func() {
				t.Helper()
				policy := SourcePolicy{Operator: fixtureReviewer, Entries: []SourceEntry{{Spec: spec, Permit: &p}}}
				data, err := yaml.Marshal(policy)
				if err != nil || os.WriteFile(h.opts.SourcePolicyFile, data, 0600) != nil {
					t.Fatal("policy write failed")
				}
			}
			if tc != "missing" {
				write()
			}
			if tc == "changed" {
				p.Queue = "another"
			}
			calls, creates := 0, 0
			verify := verifySourceFunc(func(r temporalclient.SourceRun) bool {
				calls++
				if r.First != first || r.TaskQueue != p.Queue || r.Namespace != "ns" || r.WorkflowType != p.WorkflowType {
					t.Fatal("bad pins")
				}
				if p.Action == "advance" {
					return r.Previous == first && r.Current == p.Next
				}
				if tc == "reload" && calls == 2 {
					if err := os.Remove(h.opts.SourcePolicyFile); err != nil {
						t.Fatal(err)
					}
				}
				return r.Current == first && r.Previous == "" && (tc != "closed" || calls != 2)
			})
			create := func(_ context.Context, req *unstructured.Unstructured) error {
				creates++
				if req.GetName() == "" || req.GetNamespace() != "argo-workflows" || req.GetKind() != "Workflow" {
					t.Fatal("bad create")
				}
				if tc == "lost" {
					return errors.New("lost response")
				}
				return nil
			}
			name, err := h.launchSource(ctx, verify, spec.Item, p, create)
			switch tc {
			case "dispatch", "advance", "lost", "closed", "reload":
				want := 1
				if tc == "closed" || tc == "reload" {
					want = 0
				}
				if name == "" || calls != 2 || creates != want || (err == nil) != (tc == "dispatch" || tc == "advance") {
					t.Fatalf("unexpected dispatch %v %d %d", err, calls, creates)
				}
				write()
				again, err := h.launchSource(ctx, verify, spec.Item, p, create)
				if err != workitems.ErrSourceExists || name != again || creates != want {
					t.Fatal("claim replayed")
				}
			default:
				if name != "" || err == nil || creates != 0 || (tc != "implement" && calls != 0) {
					t.Fatal("unapproved launch")
				}
			}
			if tc != "advance" {
				return
			}
			p.Next = uuid.NewString()
			p.Action = "advance"
			if _, err = h.launchSource(ctx, verify, spec.Item, p, nil); err == nil {
				t.Fatal("unapproved successor")
			}
			write()
			if _, err = h.launchSource(ctx, verify, spec.Item, p, create); err == nil {
				t.Fatal("advance accepted create")
			}
			if _, err = h.launchSource(ctx, verify, spec.Item, p, nil); err != nil {
				t.Fatal(err)
			}
			if _, err = h.launchSource(ctx, verify, spec.Item, p, nil); err == nil || creates != 1 {
				t.Fatal("stale successor")
			}
		})
	}
}

func TestSourceWorkflowEnvelope(t *testing.T) {
	for _, template := range []string{PrivateInvestigateTemplate, PrivateImplementTemplate} {
		name := template + "-1234abcd"
		wf, err := sourceWorkflow(name, template, "we_fixture_shared")
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]any{
			"apiVersion": "argoproj.io/v1alpha1", "kind": "Workflow",
			"metadata": map[string]any{"name": name, "namespace": "argo-workflows"},
			"spec": map[string]any{
				"workflowTemplateRef": map[string]any{"name": template, "clusterScope": true},
				"arguments":           map[string]any{"parameters": []any{map[string]any{"name": "execution_id", "value": "we_fixture_shared"}}},
			},
		}
		if !reflect.DeepEqual(wf.Object, want) {
			t.Fatal("unexpected workflow payload")
		}
		for _, bad := range []string{"1234abcd", name + "x", "public-1234abcd", template + "-fffffffff"} {
			if _, err := sourceWorkflow(bad, template, "we_fixture_shared"); err == nil {
				t.Fatal("bad name")
			}
		}
	}
}
