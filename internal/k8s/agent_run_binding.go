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

package k8s

// Agent run binding (mctlhq/mctl-agents#737): an agent pod proves which run
// it is with its projected ServiceAccount token, and nothing it says about
// itself. The token names the pod (TokenReview), the pod names its Workflow
// (label + owner reference), and the Workflow names the agent, the scope
// and the execution (its ClusterWorkflowTemplate and execution_id
// parameter). Every link is read from the Kubernetes API.
//
// One link is trusted rather than read back: execution_id is the argument
// the Workflow was submitted with. Investigate executions run on Temporal,
// so no execution row names the Argo Workflow to cross-check against.
// Forging it takes creating a Workflow from an allowed template as an
// allowed ServiceAccount in Namespace, which is platform access already,
// and the token it yields is bound to that execution's work item only.
//
// A template may also admit runs submitted without an execution (the
// directive poller and manual triggers start investigate that way). Such a
// run's token is bound to no work item, so its scope admits none of the
// work-item routes: it can do strictly less than an execution-bound one.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// Keys Kubernetes puts in a TokenReview's user extra for a token bound to a
// pod.
const (
	podNameExtra = "authentication.kubernetes.io/pod-name"
	podUIDExtra  = "authentication.kubernetes.io/pod-uid"
	// workflowLabel names the Workflow an Argo pod belongs to.
	workflowLabel = "workflows.argoproj.io/workflow"
	// executionParam is the Workflow parameter carrying the run's execution.
	executionParam = "execution_id"
	// serviceParam and slugParam name the one proposal a run was submitted
	// for.
	serviceParam = "service"
	slugParam    = "slug"
	// clusterTimeout bounds every read Bind makes. The exchange route is
	// unauthenticated, so a slow API server must not hold its requests.
	clusterTimeout = 10 * time.Second
)

// apiServerAudiences are the audiences ordinary pod tokens carry. An
// exchange audience equal to one of them would accept any token of an
// allowed ServiceAccount, not only the projected one meant for mctl-api.
var apiServerAudiences = map[string]bool{
	"https://kubernetes.default.svc":               true,
	"https://kubernetes.default.svc.cluster.local": true,
	"kubernetes.default.svc":                       true,
	"api":                                          true,
}

// grantServiceRE and grantSlugRE hold what a run without an execution names
// to a shape with no separator in it, so a service and a slug can only ever
// join into one <service>/<slug> target: "a/b" + "c" and "a" + "b/c" are both
// refused rather than read as the same proposal.
var (
	grantServiceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)
	grantSlugRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,199}$`)
)

var workflowGVR = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "workflows"}

// AgentRunTemplate is what one ClusterWorkflowTemplate's runs may become.
type AgentRunTemplate struct {
	Agent string
	Scope string
	// AllowWithoutExecution binds a run with no execution_id too, to no
	// execution and no work item.
	AllowWithoutExecution bool
	// GrantPinnedScope is the scope of a run submitted with no execution_id
	// but naming one proposal, by both service and slug. The binding then
	// carries that <service>/<slug> as GrantTarget, and the exchange pins the
	// token to that proposal's human-decided grant. A run that names neither,
	// or only one, is refused. Scope still applies to a run with an execution.
	GrantPinnedScope string
}

// AgentRunBinding is a verified agent pod's run.
type AgentRunBinding struct {
	PodUID      string
	WorkflowUID string
	Agent       string
	Scope       string
	// ExecutionID is "" for a run its template admits without one.
	ExecutionID    string
	Namespace      string
	ServiceAccount string
	Pod            string
	Workflow       string
	Template       string
	// Deadline is when the Workflow's activeDeadlineSeconds runs out; zero
	// when it has none.
	Deadline time.Time
	// GrantTarget is the <service>/<slug> a grant-pinned run was submitted
	// for, read from its submitted arguments. Empty on every other run.
	GrantTarget string
}

// BindingRefusedError is a token or pod that does not bind to an agent run.
// Reason is a short fixed code, safe to audit and to return.
type BindingRefusedError struct {
	Reason string
	// Unauthenticated: the token itself was refused, not its binding.
	Unauthenticated bool
}

func (e *BindingRefusedError) Error() string { return "agent run binding refused: " + e.Reason }

func refused(reason string) error { return &BindingRefusedError{Reason: reason} }

// AgentRunBinder verifies agent pods. Any error that is not a
// *BindingRefusedError means the cluster could not be read: an unknown, not
// a refusal.
type AgentRunBinder struct {
	client kubernetes.Interface
	dyn    dynamic.Interface

	// Audience the projected token must carry.
	Audience string
	// Namespace the agent pods run in.
	Namespace string
	// ServiceAccounts a pod may run as, by name within Namespace.
	ServiceAccounts map[string]bool
	// Templates maps a ClusterWorkflowTemplate name to its runs' agent.
	Templates map[string]AgentRunTemplate
}

// NewAgentRunBinder builds a binder on the in-cluster config (KUBECONFIG
// for local development).
func NewAgentRunBinder(audience, namespace string, serviceAccounts map[string]bool, templates map[string]AgentRunTemplate) (*AgentRunBinder, error) {
	if err := checkAudience(audience); err != nil {
		return nil, err
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		cfg, err = clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
			clientcmd.NewDefaultClientConfigLoadingRules(),
			&clientcmd.ConfigOverrides{},
		).ClientConfig()
		if err != nil {
			return nil, fmt.Errorf("k8s agent run binder: %w", err)
		}
	}
	cfg.Timeout = clusterTimeout
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("k8s agent run binder: %w", err)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("k8s agent run binder: %w", err)
	}
	return newAgentRunBinder(cs, dyn, audience, namespace, serviceAccounts, templates), nil
}

func newAgentRunBinder(cs kubernetes.Interface, dyn dynamic.Interface, audience, namespace string, serviceAccounts map[string]bool, templates map[string]AgentRunTemplate) *AgentRunBinder {
	return &AgentRunBinder{
		client: cs, dyn: dyn, Audience: audience, Namespace: namespace,
		ServiceAccounts: serviceAccounts, Templates: templates,
	}
}

// Bind verifies a projected ServiceAccount token and returns the agent run
// of the pod it was issued to.
func (b *AgentRunBinder) Bind(ctx context.Context, token string) (*AgentRunBinding, error) {
	if err := checkAudience(b.Audience); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, clusterTimeout)
	defer cancel()
	review, err := b.client.AuthenticationV1().TokenReviews().Create(ctx, &authnv1.TokenReview{
		Spec: authnv1.TokenReviewSpec{Token: token, Audiences: []string{b.Audience}},
	}, metav1.CreateOptions{})
	if err != nil {
		return nil, fmt.Errorf("k8s agent run binder: token review: %w", err)
	}
	st := review.Status
	// The API server answered: an unauthenticated token is a refusal.
	if !st.Authenticated {
		return nil, &BindingRefusedError{Reason: "token_not_authenticated", Unauthenticated: true}
	}
	if !slices.Contains(st.Audiences, b.Audience) {
		return nil, &BindingRefusedError{Reason: "token_audience", Unauthenticated: true}
	}
	ns, sa, ok := parseServiceAccount(st.User.Username)
	if !ok || ns != b.Namespace || !b.ServiceAccounts[sa] {
		return nil, refused("service_account_not_allowed")
	}
	podName, podUID := single(st.User.Extra[podNameExtra]), single(st.User.Extra[podUIDExtra])
	if podName == "" || podUID == "" {
		return nil, refused("token_not_pod_bound")
	}

	pod, err := b.client.CoreV1().Pods(ns).Get(ctx, podName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, refused("pod_not_found")
	}
	if err != nil {
		return nil, fmt.Errorf("k8s agent run binder: get pod: %w", err)
	}
	if string(pod.UID) != podUID {
		return nil, refused("pod_replaced")
	}
	if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
		return nil, refused("pod_not_running")
	}
	if pod.Spec.ServiceAccountName != sa {
		return nil, refused("pod_service_account")
	}
	wfName := pod.Labels[workflowLabel]
	if wfName == "" {
		return nil, refused("pod_not_in_workflow")
	}

	wf, err := b.dyn.Resource(workflowGVR).Namespace(ns).Get(ctx, wfName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, refused("workflow_not_found")
	}
	if err != nil {
		return nil, fmt.Errorf("k8s agent run binder: get workflow: %w", err)
	}
	// The label alone is the pod's own claim; the controller owner
	// reference ties it to this very Workflow object.
	if !ownedBy(pod.OwnerReferences, workflowGVR.GroupVersion().String(), "Workflow", wfName, string(wf.GetUID())) {
		return nil, refused("pod_not_owned_by_workflow")
	}
	if phase, _, _ := unstructured.NestedString(wf.Object, "status", "phase"); phase != "Running" {
		return nil, refused("workflow_not_running")
	}
	tmplName, _, _ := unstructured.NestedString(wf.Object, "spec", "workflowTemplateRef", "name")
	clusterScope, _, _ := unstructured.NestedBool(wf.Object, "spec", "workflowTemplateRef", "clusterScope")
	tmpl, ok := b.Templates[tmplName]
	if !ok || !clusterScope {
		return nil, refused("workflow_template_not_allowed")
	}
	execID := workflowParam(wf, executionParam)
	scope, grantTarget := tmpl.Scope, ""
	if execID == "" {
		switch {
		case tmpl.GrantPinnedScope != "":
			service, slug := workflowParam(wf, serviceParam), workflowParam(wf, slugParam)
			if !grantServiceRE.MatchString(service) || !grantSlugRE.MatchString(slug) {
				return nil, refused("workflow_without_grant_target")
			}
			scope, grantTarget = tmpl.GrantPinnedScope, service+"/"+slug
		case !tmpl.AllowWithoutExecution:
			return nil, refused("workflow_without_execution")
		}
	}

	return &AgentRunBinding{
		Agent: tmpl.Agent, Scope: scope, ExecutionID: execID, GrantTarget: grantTarget,
		Namespace: ns, ServiceAccount: sa, Pod: podName, Workflow: wfName, Template: tmplName,
		PodUID: podUID, WorkflowUID: string(wf.GetUID()),
		Deadline: workflowDeadline(wf),
	}, nil
}

func checkAudience(audience string) error {
	switch {
	case audience == "":
		// An audience-less review accepts the API server's own audience,
		// i.e. any ordinary pod token.
		return errors.New("k8s agent run binder: no audience configured")
	case apiServerAudiences[audience]:
		return fmt.Errorf("k8s agent run binder: audience %q is the API server's own, which every pod token carries", audience)
	}
	return nil
}

func parseServiceAccount(username string) (ns, name string, ok bool) {
	parts := strings.Split(username, ":")
	if len(parts) != 4 || parts[0] != "system" || parts[1] != "serviceaccount" || parts[2] == "" || parts[3] == "" {
		return "", "", false
	}
	return parts[2], parts[3], true
}

func single(v authnv1.ExtraValue) string {
	if len(v) != 1 {
		return ""
	}
	return v[0]
}

func ownedBy(refs []metav1.OwnerReference, apiVersion, kind, name, uid string) bool {
	if uid == "" {
		return false
	}
	for _, ref := range refs {
		if ref.Controller != nil && *ref.Controller && ref.APIVersion == apiVersion && ref.Kind == kind &&
			ref.Name == name && string(ref.UID) == uid {
			return true
		}
	}
	return false
}

// workflowParam returns a parameter the Workflow was submitted with. Only
// submitted arguments count: a template default is not a run's identity.
func workflowParam(wf *unstructured.Unstructured, name string) string {
	params, _, _ := unstructured.NestedSlice(wf.Object, "spec", "arguments", "parameters")
	for _, p := range params {
		m, ok := p.(map[string]any)
		if !ok || m["name"] != name {
			continue
		}
		v, _ := m["value"].(string)
		return strings.TrimSpace(v)
	}
	return ""
}

// workflowDeadline is startedAt + activeDeadlineSeconds, taken from the
// Workflow itself or, for a templated one, the stored template spec.
func workflowDeadline(wf *unstructured.Unstructured) time.Time {
	started, _, _ := unstructured.NestedString(wf.Object, "status", "startedAt")
	start, err := time.Parse(time.RFC3339, started)
	if err != nil {
		return time.Time{}
	}
	for _, path := range [][]string{
		{"spec", "activeDeadlineSeconds"},
		{"status", "storedWorkflowTemplateSpec", "activeDeadlineSeconds"},
	} {
		if secs, found, err := unstructured.NestedInt64(wf.Object, path...); err == nil && found && secs > 0 {
			return start.Add(time.Duration(secs) * time.Second)
		}
	}
	return time.Time{}
}
