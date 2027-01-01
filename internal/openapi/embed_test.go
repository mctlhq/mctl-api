package openapi

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The spec is served verbatim at /openapi.yaml. A YAML error there (an
// unquoted ": " in a description once shipped one) breaks every client
// generator and doc viewer, and nothing else would notice.
func TestSpecParses(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(Spec, &doc); err != nil {
		t.Fatalf("openapi.yaml does not parse: %v", err)
	}
	for path, methods := range map[string][]string{
		"/api/v1/deploy/plan":                                                       {"post"},
		"/api/v1/sync-windows":                                                      {"get"},
		"/api/v1/deploy/plans/{id}":                                                 {"get"},
		"/api/v1/operations/{name}/execute":                                         {"post"},
		"/api/v1/work-items":                                                        {"get", "post"},
		"/api/v1/work-items/{id}":                                                   {"get", "patch"},
		"/api/v1/work-items/{id}/intents":                                           {"get", "post"},
		"/api/v1/work-items/{id}/intents/{intent_id}":                               {"get"},
		"/api/v1/work-items/{id}/executions":                                        {"get", "post"},
		"/api/v1/work-items/{id}/resume":                                            {"post"},
		"/api/v1/work-items/{id}/surface-refs":                                      {"post"},
		"/api/v1/work-items/{id}/events":                                            {"get"},
		"/api/v1/action-approvals":                                                  {"get", "post"},
		"/api/v1/action-approvals/{id}":                                             {"get"},
		"/api/v1/identity/self":                                                     {"get"},
		"/api/v1/admin/principals/{id}/disable":                                     {"post"},
		"/api/v1/action-approvals/{id}/decision":                                    {"post"},
		"/api/v1/action-approvals/{id}/consume":                                     {"post"},
		"/api/v1/work-items/{id}/execution-requests":                                {"get", "post"},
		"/api/v1/work-items/{id}/execution-requests/{request_id}":                   {"get"},
		"/api/v1/execution-requests/claim":                                          {"post"},
		"/api/v1/execution-requests/{request_id}/fulfil":                            {"post"},
		"/api/v1/execution-requests/{request_id}/reject":                            {"post"},
		"/api/v1/agents/dev-loop/{workflow_id}/approval":                            {"get"},
		"/api/v1/agents/dev-loop/{workflow_id}/approve":                             {"post"},
		"/api/v1/agents/dev-loop/{workflow_id}/abandon":                             {"post"},
		"/api/v1/commerce/terms":                                                    {"get", "post"},
		"/api/v1/commerce/terms/{terms_id}/versions/{version}":                      {"get"},
		"/api/v1/commerce/terms/{terms_id}/versions/{version}/retire":               {"post"},
		"/api/v1/commerce/invocations/overdue":                                      {"get"},
		"/api/v1/commerce/tenants/{tenant}/quotes":                                  {"post"},
		"/api/v1/commerce/tenants/{tenant}/quotes/{quote_id}":                       {"get"},
		"/api/v1/commerce/tenants/{tenant}/invocations":                             {"get", "post"},
		"/api/v1/commerce/tenants/{tenant}/invocations/{invocation_id}":             {"get"},
		"/api/v1/commerce/tenants/{tenant}/invocations/{invocation_id}/receipt":     {"get"},
		"/api/v1/commerce/tenants/{tenant}/invocations/{invocation_id}/transitions": {"get", "post"},
		"/api/v1/security/observations":                                             {"post"},
		"/api/v1/security/findings":                                                 {"get"},
		"/api/v1/security/findings/{id}":                                            {"get"},
		"/api/v1/security/occurrences":                                              {"get"},
		"/api/v1/security/occurrences/{id}":                                         {"get"},
		"/api/v1/security/occurrences/{id}/triage":                                  {"post"},
		"/api/v1/security/occurrences/{id}/remediation-attempts":                    {"post"},
		"/api/v1/security/occurrences/{id}/dismiss":                                 {"post"},
		"/api/v1/security/remediation-attempts/{id}/fix":                            {"post"},
		"/api/v1/security/remediation-attempts/{id}/verifications":                  {"post"},
		"/api/v1/glovo/facade/context":                                              {"get"},
		"/api/v1/glovo/facade/connections":                                          {"post"},
		"/api/v1/glovo/facade/connections/{id}":                                     {"get"},
		"/api/v1/glovo/facade/connections/{id}/handoff":                             {"post"},
		"/api/v1/glovo/facade/connections/{id}/revoke":                              {"post"},
		"/api/v1/glovo/facade/connections/{id}/reconnect":                           {"post"},
		"/api/v1/glovo/tenants/{tenant}/installation":                               {"put", "delete"},
		"/api/v1/glovo/link-consent":                                                {"get", "put", "delete"},
		"/api/v1/assistants/glovo-consent/v1/principals/{principal_id}":             {"get"},
		"/api/v1/glovo/worker/check":                                                {"post"},
		"/api/v1/glovo/worker/connections/{id}/activate":                            {"post"},
		"/api/v1/glovo/worker/connections/{id}/expire":                              {"post"},
		"/api/v1/assistants/glovo/v1alpha1/resolve":                                 {"post"},
		"/api/v1/assistants/glovo/v1alpha1/connection":                              {"get"},
		"/api/v1/assistants/glovo/v1alpha1/connections":                             {"post"},
		"/api/v1/assistants/glovo/v1alpha1/orders:list":                             {"post"},
		"/api/v1/assistants/glovo/v1alpha1/previews":                                {"post"},
		"/api/v1/assistants/glovo/v1alpha1/basket":                                  {"get"},
		"/api/v1/assistants/glovo/v1alpha1/orders:prepare":                          {"post"},
		"/api/v1/assistants/glovo/v1alpha1/orders/{order_id}":                       {"get"},
		"/api/v1/assistants/glovo/v1alpha1/compatibility":                           {"get"},
		"/api/v1/assistant-catalog":                                                 {"get"},
		"/api/v1/assistant-catalog/{name}/versions/{version}":                       {"get"},
		"/api/v1/assistant-catalog/{name}/versions/{version}/definition":            {"get"},
	} {
		for _, m := range methods {
			if _, ok := doc.Paths[path][m]; !ok {
				t.Errorf("%s %s is routed but not documented", m, path)
			}
		}
	}
}

// JSON Schema evaluates additionalProperties per allOf branch, so a closed
// schema composed with a sibling that adds properties accepts no body at
// all. Every request body must avoid that shape.
func TestNoRequestBodyComposesAClosedSchema(t *testing.T) {
	var doc struct {
		Paths      map[string]map[string]any `yaml:"paths"`
		Components struct {
			Schemas map[string]map[string]any `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(Spec, &doc); err != nil {
		t.Fatal(err)
	}
	resolve := func(s map[string]any) map[string]any {
		if ref, ok := s["$ref"].(string); ok {
			return doc.Components.Schemas[strings.TrimPrefix(ref, "#/components/schemas/")]
		}
		return s
	}
	for path, methods := range doc.Paths {
		for method, op := range methods {
			opm, _ := op.(map[string]any)
			rb, _ := opm["requestBody"].(map[string]any)
			content, _ := rb["content"].(map[string]any)
			for _, media := range content {
				mm, _ := media.(map[string]any)
				schema, _ := mm["schema"].(map[string]any)
				branches, _ := resolve(schema)["allOf"].([]any)
				if len(branches) < 2 {
					continue
				}
				for _, b := range branches {
					bm, _ := b.(map[string]any)
					if resolve(bm)["additionalProperties"] == false {
						t.Errorf("%s %s: allOf composes a closed schema; no body can satisfy it", method, path)
					}
				}
			}
		}
	}
}

// AuditEntry documents refusalCode as an optional string: rows that are not
// refusals, and rows written before the field existed, omit it.
func TestAuditEntryDocumentsOptionalRefusalCode(t *testing.T) {
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Required   []string       `yaml:"required"`
				Properties map[string]any `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(Spec, &doc); err != nil {
		t.Fatal(err)
	}
	s := doc.Components.Schemas["AuditEntry"]
	p, ok := s.Properties["refusalCode"].(map[string]any)
	if !ok {
		t.Fatalf("AuditEntry lacks refusalCode: %+v", s.Properties)
	}
	if p["type"] != "string" {
		t.Errorf("refusalCode type = %v, want string", p["type"])
	}
	for _, r := range s.Required {
		if r == "refusalCode" {
			t.Errorf("refusalCode must be optional, but is required")
		}
	}
}

// The wave execute schema is exactly the handler's body.
func TestRoadmapWaveExecuteSchemaMatchesTheBody(t *testing.T) {
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Required   []string       `yaml:"required"`
				Properties map[string]any `yaml:"properties"`
				Closed     any            `yaml:"additionalProperties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(Spec, &doc); err != nil {
		t.Fatal(err)
	}
	s := doc.Components.Schemas["RoadmapWaveExecuteRequest"]
	for _, k := range []string{"epic", "required_only", "items", "plan_hash", "state_revision"} {
		if _, ok := s.Properties[k]; !ok {
			t.Errorf("RoadmapWaveExecuteRequest lacks %s", k)
		}
	}
	if len(s.Properties) != 5 || s.Closed != false || len(s.Required) != 4 {
		t.Errorf("RoadmapWaveExecuteRequest = %+v", s)
	}
}
