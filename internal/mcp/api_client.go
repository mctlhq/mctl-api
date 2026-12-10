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

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mctlhq/mctl-api/internal/auth"
)

// --- HTTP helpers ---

// effectiveToken returns the token from context (SSE mode) or falls back to s.apiToken (stdio mode).
func (s *Server) effectiveToken(ctx context.Context) string {
	if t := auth.TokenFromContext(ctx); t != "" {
		return t
	}
	return s.apiToken
}

func (s *Server) apiGet(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", s.apiURL+path, nil)
	if err != nil {
		return nil, err
	}
	return s.doRequest(req, s.effectiveToken(ctx))
}

// apiGetStatus is apiGet for a caller that must react to the STATUS rather
// than to an error string. doRequest collapses every >=400 into an error
// carrying the API's message and nothing else, which is right for tools that
// only report a failure — but the lifecycle read has to tell 503 ("the store
// did not answer; ownership is UNKNOWN") from 404 ("the store answered: it
// holds no record"), and those two are one sentence apart in the body and a
// whole decision apart in meaning.
func (s *Server) apiGetStatus(ctx context.Context, path string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", s.apiURL+path, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	if token := s.effectiveToken(ctx); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("reading response: %w", err)
	}
	return body, resp.StatusCode, nil
}

func (s *Server) apiPost(ctx context.Context, path string, body map[string]string) ([]byte, error) {
	return s.apiPostJSON(ctx, path, body)
}

func (s *Server) apiPostJSON(ctx context.Context, path string, body interface{}) ([]byte, error) {
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", s.apiURL+path, strings.NewReader(string(jsonBody)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return s.doRequest(req, s.effectiveToken(ctx))
}

func (s *Server) apiDelete(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "DELETE", s.apiURL+path, nil)
	if err != nil {
		return nil, err
	}
	return s.doRequest(req, s.effectiveToken(ctx))
}

func (s *Server) doRequest(req *http.Request, token string) ([]byte, error) {
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode >= 400 {
		var apiErr struct {
			Error   string `json:"error"`
			Code    string `json:"code"`
			Details struct {
				DecideURL string `json:"decide_url"`
			} `json:"details"`
		}
		if json.Unmarshal(body, &apiErr) == nil && apiErr.Error != "" {
			// A decide_page_required refusal (a DevLoop approval or a
			// proposal approve from a bearer token) is only useful with its
			// code and the decide page link the person must open, so both
			// are kept rather than reduced to the message.
			if apiErr.Code == "decide_page_required" {
				msg := apiErr.Code + ": " + apiErr.Error
				if apiErr.Details.DecideURL != "" {
					msg += " decide_url: " + apiErr.Details.DecideURL
				}
				return nil, fmt.Errorf("%s", msg)
			}
			return nil, fmt.Errorf("%s", apiErr.Error)
		}
		return nil, fmt.Errorf("API returned %d: %s", resp.StatusCode, string(body))
	}

	return body, nil
}

// extractStringParams flattens tool arguments into the string map the REST
// layer takes. Every numeric and boolean parameter on this surface is
// advertised as a string, but clients that honour the intent of the
// parameter (limit, dry_run, ttl_hours) send a JSON number or boolean.
// Dropping those silently turned `dry_run: true` into "flag absent" and
// `limit: 5` into "no limit", so scalars are coerced to the text a string
// client would have sent. Values that are not scalars (objects, arrays,
// null) are still dropped: they have no faithful single-string form.
func extractStringParams(args map[string]any) map[string]string {
	result := make(map[string]string, len(args))
	for k, v := range args {
		switch t := v.(type) {
		case string:
			result[k] = t
		case bool:
			result[k] = strconv.FormatBool(t)
		case float64:
			result[k] = strconv.FormatFloat(t, 'f', -1, 64)
		case float32:
			result[k] = strconv.FormatFloat(float64(t), 'f', -1, 32)
		case int:
			result[k] = strconv.Itoa(t)
		case int64:
			result[k] = strconv.FormatInt(t, 10)
		case json.Number:
			result[k] = t.String()
		}
	}
	return result
}

func stringArg(req mcplib.CallToolRequest, name string) string {
	if value, ok := req.GetArguments()[name].(string); ok {
		return value
	}
	return ""
}

// requireConfirm checks that args["confirm"] == "yes" (case-insensitive).
// Returns an instructive error result if not confirmed, nil if confirmed.
func requireConfirm(args map[string]any, subject string) *mcplib.CallToolResult {
	confirm, _ := args["confirm"].(string)
	if strings.EqualFold(strings.TrimSpace(confirm), "yes") {
		return nil
	}
	return mcplib.NewToolResultError(fmt.Sprintf(
		"Confirmation required to %s.\n\n"+
			"This action cannot be undone. Before retrying:\n"+
			"1. Show the user exactly what will happen\n"+
			"2. Ask them to explicitly say \"yes\"\n"+
			"3. Call this tool again with confirm=\"yes\"",
		subject,
	))
}
