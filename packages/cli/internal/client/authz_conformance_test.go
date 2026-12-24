// The authorization contract driven through the CLI's API client against the
// real conformance API (issue #93, gate Phase 4). The pytest orchestrator
// (tests/integration/test_authz_conformance.py) boots one real API process,
// hands every client the same URL/tokens/projects, and asserts that this
// test's outcome matrix matches the raw-API, Python SDK and TypeScript SDK
// matrices exactly — one enforcement point, no client-specific bypass.
//
// Without the conformance environment (plain `go test ./...`), the suite
// skips: there is no API process to talk to in that lane.
package client

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
)

type apiError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
}

// statusOf performs one request the way the client does and returns the HTTP
// status, so the conformance matrix can assert statuses the generated Client
// intentionally maps to bytes. Extra headers let the matrix prove that browser
// headers are not credentials.
func statusOf(baseURL, token, method, path string, extra map[string]string) (int, apiError, error) {
	req, err := http.NewRequestWithContext(context.Background(), method, baseURL+path, strings.NewReader(`{"body":"go-conformance"}`))
	if err != nil {
		return 0, apiError{}, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for key, value := range extra {
		req.Header.Set(key, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, apiError{}, err
	}
	defer resp.Body.Close()
	var payload apiError
	_ = json.NewDecoder(resp.Body).Decode(&payload)
	return resp.StatusCode, payload, nil
}

func TestAuthzConformance(t *testing.T) {
	baseURL := os.Getenv("REX_CONF_URL")
	tokenA := os.Getenv("REX_CONF_TOKEN_A")
	tokenB := os.Getenv("REX_CONF_TOKEN_B")
	projectA := os.Getenv("REX_CONF_PROJECT_A")
	projectB := os.Getenv("REX_CONF_PROJECT_B")
	if baseURL == "" || tokenA == "" || tokenB == "" || projectA == "" || projectB == "" {
		t.Skip("REX_CONF_* not set: the conformance API process is not running (the pytest orchestrator sets these)")
	}

	client := New(baseURL, tokenA)

	// The generated Client performs the same operations every other client
	// performs: create + read inside the token's own project. Token B also
	// creates one in its own project, for the RLS leg (a foreign note id read
	// through token A's own project path must be hidden, not leaked).
	created, err := client.CreateNote(projectA, strings.NewReader(`{"body":"go-conformance"}`))
	if err != nil {
		t.Fatalf("create note request failed: %v", err)
	}
	var note struct {
		ID        string `json:"id"`
		Body      string `json:"body"`
		ProjectID string `json:"project_id"`
	}
	if err := json.Unmarshal(created, &note); err != nil {
		t.Fatalf("create note: %v (body %s)", err, created)
	}
	if note.Body != "go-conformance" || note.ProjectID != projectA {
		t.Fatalf("unexpected note: %+v", note)
	}
	fetched, err := client.ReadNote(projectA, note.ID)
	if err != nil {
		t.Fatalf("read note request failed: %v", err)
	}
	var again struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(fetched, &again); err != nil || again.ID != note.ID {
		t.Fatalf("read back: %v (%s)", err, fetched)
	}
	listed, err := client.ListNote(projectA, "", "")
	if err != nil {
		t.Fatalf("list notes request failed: %v", err)
	}
	if !strings.Contains(string(listed), note.ID) {
		t.Fatalf("the list does not contain the created note: %s", listed)
	}
	foreignCreated, err := New(baseURL, tokenB).CreateNote(projectB, strings.NewReader(`{"body":"go-conformance-foreign"}`))
	if err != nil {
		t.Fatalf("foreign create request failed: %v", err)
	}
	var foreignNote struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(foreignCreated, &foreignNote); err != nil {
		t.Fatalf("foreign create: %v (body %s)", err, foreignCreated)
	}

	// One enforcement point: the same matrix, asserted through the transport.
	cases := []struct {
		name   string
		token  string
		method string
		path   string
		status int
		code   string
	}{
		{"own project lists", tokenA, "GET", "/v1/projects/" + projectA + "/notes", 200, ""},
		{"foreign project forbidden", tokenA, "GET", "/v1/projects/" + projectB + "/notes", 403, "forbidden"},
		{"foreign project create forbidden", tokenA, "POST", "/v1/projects/" + projectB + "/notes", 403, "forbidden"},
		{"foreign note read forbidden", tokenB, "GET", "/v1/projects/" + projectA + "/notes/" + note.ID, 403, "forbidden"},
		{"foreign note id hidden by rls", tokenA, "GET", "/v1/projects/" + projectA + "/notes/" + foreignNote.ID, 404, "not_found"},
		{"no token unauthorized", "", "GET", "/v1/projects/" + projectA + "/notes", 401, "unauthorized"},
		{"unknown token unauthorized", "not-a-real-token", "GET", "/v1/projects/" + projectA + "/notes", 401, "unauthorized"},
		{"browser headers are not credentials", tokenB, "GET", "/v1/projects/" + projectA + "/notes", 403, "forbidden"},
	}
	browserHeaders := map[string]string{
		"Origin":  "http://localhost:3000",
		"Referer": "http://localhost:3000/projects",
		"Cookie":  "session=forged-value",
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			extra := map[string]string(nil)
			if strings.HasPrefix(tc.name, "browser") {
				extra = browserHeaders
			}
			status, payload, err := statusOf(baseURL, tc.token, tc.method, tc.path, extra)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			if status != tc.status || payload.Code != tc.code {
				t.Fatalf("got (%d, %q), want (%d, %q)", status, payload.Code, tc.status, tc.code)
			}
		})
	}
}
