// Package client is the generated Go API client for REX (ADR-0006 condition 2).
// Generated from docs/api/openapi.json by scripts/gen_go_client.py.
// DO NOT EDIT BY HAND. Run `just gen-go-client` to regenerate.
package client

import (
	"fmt"
	"io"
	"net/http"
)

// Client is the REX API client. It is generated from the OpenAPI document.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// New creates a new API client.
func New(baseURL, token string) *Client {
	return &Client{
		BaseURL: baseURL,
		Token:   token,
		HTTP:    http.DefaultClient,
	}
}

// do sends a request and returns the response body.
func (c *Client) do(method, path string, body io.Reader) ([]byte, error) {
	url := c.BaseURL + path
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, fmt.Errorf("cannot create request: %w", err)
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if body != nil {
		// JSON in, JSON out: without the content type the API answers 422
		// invalid_request to every POST (the authz conformance suite found it).
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// ListNotes lists notes for a project (generated from the OpenAPI path /v1/projects/{project_id}/notes).
func (c *Client) ListNotes(projectID string) ([]byte, error) {
	return c.do("GET", fmt.Sprintf("/v1/projects/%s/notes", projectID), nil)
}

// CreateNote creates a note for a project (generated from the OpenAPI path /v1/projects/{project_id}/notes).
func (c *Client) CreateNote(projectID string, body io.Reader) ([]byte, error) {
	return c.do("POST", fmt.Sprintf("/v1/projects/%s/notes", projectID), body)
}

// GetNote reads a note (generated from the OpenAPI path /v1/projects/{project_id}/notes/{note_id}).
func (c *Client) GetNote(projectID, noteID string) ([]byte, error) {
	return c.do("GET", fmt.Sprintf("/v1/projects/%s/notes/%s", projectID, noteID), nil)
}
