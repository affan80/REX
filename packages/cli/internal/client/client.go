// Package client is the generated Go API client for REX (ADR-0006 condition 2).
// Generated from docs/api/openapi.json by scripts/gen_go_client.py.
// DO NOT EDIT BY HAND. Run `just gen-go-client` to regenerate.
package client

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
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

// request is one generated API call: method + path plus the optional body,
// content type, fixed content length and extra headers the contract declares.
type request struct {
	method        string
	path          string
	body          io.Reader
	contentType   string
	contentLength int64 // -1: leave unset (streaming bodies pass the real size)
	headers       map[string]string
}

// do sends one request and returns the response body.
func (c *Client) do(r request) ([]byte, error) {
	url := c.BaseURL + r.path
	req, err := http.NewRequest(r.method, url, r.body)
	if err != nil {
		return nil, fmt.Errorf("cannot create request: %w", err)
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if r.body != nil {
		// JSON in, JSON out: without the content type the API answers 422
		// invalid_request to every POST (the authz conformance suite found it).
		contentType := r.contentType
		if contentType == "" {
			contentType = "application/json"
		}
		req.Header.Set("Content-Type", contentType)
	}
	if r.contentLength >= 0 {
		req.ContentLength = r.contentLength
	}
	for key, value := range r.headers {
		req.Header.Set(key, value)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("cannot read response: %w", err)
	}
	if resp.StatusCode >= http.StatusBadRequest {
		// Non-2xx is an error for every CLI command: the body (the API's code/message
		// envelope or the JSONResponse detail) is attached verbatim.
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, payload)
	}
	return payload, nil
}

// ListProjectProjects List the projects this identity can access, oldest first (generated from the OpenAPI path /v1/projects).
func (c *Client) ListProjectProjects(limit string, cursor string) ([]byte, error) {
	path := "/v1/projects"
	query := url.Values{}
	if limit != "" {
		query.Add("limit", limit)
	}
	if cursor != "" {
		query.Add("cursor", cursor)
	}
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	return c.do(request{
		method:        "GET",
		path:          path,
		body:          nil,
		contentLength: -1,
	})
}

// CreateProjectProject Create a project (generated from the OpenAPI path /v1/projects).
func (c *Client) CreateProjectProject(body io.Reader) ([]byte, error) {
	return c.do(request{
		method:        "POST",
		path:          "/v1/projects",
		body:          body,
		contentLength: -1,
	})
}

// ReadProjectProject Read one project (generated from the OpenAPI path /v1/projects/{project_id}).
func (c *Client) ReadProjectProject(projectID string) ([]byte, error) {
	return c.do(request{
		method:        "GET",
		path:          fmt.Sprintf("/v1/projects/%s", projectID),
		body:          nil,
		contentLength: -1,
	})
}

// UpdateProjectProject Update name/description (owner only) (generated from the OpenAPI path /v1/projects/{project_id}).
func (c *Client) UpdateProjectProject(projectID string, body io.Reader) ([]byte, error) {
	return c.do(request{
		method:        "PATCH",
		path:          fmt.Sprintf("/v1/projects/%s", projectID),
		body:          body,
		contentLength: -1,
	})
}

// ArchiveProject Archive a project (owner only): the project becomes read-only (generated from the OpenAPI path /v1/projects/{project_id}/archive).
func (c *Client) ArchiveProject(projectID string) ([]byte, error) {
	return c.do(request{
		method:        "POST",
		path:          fmt.Sprintf("/v1/projects/%s/archive", projectID),
		body:          nil,
		contentLength: -1,
	})
}

// UploadArtifact Upload an artifact (streamed, 2 GB cap, SHA-256 on the stream) (generated from the OpenAPI path /v1/projects/{project_id}/artifacts).
func (c *Client) UploadArtifact(projectID string, body io.Reader, contentLength int64, artifactID string, filename string) ([]byte, error) {
	return c.do(request{
		method:        "POST",
		path:          fmt.Sprintf("/v1/projects/%s/artifacts", projectID),
		body:          body,
		contentType:   "application/octet-stream",
		contentLength: contentLength,
		headers: map[string]string{
			"x-rex-artifact-id": artifactID,
			"x-rex-filename":    filename,
		},
	})
}

// ListArtifactEvidence The project's signed evidence records, oldest last (generated from the OpenAPI path /v1/projects/{project_id}/evidence).
func (c *Client) ListArtifactEvidence(projectID string) ([]byte, error) {
	return c.do(request{
		method:        "GET",
		path:          fmt.Sprintf("/v1/projects/%s/evidence", projectID),
		body:          nil,
		contentLength: -1,
	})
}

// CreateMembershipInvitation Invite a subject with a permitted role (owner only); single-use, expiring, identity-bound (generated from the OpenAPI path /v1/projects/{project_id}/invitations).
func (c *Client) CreateMembershipInvitation(projectID string, body io.Reader) ([]byte, error) {
	return c.do(request{
		method:        "POST",
		path:          fmt.Sprintf("/v1/projects/%s/invitations", projectID),
		body:          body,
		contentLength: -1,
	})
}

// RevokeInvitation Revoke an invitation (owner only) (generated from the OpenAPI path /v1/projects/{project_id}/invitations/{invitation_id}).
func (c *Client) RevokeInvitation(projectID string, invitationID string) ([]byte, error) {
	return c.do(request{
		method:        "DELETE",
		path:          fmt.Sprintf("/v1/projects/%s/invitations/%s", projectID, invitationID),
		body:          nil,
		contentLength: -1,
	})
}

// AcceptInvitation Accept an invitation as the invited identity: creates the membership (generated from the OpenAPI path /v1/projects/{project_id}/invitations/{invitation_id}/accept).
func (c *Client) AcceptInvitation(projectID string, invitationID string) ([]byte, error) {
	return c.do(request{
		method:        "POST",
		path:          fmt.Sprintf("/v1/projects/%s/invitations/%s/accept", projectID, invitationID),
		body:          nil,
		contentLength: -1,
	})
}

// ListMembershipMembers List the project's members, oldest first (generated from the OpenAPI path /v1/projects/{project_id}/members).
func (c *Client) ListMembershipMembers(projectID string, limit string, cursor string) ([]byte, error) {
	path := fmt.Sprintf("/v1/projects/%s/members", projectID)
	query := url.Values{}
	if limit != "" {
		query.Add("limit", limit)
	}
	if cursor != "" {
		query.Add("cursor", cursor)
	}
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	return c.do(request{
		method:        "GET",
		path:          path,
		body:          nil,
		contentLength: -1,
	})
}

// AddMember Add a member with a permitted role (owner only) (generated from the OpenAPI path /v1/projects/{project_id}/members).
func (c *Client) AddMember(projectID string, body io.Reader) ([]byte, error) {
	return c.do(request{
		method:        "POST",
		path:          fmt.Sprintf("/v1/projects/%s/members", projectID),
		body:          body,
		contentLength: -1,
	})
}

// RemoveMember Remove a member (owner only); their access ends immediately (generated from the OpenAPI path /v1/projects/{project_id}/members/{subject}).
func (c *Client) RemoveMember(projectID string, subject string) ([]byte, error) {
	return c.do(request{
		method:        "DELETE",
		path:          fmt.Sprintf("/v1/projects/%s/members/%s", projectID, subject),
		body:          nil,
		contentLength: -1,
	})
}

// ChangeMemberRole Change a member's role (owner only; the owner role itself moves only by transfer) (generated from the OpenAPI path /v1/projects/{project_id}/members/{subject}).
func (c *Client) ChangeMemberRole(projectID string, subject string, body io.Reader) ([]byte, error) {
	return c.do(request{
		method:        "PATCH",
		path:          fmt.Sprintf("/v1/projects/%s/members/%s", projectID, subject),
		body:          body,
		contentLength: -1,
	})
}

// ListNote List notes, oldest first (generated from the OpenAPI path /v1/projects/{project_id}/notes).
func (c *Client) ListNote(projectID string, limit string, cursor string) ([]byte, error) {
	path := fmt.Sprintf("/v1/projects/%s/notes", projectID)
	query := url.Values{}
	if limit != "" {
		query.Add("limit", limit)
	}
	if cursor != "" {
		query.Add("cursor", cursor)
	}
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	return c.do(request{
		method:        "GET",
		path:          path,
		body:          nil,
		contentLength: -1,
	})
}

// CreateNote Create a note (generated from the OpenAPI path /v1/projects/{project_id}/notes).
func (c *Client) CreateNote(projectID string, body io.Reader) ([]byte, error) {
	return c.do(request{
		method:        "POST",
		path:          fmt.Sprintf("/v1/projects/%s/notes", projectID),
		body:          body,
		contentLength: -1,
	})
}

// ReadNote Read one note (generated from the OpenAPI path /v1/projects/{project_id}/notes/{note_id}).
func (c *Client) ReadNote(projectID string, noteID string) ([]byte, error) {
	return c.do(request{
		method:        "GET",
		path:          fmt.Sprintf("/v1/projects/%s/notes/%s", projectID, noteID),
		body:          nil,
		contentLength: -1,
	})
}

// TransferOwnership Transfer ownership to an existing member (owner only) (generated from the OpenAPI path /v1/projects/{project_id}/transfer-ownership).
func (c *Client) TransferOwnership(projectID string, body io.Reader) ([]byte, error) {
	return c.do(request{
		method:        "POST",
		path:          fmt.Sprintf("/v1/projects/%s/transfer-ownership", projectID),
		body:          body,
		contentLength: -1,
	})
}
