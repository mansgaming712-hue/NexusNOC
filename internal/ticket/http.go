package ticket

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// maxResponse bounds how much of a ticket system's answer is read.
const maxResponse = 1 << 20

// client is the shared HTTP plumbing of both providers.
type client struct {
	hc      *http.Client
	base    string // validated base URL without a trailing slash
	auth    string // Authorization header value
	secrets []string
}

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// do sends a JSON request to base+path and decodes a JSON answer into out.
func (c *client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	u := c.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return permanentf("invalid request URL")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "NexusNOC-tickets/1")
	req.Header.Set("Authorization", c.auth)
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return err
	}
	if len(raw) > maxResponse {
		return permanentf("response too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// Redact before cutting to length, so a secret the server echoes
		// near the cut can't survive in part.
		return &HTTPError{Status: resp.StatusCode, Message: Truncate(Redact(remoteError(raw), c.secrets...), 200)}
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" && !strings.Contains(strings.ToLower(ct), "json") {
		// A sign-in page or proxy error served with 200.
		return permanentf("the server did not answer with JSON; check base_url")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return permanentf("could not read the server's answer")
	}
	return nil
}

// remoteError extracts the human-readable part of a Jira or ServiceNow error
// body without echoing arbitrary content back.
func remoteError(raw []byte) string {
	var v struct {
		ErrorMessages []string          `json:"errorMessages"`
		Errors        map[string]string `json:"errors"`
		Message       string            `json:"message"`
		Error         json.RawMessage   `json:"error"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	var parts []string
	parts = append(parts, v.ErrorMessages...)
	keys := make([]string, 0, len(v.Errors))
	for k := range v.Errors {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, k+": "+v.Errors[k])
	}
	if v.Message != "" {
		parts = append(parts, v.Message)
	}
	if len(v.Error) > 0 {
		// ServiceNow: {"error":{"message":"...","detail":"..."}}
		var e struct {
			Message string `json:"message"`
			Detail  string `json:"detail"`
		}
		var s string
		if json.Unmarshal(v.Error, &e) == nil {
			parts = append(parts, strings.TrimSpace(e.Message+" "+e.Detail))
		} else if json.Unmarshal(v.Error, &s) == nil {
			parts = append(parts, s)
		}
	}
	// Bounded by maxResponse; the caller redacts, then truncates.
	return OneLine(strings.Join(parts, "; "))
}

// New returns the provider for kind. hc must be a policy-bound client
// (notify.Client); settings must have passed Validate.
func New(kind string, s Settings, c Credentials, hc *http.Client) (Provider, error) {
	if hc == nil {
		return nil, errors.New("no HTTP client")
	}
	cl := &client{hc: hc, base: strings.TrimRight(s.BaseURL, "/")}
	switch kind {
	case KindJira:
		switch s.Auth {
		case AuthJiraCloud:
			cl.auth = basicAuth(s.Username, c.Token)
		case AuthJiraDataCenter:
			cl.auth = "Bearer " + c.Token
		default:
			return nil, fmt.Errorf("unknown jira auth %q", s.Auth)
		}
		cl.secrets = []string{c.Token, strings.TrimPrefix(cl.auth, "Basic ")}
		return &jira{c: cl, s: s}, nil
	case KindServiceNow:
		switch s.Auth {
		case AuthBasic:
			cl.auth = basicAuth(s.Username, c.Password)
		case AuthOAuth:
			cl.auth = "Bearer " + c.Token
		default:
			return nil, fmt.Errorf("unknown servicenow auth %q", s.Auth)
		}
		cl.secrets = []string{c.Token, c.Password, strings.TrimPrefix(cl.auth, "Basic ")}
		return &serviceNow{c: cl, s: s}, nil
	}
	return nil, fmt.Errorf("unknown ticket system %q", kind)
}
