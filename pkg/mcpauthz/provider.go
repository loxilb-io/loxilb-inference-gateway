// Package mcpauthz implements the Go admission decision for managed MCP routes.
package mcpauthz

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	cmn "github.com/loxilb-io/loxilb/common"
	"github.com/loxilb-io/loxilb/internal/tk"
)

type Code string

func (c Code) Error() string { return string(c) }

const (
	Allowed               Code = ""
	NeedAsync             Code = "need_async"
	Missing               Code = "missing_token"
	Invalid               Code = "invalid_token"
	Expired               Code = "token_expired"
	Unmapped              Code = "mcp_route_unmapped"
	MethodDenied          Code = "mcp_method_not_permitted"
	ToolDenied            Code = "mcp_tool_not_permitted"
	Unavailable           Code = "mcp_authz_unavailable"
	Busy                  Code = "mcp_authz_busy"
	CredentialUnavailable Code = "mcp_upstream_credential_unavailable"
)

type Grant struct {
	IDs    map[string]string
	Scopes map[string]map[string]bool
}
type Provider interface {
	Permissions(context.Context, string, []string) (Grant, error)
}

type permission struct {
	Name   string   `json:"rsname"`
	ID     string   `json:"rsid"`
	Scopes []string `json:"scopes"`
}

func bind(resources []string, rows []permission) Grant {
	g := Grant{map[string]string{}, map[string]map[string]bool{}}
	requested := make(map[string]bool, len(resources))
	for _, name := range resources {
		requested[name] = true
	}
	owners := map[string]string{}
	badNames := map[string]bool{}
	badIDs := map[string]bool{}
	for _, r := range rows {
		if r.ID == "" || !requested[r.Name] {
			badNames[r.Name] = true
			badIDs[r.ID] = true
		}
		if old, ok := g.IDs[r.Name]; ok && old != r.ID {
			badNames[r.Name] = true
			badIDs[old] = true
			badIDs[r.ID] = true
		}
		if old, ok := owners[r.ID]; ok && old != r.Name {
			badIDs[r.ID] = true
			badNames[old] = true
			badNames[r.Name] = true
		}
		owners[r.ID] = r.Name
		g.IDs[r.Name] = r.ID
		if g.Scopes[r.ID] == nil {
			g.Scopes[r.ID] = map[string]bool{}
		}
		for _, scope := range r.Scopes {
			if scope != "" {
				g.Scopes[r.ID][scope] = true
			}
		}
	}
	validScopes := make(map[string]map[string]bool)
	for name, id := range g.IDs {
		if badNames[name] || badIDs[id] || len(g.Scopes[id]) == 0 {
			delete(g.IDs, name)
		} else {
			validScopes[id] = g.Scopes[id]
		}
	}
	g.Scopes = validScopes
	return g
}

func endpointClient(endpoint, ca string, timeout time.Duration) (*http.Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("invalid HTTPS endpoint")
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	if ca != "" {
		pem, err := os.ReadFile(ca)
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_unavailable")
		}
		t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: t, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

type Keycloak struct {
	config cmn.MCPAuthzProviderConfig
	client *http.Client
}

func NewKeycloak(c cmn.MCPAuthzProviderConfig) (*Keycloak, error) {
	if err := c.Validate(false); err != nil {
		return nil, err
	}
	client, err := endpointClient(c.TokenEndpoint, c.CAPath, time.Duration(c.LookupTimeout)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	return &Keycloak{c, client}, nil
}
func postForm(ctx context.Context, client *http.Client, endpoint, bearer string, form url.Values, maxBytes int64) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, Unavailable
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, Unavailable
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return res.StatusCode, nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if err != nil || int64(len(body)) > maxBytes {
		return res.StatusCode, nil, Unavailable
	}
	return 200, body, nil
}
func (k *Keycloak) Permissions(ctx context.Context, bearer string, resources []string) (grant Grant, failure error) {
	if len(resources) == 0 {
		return Grant{}, ToolDenied
	}
	if len(resources) > int(k.config.MaxResources) {
		return Grant{}, Unavailable
	}
	start := time.Now()
	statusClass := 0
	defer func() {
		if failure == nil {
			return
		}
		u, _ := url.Parse(k.config.TokenEndpoint)
		digest := sha256.Sum256([]byte(bearer))
		tk.LogIt(tk.LogWarning, "MCP permission lookup failed host=%s status_class=%d duration=%s token_hash=%s", u.Hostname(), statusClass, time.Since(start), hex.EncodeToString(digest[:4]))
	}()

	f := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:uma-ticket"}, "audience": {k.config.ResourceServer}, "response_mode": {"permissions"}, "response_include_resource_name": {"true"}}
	for _, name := range resources {
		f.Add("permission", name)
	}
	status, b, err := postForm(ctx, k.client, k.config.TokenEndpoint, bearer, f, int64(k.config.MaxResponseBytes))
	statusClass = status / 100
	if err != nil {
		return Grant{}, Unavailable
	}
	switch status {
	case 401:
		return Grant{}, Invalid
	case 403:
		return Grant{}, ToolDenied
	case 200:
	default:
		return Grant{}, Unavailable
	}
	var rows []permission
	if json.Unmarshal(b, &rows) != nil || rows == nil {
		return Grant{}, Unavailable
	}
	return bind(resources, rows), nil
}
