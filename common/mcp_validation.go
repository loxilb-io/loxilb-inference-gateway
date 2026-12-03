package common

import (
	"crypto/x509"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

func mcpRequired(fields ...string) error {
	for i := 0; i < len(fields); i += 2 {
		if fields[i+1] == "" {
			return fmt.Errorf("%s is required", fields[i])
		}
	}
	return nil
}

func validateMCPEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Contains(endpoint, "#") {
		return fmt.Errorf("token_endpoint must be an absolute HTTPS URL with a host and without userinfo or fragment")
	}
	return nil
}

func MCPCAState(path string) string {
	if path != "" {
		pem, err := os.ReadFile(path)
		if err != nil || !x509.NewCertPool().AppendCertsFromPEM(pem) {
			return MCPCAUnavailable
		}
	}
	return MCPReady
}

func (p MCPAuthzProviderConfig) Validate(restore bool) error {
	if !ValidMCPName(p.Name) {
		return fmt.Errorf("name must match [a-z0-9-]{1,63}")
	}
	if err := mcpRequired("jwt_auth_profile", p.JWTAuthProfile, "token_endpoint", p.TokenEndpoint,
		"audience", p.Audience, "resource_server", p.ResourceServer); err != nil {
		return err
	}
	if p.Type != MCPProviderKeycloak {
		return fmt.Errorf("type must be keycloak-uma")
	}
	if err := validateMCPEndpoint(p.TokenEndpoint); err != nil {
		return err
	}
	if !restore && MCPCAState(p.CAPath) != MCPReady {
		return fmt.Errorf("ca_path must name a readable PEM CA bundle")
	}
	for _, bound := range []struct {
		field           string
		value, min, max int32
	}{
		{"snapshot_ttl_sec", p.SnapshotTTL, 0, 45},
		{"lookup_timeout_ms", p.LookupTimeout, 100, 5000},
		{"max_concurrent_lookups", p.MaxConcurrentLookups, 1, 256},
		{"max_pending", p.MaxPending, 1, 65536},
		{"max_snapshots", p.MaxSnapshots, 1, 1000000},
		{"max_resources", p.MaxResources, 1, 256},
		{"max_response_bytes", p.MaxResponseBytes, 4096, 4194304},
	} {
		if bound.value < bound.min || bound.value > bound.max {
			return fmt.Errorf("%s must be between %d and %d", bound.field, bound.min, bound.max)
		}
	}
	return nil
}

func (p MCPAuthzProviderConfig) ValidateJWT(jwt JWTAuthProfileMod) error {
	if jwt.Name == "" {
		return fmt.Errorf("jwt_auth_profile %q does not exist", p.JWTAuthProfile)
	}
	if !slices.Contains(jwt.Audiences, p.Audience) {
		return fmt.Errorf("jwt_auth_profile %q audiences must include provider audience %q", p.JWTAuthProfile, p.Audience)
	}
	if jwt.AuthorizationPassthrough {
		return fmt.Errorf("jwt_auth_profile %q must have authorization_passthrough=false", p.JWTAuthProfile)
	}
	return nil
}

func (p MCPProfileConfig) Validate() error {
	if !ValidMCPName(p.Name) {
		return fmt.Errorf("name must match [a-z0-9-]{1,63}")
	}
	if err := mcpRequired("authz_provider", p.AuthzProvider, "resource", p.Resource); err != nil {
		return err
	}
	if len(p.ToolScopes) > 64 {
		return fmt.Errorf("tool_scopes must contain at most 64 entries")
	}
	for name, scope := range p.ToolScopes {
		if len(name) == 0 || len(name) > 127 || !utf8.ValidString(name) ||
			strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return fmt.Errorf("tool_scopes keys must be valid MCP tool names of 1 to 127 UTF-8 bytes")
		}
		if scope == "" {
			return fmt.Errorf("tool_scopes[%q] must be a non-empty string", name)
		}
	}
	return nil
}

func (c MCPCredentialMetadata) Validate(restore bool) error {
	if !ValidMCPName(c.Name) {
		return fmt.Errorf("name must match [a-z0-9-]{1,63}")
	}
	switch c.Type {
	case MCPCredentialBearer:
		for _, f := range []struct{ name, value string }{
			{"token_endpoint", c.TokenEndpoint}, {"client_id", c.ClientID}, {"scope", c.Scope}, {"ca_path", c.CAPath},
		} {
			if f.value != "" {
				return fmt.Errorf("%s is not valid for credential type %q", f.name, c.Type)
			}
		}
	case MCPCredentialOAuth:
		if err := mcpRequired("token_endpoint", c.TokenEndpoint, "client_id", c.ClientID); err != nil {
			return err
		}
		if err := validateMCPEndpoint(c.TokenEndpoint); err != nil {
			return err
		}
		if !restore && MCPCAState(c.CAPath) != MCPReady {
			return fmt.Errorf("ca_path must name a readable PEM CA bundle")
		}
	default:
		return fmt.Errorf("type must be oauth2-client-credentials or static-bearer")
	}
	return nil
}

func ValidMCPBearer(secret string) bool {
	return len(secret) <= 4096 && !strings.ContainsFunc(secret, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

func MCPProtected(serv LbServiceArg) bool {
	return serv.MCPProfile != "" || serv.MCPProtocolVersion == MCPManagedProtocolVersion
}

func ValidateMCPPrerequisites(serv LbServiceArg, provider MCPAuthzProviderConfig, queueEnabled bool) error {
	if serv.JwtAuthProfile != provider.JWTAuthProfile {
		return fmt.Errorf("jwt_auth_profile must match the jwt_auth_profile of the mcp_profile provider")
	}
	if serv.ApiKeyAuth != "jwt" {
		return fmt.Errorf("mcp_profile requires api_key_auth=jwt")
	}
	if serv.HostUrl == "" || strings.Contains(serv.HostUrl, "*") {
		return fmt.Errorf("mcp_profile requires a non-empty host without wildcards")
	}
	if serv.PathMatchMode != "exact" || serv.PathPrefix == "" {
		return fmt.Errorf("mcp_profile requires path_match_mode=exact and a non-empty path_prefix")
	}
	if queueEnabled && serv.FcMaxQueueWaitMs > 10000 {
		return fmt.Errorf("mcp_profile requires fc_max_queue_wait_ms to be at most 10000 when flow control is enabled")
	}
	return nil
}
