package common

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

const (
	MCPProviderKeycloak = "keycloak-uma"
	MCPCredentialOAuth  = "oauth2-client-credentials"
	MCPCredentialBearer = "static-bearer"
	MCPReady            = "ready"
	MCPCAUnavailable    = "ca_unavailable"
	MCPSecretRequired   = "secret_required"
)

var mcpNamePattern = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)

func ValidMCPName(name string) bool { return mcpNamePattern.MatchString(name) }

// A scalar decoder rejects null without taking over strict object decoding.
type MCPProfileName string

func (name *MCPProfileName) UnmarshalJSON(raw []byte) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return fmt.Errorf("mcp_profile must not be null")
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	*name = MCPProfileName(value)
	return nil
}

type MCPAuthzProviderConfig struct {
	Name                 string `json:"name"`
	Type                 string `json:"type"`
	JWTAuthProfile       string `json:"jwt_auth_profile"`
	TokenEndpoint        string `json:"token_endpoint"`
	Audience             string `json:"audience"`
	ResourceServer       string `json:"resource_server"`
	CAPath               string `json:"ca_path,omitempty"`
	SnapshotTTL          int32  `json:"snapshot_ttl_sec"`
	LookupTimeout        int32  `json:"lookup_timeout_ms"`
	MaxConcurrentLookups int32  `json:"max_concurrent_lookups"`
	MaxPending           int32  `json:"max_pending"`
	MaxSnapshots         int32  `json:"max_snapshots"`
	MaxResources         int32  `json:"max_resources"`
	MaxResponseBytes     int32  `json:"max_response_bytes"`
}

func DefaultMCPAuthzProvider() MCPAuthzProviderConfig {
	return MCPAuthzProviderConfig{
		Type: MCPProviderKeycloak, SnapshotTTL: 30, LookupTimeout: 1000,
		MaxConcurrentLookups: 32, MaxPending: 256, MaxSnapshots: 10000,
		MaxResources: 64, MaxResponseBytes: 262144,
	}
}

type MCPAuthzProviderRead struct {
	MCPAuthzProviderConfig
	State string `json:"state"`
}

type MCPProfileConfig struct {
	Name               string            `json:"name"`
	AuthzProvider      string            `json:"authz_provider"`
	Resource           string            `json:"resource"`
	ToolScopes         map[string]string `json:"tool_scopes,omitempty"`
	UpstreamCredential string            `json:"upstream_credential,omitempty"`
	Description        string            `json:"description,omitempty"`
}

type MCPProfileRead struct {
	MCPProfileConfig
	ID           uint32   `json:"id"`
	Version      int64    `json:"version"`
	ReferencedBy []string `json:"referenced_by"`
}

type MCPCredentialMetadata struct {
	Name          string `json:"name"`
	Type          string `json:"type"`
	TokenEndpoint string `json:"token_endpoint,omitempty"`
	ClientID      string `json:"client_id,omitempty"`
	Scope         string `json:"scope,omitempty"`
	CAPath        string `json:"ca_path,omitempty"`
}

type MCPCredentialWrite struct {
	Name          string  `json:"name"`
	Type          string  `json:"type"`
	TokenEndpoint *string `json:"token_endpoint"`
	ClientID      *string `json:"client_id"`
	Scope         *string `json:"scope"`
	CAPath        *string `json:"ca_path"`
	ClientSecret  *string `json:"client_secret"`
	Bearer        *string `json:"bearer"`
}

type MCPCredentialConfig struct {
	MCPCredentialMetadata
	SealedSecret string `json:"sealed_secret,omitempty"`
}

type MCPCredentialRead struct {
	MCPCredentialMetadata
	State        string `json:"state"`
	SecretDigest string `json:"secret_digest,omitempty"`
}

var ErrMCPSecretStore = errors.New("mcpupstreamcredential secret could not be stored")

type MCPConfigNotFound struct{ Resource, Name string }

func (err *MCPConfigNotFound) Error() string {
	return fmt.Sprintf("%s %q not found", err.Resource, err.Name)
}

type MCPConfigHooks interface {
	NetMCPAuthzProviderPut(MCPAuthzProviderConfig, bool) error
	NetMCPAuthzProviderList() ([]MCPAuthzProviderRead, error)
	NetMCPAuthzProviderDelete(string) error
	NetMCPProfilePut(MCPProfileConfig) error
	NetMCPProfileList() ([]MCPProfileRead, error)
	NetMCPProfileDelete(string) error
	NetMCPCredentialPut(MCPCredentialWrite) error
	NetMCPCredentialList() ([]MCPCredentialRead, error)
	NetMCPCredentialDelete(string) error
	NetMCPCredentialCapture() ([]MCPCredentialConfig, error)
	NetMCPCredentialRestore(MCPCredentialConfig) error
}
