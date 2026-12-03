package loxinet

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"slices"

	cmn "github.com/loxilb-io/loxilb/common"
	tk "github.com/loxilb-io/loxilb/internal/tk"
	"github.com/loxilb-io/loxilb/pkg/snapshot"
)

// MCP declarations and rule references are serialized by mh.mtx.
type mcpConfig struct {
	providers     map[string]cmn.MCPAuthzProviderConfig
	profiles      map[string]cmn.MCPProfileRead
	credentials   map[string]cmn.MCPCredentialConfig
	lastProfileID uint32
}

func (na *NetAPIStruct) mcpAvailable() error {
	if na.BgpPeerMode {
		return cmn.ErrBgpOnlyMode
	}
	if mh.MCPConfig.providers == nil {
		return fmt.Errorf("MCP configuration not initialized")
	}
	return nil
}

func mcpArgument(err error) error {
	return &cmn.RuleArgumentError{Err: err}
}

func mcpMissing(resource, name string) error {
	return &cmn.MCPConfigNotFound{Resource: resource, Name: name}
}

func (c *mcpConfig) profilesForProvider(name string) []cmn.MCPProfileRead {
	var found []cmn.MCPProfileRead
	for _, profile := range c.profiles {
		if profile.AuthzProvider == name {
			found = append(found, profile)
		}
	}
	slices.SortFunc(found, func(a, b cmn.MCPProfileRead) int { return cmp.Compare(a.Name, b.Name) })
	return found
}

func (na *NetAPIStruct) NetMCPAuthzProviderPut(p cmn.MCPAuthzProviderConfig, restore bool) error {
	if err := p.Validate(restore); err != nil {
		return mcpArgument(err)
	}
	mh.mtx.Lock()
	defer mh.mtx.Unlock()
	if err := na.mcpAvailable(); err != nil {
		return err
	}
	mh.JWTAuthProfiles.mu.Lock()
	jwt := mh.JWTAuthProfiles.profiles[p.JWTAuthProfile]
	mh.JWTAuthProfiles.mu.Unlock()
	if err := p.ValidateJWT(jwt); err != nil {
		return mcpArgument(err)
	}
	c := &mh.MCPConfig
	profiles := c.profilesForProvider(p.Name)
	if len(profiles) > int(p.MaxResources) {
		return cmn.NewConflictError("max_resources: provider %q already has %d MCP profiles", p.Name, len(profiles))
	}
	for _, profile := range profiles {
		if invalid := mcpInvalidDependentRule(profile.Name, p); invalid != "" {
			return cmn.NewConflictError("mcpauthzprovider %q would invalidate load-balancer rule %s", p.Name, invalid)
		}
	}
	c.providers[p.Name] = p
	return nil
}

func (na *NetAPIStruct) NetMCPAuthzProviderList() ([]cmn.MCPAuthzProviderRead, error) {
	mh.mtx.Lock()
	if err := na.mcpAvailable(); err != nil {
		mh.mtx.Unlock()
		return nil, err
	}
	configs := slices.Collect(maps.Values(mh.MCPConfig.providers))
	mh.mtx.Unlock()
	slices.SortFunc(configs, func(a, b cmn.MCPAuthzProviderConfig) int { return cmp.Compare(a.Name, b.Name) })
	result := make([]cmn.MCPAuthzProviderRead, 0, len(configs))
	for _, p := range configs {
		result = append(result, cmn.MCPAuthzProviderRead{MCPAuthzProviderConfig: p, State: cmn.MCPCAState(p.CAPath)})
	}
	return result, nil
}

func (na *NetAPIStruct) NetMCPAuthzProviderDelete(name string) error {
	if !cmn.ValidMCPName(name) {
		return mcpArgument(fmt.Errorf("name must match [a-z0-9-]{1,63}"))
	}
	mh.mtx.Lock()
	defer mh.mtx.Unlock()
	if err := na.mcpAvailable(); err != nil {
		return err
	}
	c := &mh.MCPConfig
	if _, ok := c.providers[name]; !ok {
		return mcpMissing("mcpauthzprovider", name)
	}
	if len(c.profilesForProvider(name)) > 0 {
		return cmn.NewConflictError("mcpauthzprovider %q is referenced by one or more MCP profiles", name)
	}
	delete(c.providers, name)
	return nil
}

func (na *NetAPIStruct) NetMCPProfilePut(p cmn.MCPProfileConfig) error {
	if err := p.Validate(); err != nil {
		return mcpArgument(err)
	}
	mh.mtx.Lock()
	defer mh.mtx.Unlock()
	if err := na.mcpAvailable(); err != nil {
		return err
	}
	c := &mh.MCPConfig
	provider, ok := c.providers[p.AuthzProvider]
	if !ok {
		return mcpArgument(fmt.Errorf("authz_provider %q does not exist", p.AuthzProvider))
	}
	if _, ok := c.credentials[p.UpstreamCredential]; !ok && p.UpstreamCredential != "" {
		return mcpArgument(fmt.Errorf("upstream_credential %q does not exist", p.UpstreamCredential))
	}
	count := 1
	for _, peer := range c.profilesForProvider(p.AuthzProvider) {
		if peer.Name == p.Name {
			continue
		}
		count++
		if peer.Resource == p.Resource && peer.UpstreamCredential != p.UpstreamCredential {
			return cmn.NewConflictError("resource %q on authz_provider %q already uses a different upstream_credential", p.Resource, p.AuthzProvider)
		}
	}
	if count > int(provider.MaxResources) {
		return cmn.NewConflictError("authz_provider %q exceeds max_resources (%d)", provider.Name, provider.MaxResources)
	}
	if invalid := mcpInvalidDependentRule(p.Name, provider); invalid != "" {
		return cmn.NewConflictError("mcpprofile %q would invalidate load-balancer rule %s", p.Name, invalid)
	}
	next, exists := c.profiles[p.Name]
	if exists {
		if next.Version == math.MaxInt64 {
			return cmn.NewConflictError("mcpprofile %q version space exhausted", p.Name)
		}
		next.Version++
	} else {
		if c.lastProfileID == math.MaxUint32 {
			return cmn.NewConflictError("mcpprofile id space exhausted")
		}
		c.lastProfileID++
		next.ID, next.Version = c.lastProfileID, 1
	}
	p.ToolScopes = maps.Clone(p.ToolScopes)
	next.MCPProfileConfig = p
	c.profiles[p.Name] = next
	return nil
}

func (na *NetAPIStruct) NetMCPProfileList() ([]cmn.MCPProfileRead, error) {
	mh.mtx.Lock()
	defer mh.mtx.Unlock()
	if err := na.mcpAvailable(); err != nil {
		return nil, err
	}
	result := make([]cmn.MCPProfileRead, 0, len(mh.MCPConfig.profiles))
	for _, p := range mh.MCPConfig.profiles {
		p.ToolScopes = maps.Clone(p.ToolScopes)
		p.ReferencedBy = mcpRuleReferences(p.Name)
		result = append(result, p)
	}
	slices.SortFunc(result, func(a, b cmn.MCPProfileRead) int { return cmp.Compare(a.Name, b.Name) })
	return result, nil
}

func (na *NetAPIStruct) NetMCPProfileDelete(name string) error {
	if !cmn.ValidMCPName(name) {
		return mcpArgument(fmt.Errorf("name must match [a-z0-9-]{1,63}"))
	}
	mh.mtx.Lock()
	defer mh.mtx.Unlock()
	if err := na.mcpAvailable(); err != nil {
		return err
	}
	if _, ok := mh.MCPConfig.profiles[name]; !ok {
		return mcpMissing("mcpprofile", name)
	}
	if len(mcpRuleReferences(name)) > 0 {
		return cmn.NewConflictError("mcpprofile %q is referenced by one or more load-balancer rules", name)
	}
	delete(mh.MCPConfig.profiles, name)
	return nil
}

func (na *NetAPIStruct) NetMCPCredentialPut(w cmn.MCPCredentialWrite) error {
	if w.Type == cmn.MCPCredentialBearer {
		for _, f := range []struct {
			name  string
			value *string
		}{
			{"token_endpoint", w.TokenEndpoint}, {"client_id", w.ClientID}, {"client_secret", w.ClientSecret},
			{"scope", w.Scope}, {"ca_path", w.CAPath},
		} {
			if f.value != nil {
				return mcpArgument(fmt.Errorf("%s is not valid for credential type %q", f.name, w.Type))
			}
		}
	}
	if w.Type == cmn.MCPCredentialOAuth && w.Bearer != nil {
		return mcpArgument(fmt.Errorf("bearer is not valid for credential type %q", w.Type))
	}
	p := cmn.MCPCredentialConfig{MCPCredentialMetadata: cmn.MCPCredentialMetadata{Name: w.Name, Type: w.Type}}
	if w.TokenEndpoint != nil {
		p.TokenEndpoint = *w.TokenEndpoint
	}
	if w.ClientID != nil {
		p.ClientID = *w.ClientID
	}
	if w.Scope != nil {
		p.Scope = *w.Scope
	}
	if w.CAPath != nil {
		p.CAPath = *w.CAPath
	}
	if err := p.MCPCredentialMetadata.Validate(false); err != nil {
		return mcpArgument(err)
	}
	field, secret := "client_secret", w.ClientSecret
	if w.Type == cmn.MCPCredentialBearer {
		field, secret = "bearer", w.Bearer
	}
	if secret != nil {
		if *secret == "" {
			return mcpArgument(fmt.Errorf("%s must not be empty", field))
		}
		if w.Type == cmn.MCPCredentialBearer && !cmn.ValidMCPBearer(*secret) {
			return mcpArgument(fmt.Errorf("bearer must be at most 4096 bytes and must not contain whitespace or control characters"))
		}
		sealed, err := snapshot.EncryptPlaintextSecretValue(*secret)
		if err != nil {
			return cmn.ErrMCPSecretStore
		}
		p.SealedSecret = sealed
	}
	mh.mtx.Lock()
	defer mh.mtx.Unlock()
	if err := na.mcpAvailable(); err != nil {
		return err
	}
	if secret == nil {
		prior, exists := mh.MCPConfig.credentials[p.Name]
		if !exists || prior.Type != p.Type {
			return mcpArgument(fmt.Errorf("%s is required", field))
		}
		p.SealedSecret = prior.SealedSecret
	}
	mh.MCPConfig.credentials[p.Name] = p
	return nil
}

func mcpCredentialRead(p cmn.MCPCredentialConfig) cmn.MCPCredentialRead {
	result := cmn.MCPCredentialRead{MCPCredentialMetadata: p.MCPCredentialMetadata, State: cmn.MCPSecretRequired}
	secret, err := snapshot.DecryptSecretValue(p.SealedSecret)
	if err == nil && secret != "" && (p.Type != cmn.MCPCredentialBearer || cmn.ValidMCPBearer(secret)) {
		digest := sha256.Sum256([]byte(secret))
		result.SecretDigest = hex.EncodeToString(digest[:8])
		result.State = cmn.MCPReady
	}
	if cmn.MCPCAState(p.CAPath) == cmn.MCPCAUnavailable {
		result.State = cmn.MCPCAUnavailable
	}
	return result
}

func (na *NetAPIStruct) NetMCPCredentialList() ([]cmn.MCPCredentialRead, error) {
	configs, err := na.NetMCPCredentialCapture()
	if err != nil {
		return nil, err
	}
	result := make([]cmn.MCPCredentialRead, 0, len(configs))
	for _, p := range configs {
		result = append(result, mcpCredentialRead(p))
	}
	return result, nil
}

func (na *NetAPIStruct) NetMCPCredentialDelete(name string) error {
	if !cmn.ValidMCPName(name) {
		return mcpArgument(fmt.Errorf("name must match [a-z0-9-]{1,63}"))
	}
	mh.mtx.Lock()
	defer mh.mtx.Unlock()
	if err := na.mcpAvailable(); err != nil {
		return err
	}
	c := &mh.MCPConfig
	if _, ok := c.credentials[name]; !ok {
		return mcpMissing("mcpupstreamcredential", name)
	}
	for _, p := range c.profiles {
		if p.UpstreamCredential == name {
			return cmn.NewConflictError("mcpupstreamcredential %q is referenced by one or more MCP profiles", name)
		}
	}
	delete(c.credentials, name)
	return nil
}

func (na *NetAPIStruct) NetMCPCredentialCapture() ([]cmn.MCPCredentialConfig, error) {
	mh.mtx.Lock()
	defer mh.mtx.Unlock()
	if err := na.mcpAvailable(); err != nil {
		return nil, err
	}
	configs := slices.Collect(maps.Values(mh.MCPConfig.credentials))
	slices.SortFunc(configs, func(a, b cmn.MCPCredentialConfig) int { return cmp.Compare(a.Name, b.Name) })
	return configs, nil
}

func (na *NetAPIStruct) NetMCPCredentialRestore(p cmn.MCPCredentialConfig) error {
	if err := snapshot.ValidateMCPCredential(p); err != nil {
		return mcpArgument(err)
	}
	if mcpCredentialRead(p).SecretDigest == "" {
		tk.LogIt(tk.LogWarning, "mcpupstreamcredential %q: secret_required on this node\n", p.Name)
	}
	mh.mtx.Lock()
	defer mh.mtx.Unlock()
	if err := na.mcpAvailable(); err != nil {
		return err
	}
	mh.MCPConfig.credentials[p.Name] = p
	return nil
}
