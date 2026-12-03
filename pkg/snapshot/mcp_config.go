package snapshot

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"

	cmn "github.com/loxilb-io/loxilb/common"
)

func ValidateMCPCredential(p cmn.MCPCredentialConfig) error {
	if err := p.MCPCredentialMetadata.Validate(true); err != nil {
		return err
	}
	if p.SealedSecret == "" {
		return nil
	}
	if !IsEncryptedSecretValue(p.SealedSecret) {
		return fmt.Errorf("mcpupstreamcredential %q: snapshot secret is not encrypted", p.Name)
	}
	data, err := base64.StdEncoding.Strict().DecodeString(p.SealedSecret[len(secretValuePrefix):])
	if err != nil || len(data) <= sivNonceLen+16 {
		return fmt.Errorf("mcpupstreamcredential %q: malformed encrypted snapshot secret", p.Name)
	}
	return nil
}

// mcpDomain applies the common snapshot lifecycle to the three named MCP domains.
func mcpDomain[T any](name string, field func(*Domains) *[]T,
	get func(cmn.MCPConfigHooks) ([]T, error), put func(cmn.MCPConfigHooks, T) error,
	remove func(cmn.MCPConfigHooks, string) error, itemName func(T) string) DomainEntry {
	return DomainEntry{
		Name: name,
		Get: func(h Hooks, d *Document) error {
			items, err := get(h)
			if err != nil {
				return err
			}
			*field(&d.Domains) = items
			return nil
		},
		Apply: func(h Hooks, d *Document, _ bool) (int, int, error) {
			items := *field(&d.Domains)
			for i, item := range items {
				if err := put(h, item); err != nil {
					return i, 0, fmt.Errorf("apply %s %q: %w", name, itemName(item), err)
				}
			}
			return len(items), 0, nil
		},
		Delete: func(h Hooks) (int, error) {
			items, err := get(h)
			if err != nil {
				return 0, err
			}
			n := 0
			var errs []error
			for _, item := range items {
				if err := remove(h, itemName(item)); err != nil {
					errs = append(errs, err)
				} else {
					n++
				}
			}
			return n, errors.Join(errs...)
		},
	}
}

func captureMCPProviders(h cmn.MCPConfigHooks) ([]cmn.MCPAuthzProviderConfig, error) {
	items, err := h.NetMCPAuthzProviderList()
	result := make([]cmn.MCPAuthzProviderConfig, 0, len(items))
	for _, item := range items {
		result = append(result, item.MCPAuthzProviderConfig)
	}
	return result, err
}

func captureMCPProfiles(h cmn.MCPConfigHooks) ([]cmn.MCPProfileConfig, error) {
	items, err := h.NetMCPProfileList()
	result := make([]cmn.MCPProfileConfig, 0, len(items))
	for _, item := range items {
		result = append(result, item.MCPProfileConfig)
	}
	return result, err
}

var mcpProviderDomain = mcpDomain(DomainMCPAuthzProvider, func(d *Domains) *[]cmn.MCPAuthzProviderConfig { return &d.MCPAuthzProvider },
	captureMCPProviders, func(h cmn.MCPConfigHooks, p cmn.MCPAuthzProviderConfig) error {
		return h.NetMCPAuthzProviderPut(p, true)
	},
	cmn.MCPConfigHooks.NetMCPAuthzProviderDelete, func(p cmn.MCPAuthzProviderConfig) string { return p.Name })

var mcpCredentialDomain = mcpDomain(DomainMCPCredential, func(d *Domains) *[]cmn.MCPCredentialConfig { return &d.MCPCredential },
	cmn.MCPConfigHooks.NetMCPCredentialCapture, cmn.MCPConfigHooks.NetMCPCredentialRestore,
	cmn.MCPConfigHooks.NetMCPCredentialDelete, func(c cmn.MCPCredentialConfig) string { return c.Name })

var mcpProfileDomain = mcpDomain(DomainMCPProfile, func(d *Domains) *[]cmn.MCPProfileConfig { return &d.MCPProfile },
	captureMCPProfiles, cmn.MCPConfigHooks.NetMCPProfilePut,
	cmn.MCPConfigHooks.NetMCPProfileDelete, func(p cmn.MCPProfileConfig) string { return p.Name })

// A scoped replacement can update a dependency in place when its selected
// name survives and an unselected object still refers to it. Guarded deletes
// remain in force for every other object. Apply uses the original hooks.
type mcpScopedWipe struct {
	Hooks
	jwt, providers, credentials, profiles map[string]bool
}

func (h mcpScopedWipe) NetJWTAuthProfileGet() ([]cmn.JWTAuthProfileMod, error) {
	rows, err := h.Hooks.NetJWTAuthProfileGet()
	return slices.DeleteFunc(slices.Clone(rows), func(p cmn.JWTAuthProfileMod) bool { return h.jwt[p.Name] }), err
}

func (h mcpScopedWipe) NetMCPAuthzProviderList() ([]cmn.MCPAuthzProviderRead, error) {
	rows, err := h.Hooks.NetMCPAuthzProviderList()
	return slices.DeleteFunc(slices.Clone(rows), func(p cmn.MCPAuthzProviderRead) bool { return h.providers[p.Name] }), err
}

func (h mcpScopedWipe) NetMCPCredentialCapture() ([]cmn.MCPCredentialConfig, error) {
	rows, err := h.Hooks.NetMCPCredentialCapture()
	return slices.DeleteFunc(slices.Clone(rows), func(p cmn.MCPCredentialConfig) bool { return h.credentials[p.Name] }), err
}

func (h mcpScopedWipe) NetMCPProfileList() ([]cmn.MCPProfileRead, error) {
	rows, err := h.Hooks.NetMCPProfileList()
	return slices.DeleteFunc(slices.Clone(rows), func(p cmn.MCPProfileRead) bool { return h.profiles[p.Name] }), err
}

func mcpRestoreWipe(h Hooks, desired *Document, entries []DomainEntry) error {
	names := entryNames(entries)
	selected := func(name string) bool { return slices.Contains(names, name) }
	wipe := mcpScopedWipe{Hooks: h}
	if !selected(DomainMCPAuthzProvider) && selected(DomainJWTAuthProfile) && len(desired.Domains.JWTAuthProfile) != 0 {
		live, err := h.NetMCPAuthzProviderList()
		if err != nil && !isSubsystemUnavailable(err) {
			return err
		}
		wipe.jwt = make(map[string]bool)
		for _, p := range live {
			wipe.jwt[p.JWTAuthProfile] = slices.ContainsFunc(desired.Domains.JWTAuthProfile, func(j cmn.JWTAuthProfileMod) bool {
				return j.Name == p.JWTAuthProfile
			})
		}
	}
	if !selected(DomainMCPProfile) && (selected(DomainMCPAuthzProvider) || selected(DomainMCPCredential)) {
		live, err := h.NetMCPProfileList()
		if err != nil && !isSubsystemUnavailable(err) {
			return err
		}
		wipe.providers, wipe.credentials = make(map[string]bool), make(map[string]bool)
		for _, p := range live {
			wipe.providers[p.AuthzProvider] = selected(DomainMCPAuthzProvider) &&
				slices.ContainsFunc(desired.Domains.MCPAuthzProvider, func(v cmn.MCPAuthzProviderConfig) bool { return v.Name == p.AuthzProvider })
			wipe.credentials[p.UpstreamCredential] = selected(DomainMCPCredential) &&
				slices.ContainsFunc(desired.Domains.MCPCredential, func(c cmn.MCPCredentialConfig) bool { return c.Name == p.UpstreamCredential })
		}
	}
	if !selected(DomainLoadBalancer) && selected(DomainMCPProfile) && len(desired.Domains.MCPProfile) != 0 {
		live, err := h.NetLbRuleGet()
		if err != nil && !isSubsystemUnavailable(err) {
			return err
		}
		wipe.profiles = make(map[string]bool)
		for _, rule := range live {
			name := string(rule.Serv.MCPProfile)
			if name != "" && slices.ContainsFunc(desired.Domains.MCPProfile, func(p cmn.MCPProfileConfig) bool { return p.Name == name }) {
				wipe.profiles[name] = true
			}
		}
	}
	_, err := Wipe(wipe, names)
	return err
}
