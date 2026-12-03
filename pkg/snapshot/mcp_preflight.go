package snapshot

import (
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"

	cmn "github.com/loxilb-io/loxilb/common"
)

func MCPListenerKey(serv cmn.LbServiceArg) string {
	ip := net.ParseIP(serv.ServIP)
	vip := serv.ServIP
	if ip != nil {
		vip = ip.String()
	}
	return fmt.Sprintf("%s|%d|%s", vip, serv.ServPort, strings.ToLower(serv.Proto))
}

// ProtectedMCPListeners identifies cohorts before applying any member. A
// legacy rule file can include unprotected aliases of a protected listener.
func ProtectedMCPListeners(rules []cmn.LbRuleMod) map[string]bool {
	protected := make(map[string]bool)
	for _, rule := range rules {
		if cmn.MCPProtected(rule.Serv) {
			protected[MCPListenerKey(rule.Serv)] = true
		}
	}
	return protected
}

func mcpPreflight(h Hooks, incoming *Document, entries []DomainEntry, boot bool) error {
	selected := make(map[string]bool, len(entries))
	for _, e := range entries {
		selected[e.Name] = true
	}
	if !selected[DomainMCPAuthzProvider] && !selected[DomainMCPCredential] && !selected[DomainMCPProfile] &&
		!selected[DomainLoadBalancer] && !selected[DomainJWTAuthProfile] && !selected[DomainL7Policy] {
		return nil
	}
	d := incoming.Domains
	read := func(name string, get func(Hooks, *Document) error) error {
		if selected[name] {
			return nil
		}
		live := &Document{}
		if err := get(h, live); err != nil {
			if isSubsystemUnavailable(err) {
				return nil
			}
			return err
		}
		switch name {
		case DomainMCPAuthzProvider:
			d.MCPAuthzProvider = live.Domains.MCPAuthzProvider
		case DomainMCPCredential:
			d.MCPCredential = live.Domains.MCPCredential
		case DomainMCPProfile:
			d.MCPProfile = live.Domains.MCPProfile
		case DomainJWTAuthProfile:
			d.JWTAuthProfile = live.Domains.JWTAuthProfile
		case DomainLoadBalancer:
			d.LoadBalancer = live.Domains.LoadBalancer
		case DomainL7Policy:
			d.L7Policy = live.Domains.L7Policy
		}
		return nil
	}
	if !selected[DomainLoadBalancer] {
		d.LoadBalancer = nil
		if err := read(DomainLoadBalancer, getLoadBalancer); err != nil {
			return err
		}
	} else if boot && len(ProtectedMCPListeners(d.LoadBalancer)) != 0 {
		// Boot is additive across retries, so previously published aliases
		// still participate in listener admission.
		rules, err := h.NetLbRuleGet()
		if err != nil && !isSubsystemUnavailable(err) {
			return err
		}
		d.LoadBalancer = append(slices.Clone(d.LoadBalancer), rules...)
	}
	protected := ProtectedMCPListeners(d.LoadBalancer)
	if len(protected) == 0 && !selected[DomainMCPAuthzProvider] && !selected[DomainMCPProfile] &&
		!selected[DomainMCPCredential] && !selected[DomainJWTAuthProfile] {
		return nil
	}
	if !selected[DomainMCPAuthzProvider] {
		d.MCPAuthzProvider = nil
	}
	if !selected[DomainMCPProfile] {
		d.MCPProfile = nil
	}
	if !selected[DomainMCPCredential] {
		d.MCPCredential = nil
	}
	if !selected[DomainJWTAuthProfile] {
		d.JWTAuthProfile = nil
	}
	if !selected[DomainL7Policy] {
		d.L7Policy = nil
	}
	for _, e := range []DomainEntry{mcpProviderDomain, mcpProfileDomain, mcpCredentialDomain} {
		if err := read(e.Name, e.Get); err != nil {
			return err
		}
	}
	if len(protected) == 0 && len(d.MCPAuthzProvider) == 0 && len(d.MCPProfile) == 0 && len(d.MCPCredential) == 0 {
		return nil
	}
	if err := read(DomainJWTAuthProfile, getJWTAuthProfile); err != nil {
		return err
	}
	if len(protected) > 0 {
		if err := read(DomainL7Policy, getL7Policy); err != nil {
			return err
		}
	}

	jwt := make(map[string]cmn.JWTAuthProfileMod)
	for _, item := range d.JWTAuthProfile {
		jwt[item.Name] = item
	}
	providers := make(map[string]cmn.MCPAuthzProviderConfig)
	for _, p := range d.MCPAuthzProvider {
		if err := p.Validate(true); err != nil {
			return fmt.Errorf("mcpauthzprovider %q: %s", p.Name, err)
		}
		if err := p.ValidateJWT(jwt[p.JWTAuthProfile]); err != nil {
			return fmt.Errorf("mcpauthzprovider %q: %s", p.Name, err)
		}
		providers[p.Name] = p
	}
	credentials := make(map[string]bool)
	for _, c := range d.MCPCredential {
		if err := ValidateMCPCredential(c); err != nil {
			return err
		}
		credentials[c.Name] = true
	}
	profiles := make(map[string]cmn.MCPProfileConfig)
	for _, p := range d.MCPProfile {
		if err := p.Validate(); err != nil {
			return fmt.Errorf("mcpprofile %q: %s", p.Name, err)
		}
		profiles[p.Name] = p
	}

	policies := make(map[string]bool)
	for _, policy := range d.L7Policy {
		policies[policy.LbId] = true
	}
	for _, rule := range d.LoadBalancer {
		s := rule.Serv
		key := MCPListenerKey(s)
		if !protected[key] || !cmn.MCPProtected(s) {
			continue
		}
		fail := func(format string, args ...any) error {
			return fmt.Errorf("loadbalancer listener %q: %s", key, fmt.Sprintf(format, args...))
		}
		if err := cmn.ValidateMCPPair(&s); err != nil {
			return fail("%s", err)
		}
		if err := cmn.ValidateMCPService(&s); err != nil {
			return fail("%s", err)
		}
		profile, ok := profiles[string(s.MCPProfile)]
		if !ok {
			return fail("mcp_profile %q does not exist", s.MCPProfile)
		}
		provider, ok := providers[profile.AuthzProvider]
		if !ok {
			return fail("authz_provider %q does not exist", profile.AuthzProvider)
		}
		if profile.UpstreamCredential != "" && !credentials[profile.UpstreamCredential] {
			return fail("upstream_credential %q does not exist", profile.UpstreamCredential)
		}
		if err := cmn.ValidateMCPPrerequisites(s, provider, s.FcMaxQueueDepth != 0); err != nil {
			return fail("%s", err)
		}
		for _, peer := range d.LoadBalancer {
			if MCPListenerKey(peer.Serv) != key {
				continue
			}
			if policies[peer.Serv.Id] {
				return fail("mcp_profile cannot share a listener with an attached L7 policy")
			}
			if peer.Serv.Mode != cmn.LBModeFullProxy {
				continue
			}
			id := peer.Serv.Id
			if id == "" {
				id = peer.Serv.HostUrl + peer.Serv.PathPrefix
			}
			if !cmn.MCPProtected(peer.Serv) {
				return fail("mcp_profile: %s shares this listener; all FullProxy rules on a listener must set mcp_profile or none may set it", id)
			}
			peerProfile, ok := profiles[string(peer.Serv.MCPProfile)]
			if !ok {
				return fail("mcp_profile %q does not exist", peer.Serv.MCPProfile)
			}
			if peerProfile.UpstreamCredential != "" && !credentials[peerProfile.UpstreamCredential] {
				return fail("upstream_credential %q does not exist", peerProfile.UpstreamCredential)
			}
			if peerProfile.AuthzProvider != profile.AuthzProvider {
				return fail("mcp_profile: %s shares this listener with a different authz_provider; all mcp_profile rules on a listener must use one provider", id)
			}
		}
		if selected[DomainLoadBalancer] {
			return fail("not yet available")
		}
	}

	counts := make(map[string]int)
	type resourceKey struct{ provider, resource string }
	resources := make(map[resourceKey]string)
	for _, name := range slices.Sorted(maps.Keys(profiles)) {
		p := profiles[name]
		provider, ok := providers[p.AuthzProvider]
		if !ok {
			return fmt.Errorf("mcpprofile %q: authz_provider %q does not exist", p.Name, p.AuthzProvider)
		}
		if p.UpstreamCredential != "" && !credentials[p.UpstreamCredential] {
			return fmt.Errorf("mcpprofile %q: upstream_credential %q does not exist", p.Name, p.UpstreamCredential)
		}
		counts[provider.Name]++
		if counts[provider.Name] > int(provider.MaxResources) {
			return fmt.Errorf("authz_provider %q exceeds max_resources (%d)", provider.Name, provider.MaxResources)
		}
		key := resourceKey{provider.Name, p.Resource}
		if credential, exists := resources[key]; exists && credential != p.UpstreamCredential {
			return fmt.Errorf("resource %q on authz_provider %q already uses a different upstream_credential", p.Resource, provider.Name)
		}
		resources[key] = p.UpstreamCredential
	}
	return nil
}
