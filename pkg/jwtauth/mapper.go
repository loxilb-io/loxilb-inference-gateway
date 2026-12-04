/*
 * Copyright (c) 2026 LoxiLB Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package jwtauth

import (
	"fmt"
	"strings"
	"time"

	rl "github.com/loxilb-io/loxilb/pkg/ratelimit"
)

// Claims is the gateway-facing identity mapped out of a verified token.
// Everything here already passed signature and registered-claim checks.
type Claims struct {
	// Subject and ExpiresAt are populated by VerifyMCP from the verified payload.
	Subject   string
	ExpiresAt time.Time
	// Tenant is the metering identity; never empty (an unattributable
	// token is denied during mapping).
	Tenant string
	// User is the per-user QoS identity (usually sub). May be empty when
	// the configured user claim is absent — the QoS ladder then falls
	// through to tenant scope.
	User string
	// Username is display-only.
	Username string
	// Roles is the raw configured roles array, for logging/debugging.
	Roles []string

	// AllowedModels is the model accept-list derived from the token, in
	// force when AllowAllModels is false. Empty with AllowAllModels false
	// means every model is denied.
	AllowedModels []string
	// AllowAllModels is true only when the token yields no model claims
	// and the profile opted into allow-all.
	AllowAllModels bool
}

// identityMaxBytes is the longest identity the data plane can carry whole.
// It mirrors the 128-byte tenant_id/user_id buffers in the admission ABI
// (loxilb-ebpf common/sockproxy_ai_admit.h), which are filled with strncpy
// and so keep 127 bytes plus a terminator. Anything longer is not shortened
// downstream, it is SILENTLY shortened: two identities sharing a 127-byte
// prefix arrive as one, sharing a quota bucket, an X-Auth-* value and a
// metric label. Refusing here keeps that from being expressible.
const identityMaxBytes = 127

// safeIdentity reports whether a mapped identity can be carried without
// changing the meaning of anything that carries it.
//
// The gateway splices tenant and user into upstream request headers with a
// plain "name: value\r\n" write and no escaping, so a CR or LF in the value
// does not travel as data — it terminates the header and begins another one
// inside a request the backend trusts precisely because the gateway built
// it. The same string is also written to log lines and carried as a metric
// label. A signature does not make a claim safe: it proves the IdP minted
// the token, and IdPs mint what their directories hold, including tenant
// attributes filled by self-service registration and user claims mapped to
// an address the account owner picks.
//
// C0 controls and DEL are refused outright rather than escaped: no
// legitimate tenant or user identity contains one, and an identity that
// cannot be represented safely is better refused than rewritten into an
// identity nobody chose. Bytes above 0x7E are left alone so non-ASCII
// identities keep working.
//
// '|' is refused for the same carried-whole reason, one layer down: the
// QoS accounting composes bucket keys as tenant|user (and deeper), so a
// pipe inside either value makes two DIFFERENT identity pairs share one
// bucket — ("t1", "a|b") and ("t1|a", "b") spend each other's quota. The
// config surface refuses it for operator-supplied names
// (pkg/aikey/qos_ladder.go ValidateQoSIdentity); claim-derived identities
// get the same refusal here, because an IdP directory is user-writable in
// exactly the ways the header-splice comment above describes.
func safeIdentity(s string) bool {
	if len(s) > identityMaxBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f || s[i] == '|' {
			return false
		}
	}
	return true
}

// Authorize checks a model name against the token-derived accept-list,
// with the same exact-string matching the API-key arm applies to its
// AllowedModels (pkg/loxinet/ai_gateway_dp.go). A non-nil error is a
// *VerdictError (403-class).
func (c *Claims) Authorize(model string) error {
	if c.AllowAllModels {
		return nil
	}
	for _, m := range c.AllowedModels {
		if m == model {
			return nil
		}
	}
	return deny403Model(fmt.Sprintf("model %q not in token's allowed set", model))
}

// mapClaims applies a profile's claim mapping to a verified payload.
func mapClaims(p *Profile, claims map[string]any) (*Claims, error) {
	out := &Claims{}

	// Tenant: the one mapping that can fail the request. A token that
	// cannot be attributed to a tenant cannot be metered, so it is denied
	// unless the profile names a fallback tenant. A present-but-non-string
	// (or empty) value is treated the same as absent: silently coercing
	// a number or object into a metering identity would let two different
	// tokens alias one bucket.
	if v, ok := lookupPath(claims, p.TenantClaim); ok {
		if s, isStr := v.(string); isStr && s != "" {
			out.Tenant = s
		}
	}
	if out.Tenant == "" {
		if p.DefaultTenant == "" {
			return nil, deny401(ReasonNoTenant,
				fmt.Sprintf("claim %q missing or not a usable string, and no default tenant", p.TenantClaim))
		}
		out.Tenant = p.DefaultTenant
	}

	if v, ok := lookupPath(claims, p.UserClaim); ok {
		if s, isStr := v.(string); isStr {
			out.User = s
		}
	}
	if v, ok := lookupPath(claims, p.UsernameClaim); ok {
		if s, isStr := v.(string); isStr {
			out.Username = s
		}
	}
	if v, ok := lookupPath(claims, p.RolesClaim); ok {
		out.Roles = stringSlice(v)
	}

	// Every identity that leaves this function reaches a header, a log line
	// or a metric label, so it is checked before any of them can be built.
	// The default tenant is checked with the rest: it lands in the same
	// header, and being operator-supplied makes it a configuration mistake
	// rather than an attack, not a safe value.
	for _, id := range []struct{ what, value string }{
		{"tenant", out.Tenant},
		{"user", out.User},
		{"username", out.Username},
	} {
		if !safeIdentity(id.value) {
			return nil, deny401(ReasonUnsafeIdentity,
				fmt.Sprintf("%s identity is not safe to carry (%d bytes; control characters and '|' not allowed)",
					id.what, len(id.value)))
		}
		// A value that BEGINS with a rate-limit scope prefix would round-trip
		// through the quota sync wire into another scope's bucket ("uq:x" as
		// a tenant IS a user-bucket wire key). The prefix list is the sync
		// layer's own, so the two vocabularies cannot drift apart.
		if rl.HasReservedScopePrefix(id.value) {
			return nil, deny401(ReasonUnsafeIdentity,
				fmt.Sprintf("%s identity collides with a reserved rate-limit scope prefix", id.what))
		}
	}

	// Model authorization, in order of authority:
	//  1. the models claim, when configured AND present — authoritative
	//     even when empty (an explicit empty list is a grant of nothing,
	//     not an absence);
	//  2. roles carrying the model prefix;
	//  3. neither yields a list → the profile's model_authz mode decides
	//     (claims-required denies everything, allow-all admits anything).
	if p.ModelsClaim != "" {
		if v, ok := lookupPath(claims, p.ModelsClaim); ok {
			out.AllowedModels = stringSlice(v)
			return out, nil
		}
	}
	for _, r := range out.Roles {
		if strings.HasPrefix(r, p.ModelRolePrefix) {
			if m := r[len(p.ModelRolePrefix):]; m != "" {
				out.AllowedModels = append(out.AllowedModels, m)
			}
		}
	}
	if len(out.AllowedModels) == 0 && p.ModelAuthz == ModelAuthzAllowAll {
		out.AllowAllModels = true
	}
	return out, nil
}

// lookupPath walks a dot-path through nested JSON objects. Claim names
// containing a literal dot are unsupported (documented on Profile).
func lookupPath(claims map[string]any, path string) (any, bool) {
	if path == "" {
		return nil, false
	}
	cur := any(claims)
	for _, seg := range strings.Split(path, ".") {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = obj[seg]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

// stringSlice extracts the string elements of a claim value that should be
// an array of strings. A bare string is accepted as a one-element list;
// non-string elements are dropped (they cannot name a model or role, and
// failing the whole token for one stray element would let a single bad
// mapper entry at the IdP lock every client out).
func stringSlice(v any) []string {
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
