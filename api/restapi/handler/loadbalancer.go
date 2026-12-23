/*
 * Copyright (c) 2022 NetLOX Inc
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
package handler

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-openapi/runtime/middleware"
	"github.com/go-openapi/strfmt"
	"github.com/go-openapi/swag"
	"github.com/loxilb-io/loxilb/api/models"
	"github.com/loxilb-io/loxilb/api/restapi/operations"
	cmn "github.com/loxilb-io/loxilb/common"
	tk "github.com/loxilb-io/loxilb/internal/tk"
)

// stripV6Brackets normalizes an RFC-bracketed IPv6 literal ("[2001:db8::1]") to the bare
// form ServIP is stored in (net.IP.String => "2001:db8::1"). findLBRuleByKey does a raw
// string == on the UNBRACKETED ServIP, so a bracketed IPv6 path param would never match
// without this strip. Idempotent for IPv4 and already-bare input. When the stripped value
// is a valid IP literal it is returned bare; when it is NOT a parseable IP (e.g. a malformed
// path param) the stripped value is still returned so the downstream lookup simply misses
// and returns 404 rather than the handler panicking. This plan OWNS this helper;
// EXTENDS its application to the other composite-key paths (GET/PATCH/DELETE/status).
func stripV6Brackets(ip string) string {
	stripped := strings.Trim(ip, "[]")
	if net.ParseIP(stripped) == nil {
		// Not a clean IP literal after stripping — return the stripped form anyway so a
		// bracketed-but-otherwise-valid value still resolves; an outright malformed value
		// just falls through to a 404 (no rule will match it).
		return stripped
	}
	return stripped
}

func ConfigPostLoadbalancer(params operations.PostConfigLoadbalancerParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: Load balancer %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)

	// serviceArguments is optional in the schema, so a body without it
	// passes validation; everything below reads through it.
	if params.Attr.ServiceArguments == nil {
		return errorResponseWithCode(http.StatusBadRequest, "serviceArguments is required")
	}

	pres, err := parseLoadbalancerRequestPresence(rawLoadbalancerBodyFromContext(params.HTTPRequest.Context()))
	if err != nil {
		return errorResponseWithCode(http.StatusBadRequest, "malformed load-balancer body")
	}
	if pres.svcIsNull("mcp_protocol_version") {
		return errorResponseWithCode(http.StatusBadRequest, "mcp_protocol_version must not be null")
	}
	if err := pres.validatePDThresholds(); err != nil {
		return errorResponseWithCode(http.StatusBadRequest, err.Error())
	}
	if err := pres.validatePrefixAffinity(); err != nil {
		return errorResponseWithCode(http.StatusBadRequest, err.Error())
	}
	if err := pres.validateKVNumericArguments(params.Attr.ServiceArguments); err != nil {
		return errorResponseWithCode(http.StatusBadRequest, err.Error())
	}
	if err := pres.validateCHWBLArguments(params.Attr.ServiceArguments); err != nil {
		return errorResponseWithCode(http.StatusBadRequest, err.Error())
	}
	if err := pres.validateConnectionLimit(); err != nil {
		return errorResponseWithCode(http.StatusBadRequest, err.Error())
	}
	if err := pres.validateFcQueueFields(params.Attr.ServiceArguments); err != nil {
		return errorResponseWithCode(http.StatusBadRequest, err.Error())
	}
	if err := pres.validateFcGateFields(params.Attr.ServiceArguments); err != nil {
		return errorResponseWithCode(http.StatusBadRequest, err.Error())
	}
	if err := pres.validateFcBandFields(params.Attr.ServiceArguments); err != nil {
		return errorResponseWithCode(http.StatusBadRequest, err.Error())
	}
	if err := pres.validateHalfCloseMode(params.Attr.ServiceArguments); err != nil {
		return errorResponseWithCode(http.StatusBadRequest, err.Error())
	}
	if err := pres.validateAIDefaultReservation(params.Attr.ServiceArguments); err != nil {
		return errorResponseWithCode(http.StatusBadRequest, err.Error())
	}
	if err := validateBackendTLSArguments(params.Attr.ServiceArguments); err != nil {
		return errorResponseWithCode(http.StatusBadRequest, err.Error())
	}

	// Ports are 16-bit: refuse a value outside 0..65535 rather than narrow it.
	if p := params.Attr.ServiceArguments.Port; p != nil && (*p < 0 || *p > 65535) {
		return errorResponseWithCode(http.StatusBadRequest, fmt.Sprintf("serviceArguments.port %d is outside 0..65535", *p))
	}
	if pm := params.Attr.ServiceArguments.PortMax; pm < 0 || pm > 65535 {
		return errorResponseWithCode(http.StatusBadRequest, fmt.Sprintf("serviceArguments.portMax %d is outside 0..65535", pm))
	}

	var lbRules cmn.LbRuleMod

	if params.Attr.ServiceArguments.ExternalIP != nil {
		lbRules.Serv.ServIP = *params.Attr.ServiceArguments.ExternalIP
	}
	lbRules.Serv.PrivateIP = params.Attr.ServiceArguments.PrivateIP
	if params.Attr.ServiceArguments.Port != nil {
		lbRules.Serv.ServPort = uint16(*params.Attr.ServiceArguments.Port)
	}
	lbRules.Serv.ServPortMax = uint16(params.Attr.ServiceArguments.PortMax)
	lbRules.Serv.Proto = params.Attr.ServiceArguments.Protocol
	lbRules.Serv.BlockNum = params.Attr.ServiceArguments.Block
	lbRules.Serv.Sel = cmn.EpSelect(params.Attr.ServiceArguments.Sel)
	lbRules.Serv.Bgp = params.Attr.ServiceArguments.Bgp
	lbRules.Serv.Monitor = params.Attr.ServiceArguments.Monitor
	lbRules.Serv.Mode = cmn.LBMode(params.Attr.ServiceArguments.Mode)
	lbRules.Serv.Security = cmn.LBSec(params.Attr.ServiceArguments.Security)
	lbRules.Serv.InactiveTimeout = uint32(params.Attr.ServiceArguments.InactiveTimeOut)
	lbRules.Serv.Managed = params.Attr.ServiceArguments.Managed
	lbRules.Serv.ProbeType = params.Attr.ServiceArguments.Probetype
	lbRules.Serv.ProbePort = params.Attr.ServiceArguments.Probeport
	lbRules.Serv.ProbeReq = params.Attr.ServiceArguments.Probereq
	lbRules.Serv.ProbeResp = params.Attr.ServiceArguments.Proberesp
	lbRules.Serv.ProbeTimeout = params.Attr.ServiceArguments.ProbeTimeout
	lbRules.Serv.ProbeRetries = int(params.Attr.ServiceArguments.ProbeRetries)
	// per-listener member timeouts in MILLISECONDS (native unit,
	// no conversion). Additive/optional — 0/absent preserves today's behaviour. go-swagger
	// names the third field TimeoutTCPInspect (TCP acronym capitalization).
	lbRules.Serv.TimeoutMemberConnect = params.Attr.ServiceArguments.TimeoutMemberConnect
	lbRules.Serv.TimeoutMemberData = params.Attr.ServiceArguments.TimeoutMemberData
	lbRules.Serv.TimeoutTcpInspect = params.Attr.ServiceArguments.TimeoutTCPInspect
	// Per-service concurrent-connection ceiling, copied as declared; zero or
	// absent is unlimited. The rule stores it, every dataplane push carries it
	// and the conntrack selector refuses the (N+1)th SYN of a DNAT-mode rule.
	// Without this copy the field was accepted on the wire and went no further.
	lbRules.Serv.ConnectionLimit = params.Attr.ServiceArguments.ConnectionLimit
	lbRules.Serv.Name = params.Attr.ServiceArguments.Name
	lbRules.Serv.Oper = cmn.LBOp(params.Attr.ServiceArguments.Oper)
	lbRules.Serv.HostUrl = params.Attr.ServiceArguments.Host
	// honor a client-supplied stable opaque id verbatim; empty => the control
	// plane mints a UUIDv4 (resolveOpaqueID). Without this the POST handler silently dropped
	// the id so it could never be referenced — L7_POLICY attaches by this id.
	lbRules.Serv.Id = params.Attr.ServiceArguments.ID

	// P6: Path-based routing configuration (backward compatible - optional fields)
	lbRules.Serv.PathPrefix = params.Attr.ServiceArguments.PathPrefix
	if params.Attr.ServiceArguments.PathMatchMode != nil {
		lbRules.Serv.PathMatchMode = *params.Attr.ServiceArguments.PathMatchMode
	} else {
		lbRules.Serv.PathMatchMode = "disabled" // Default to hostname-only (backward compat)
	}
	// What the rule answers while it has no endpoints: 0 (absent) is 503.
	lbRules.Serv.NoEndpointStatus = int(params.Attr.ServiceArguments.NoEndpointStatus)
	// The rule writes X-Forwarded-For, -Proto and -Host itself (rules_forwarded_for.go).
	lbRules.Serv.ForwardedFor = params.Attr.ServiceArguments.ForwardedFor

	lbRules.Serv.ProxyProtocolV2 = params.Attr.ServiceArguments.Proxyprotocolv2
	// Directional sockmap acceleration - optional; nil/absent means "off" (domain treats "" as off)
	if params.Attr.ServiceArguments.SockMapMode != nil {
		lbRules.Serv.SockMapMode = *params.Attr.ServiceArguments.SockMapMode
	}
	pres.applyHalfCloseMode(&lbRules.Serv, params.Attr.ServiceArguments)
	pres.applyAIDefaultReservation(&lbRules.Serv, params.Attr.ServiceArguments)
	pres.applyAIObjectiveStrict(&lbRules.Serv, params.Attr.ServiceArguments)
	lbRules.Serv.Egress = params.Attr.ServiceArguments.Egress
	lbRules.Serv.TraceType = params.Attr.ServiceArguments.TraceType // Tracing catalog (independent from GPU routing)

	// Backend protocol capability. An omission is passed on as one: the rule
	// layer gives a new rule "http1" and leaves an existing rule's value alone.
	if params.Attr.ServiceArguments.BackendProtocol != nil {
		lbRules.Serv.BackendProtocol = *params.Attr.ServiceArguments.BackendProtocol
	}

	// AI model name for pool selection (empty = wildcard, backward compatible)
	lbRules.Serv.ModelName = params.Attr.ServiceArguments.ModelName

	// SSE (Server-Sent Events) streaming configuration
	lbRules.Serv.SSEMode = params.Attr.ServiceArguments.SseMode
	// Data-plane X-Api-Key policy, copied verbatim. The empty string means
	// the caller omitted it (the schema declares no default, so nothing is
	// materialized); the create-time "disabled" resolution lives in the rule
	// layer, in exactly one place.
	lbRules.Serv.ApiKeyAuth = params.Attr.ServiceArguments.APIKeyAuth
	lbRules.Serv.JwtAuthProfile = params.Attr.ServiceArguments.JwtAuthProfile
	lbRules.Serv.MaxStreamDurationSec = uint32(params.Attr.ServiceArguments.MaxStreamDurationSec)
	lbRules.Serv.BackendKeepaliveIntervalSec = uint32(params.Attr.ServiceArguments.BackendKeepaliveIntervalSec)

	// P/D disaggregation mode
	lbRules.Serv.PDDisaggMode = params.Attr.ServiceArguments.PdDisaggMode

	// P/D cache-aware routing (US-PD801)
	lbRules.Serv.PDCacheAwareMode = params.Attr.ServiceArguments.PdCacheAwareMode
	lbRules.Serv.PDSessionTTLSec = uint32(params.Attr.ServiceArguments.PdSessionTTLSec)
	lbRules.Serv.PDPrefillTimeoutSec = uint16(params.Attr.ServiceArguments.PdPrefillTimeoutSec)
	pres.applyPDThresholds(&lbRules.Serv, params.Attr.ServiceArguments)
	pres.applyPrefixAffinity(&lbRules.Serv, params.Attr.ServiceArguments)
	// The capacity admission queue of the service's pool, with presence so a
	// replace can reset a depth to the process default with an explicit 0.
	pres.applyFcQueue(&lbRules.Serv, params.Attr.ServiceArguments)
	pres.applyFcGate(&lbRules.Serv, params.Attr.ServiceArguments)
	pres.applyFcBand(&lbRules.Serv, params.Attr.ServiceArguments)

	// Per-endpoint circuit breaker. Resolved HERE, in exactly one place, so
	// create and update behave identically. An omitted field on a P/D rule
	// resolves to enabled — previously that default was applied out of band
	// by a create-path goroutine that hardcoded enable=true (and a
	// failure threshold of 3, contradicting the documented 5), never wrote
	// the rule back, and did not run on update: a rule UPDATE therefore
	// silently disabled the breaker for the life of the rule while the API
	// kept reading absent. The resolved value is what the rule stores, what
	// GET reports, and what the datapath receives on every push.
	if params.Attr.ServiceArguments.CbEnable != nil {
		lbRules.Serv.CbEnable = *params.Attr.ServiceArguments.CbEnable
	} else {
		lbRules.Serv.CbEnable = params.Attr.ServiceArguments.PdDisaggMode
	}

	// KV-Cache Exact Routing
	lbRules.Serv.KvExactMode = uint8(params.Attr.ServiceArguments.KvExactMode)
	lbRules.Serv.KvBlockSize = uint32(params.Attr.ServiceArguments.KvBlockSize)
	lbRules.Serv.KvHashAlgo = params.Attr.ServiceArguments.KvHashAlgo
	lbRules.Serv.KvZmqPort = uint16(params.Attr.ServiceArguments.KvZmqPort)
	lbRules.Serv.KvWarmupSec = uint32(params.Attr.ServiceArguments.KvWarmupSec)
	// per-rule KV engine + SGLang DP rank count. Absent ⇒ zero
	// values ⇒ byte-identical vLLM behavior (default-OFF additive chain).
	lbRules.Serv.KvEngineType = params.Attr.ServiceArguments.KvEngineType
	lbRules.Serv.KvDpRankCount = uint16(params.Attr.ServiceArguments.KvDpRankCount)
	// KV-exact API-surface declaration + model-profile binding. Absent ⇒ zero
	// values ⇒ legacy profile-less behavior (default-OFF additive chain).
	lbRules.Serv.KvExactApiMode = params.Attr.ServiceArguments.KvExactAPIMode
	lbRules.Serv.KvModelProfile = params.Attr.ServiceArguments.KvModelProfile
	lbRules.Serv.PDBootstrapPort = uint16(params.Attr.ServiceArguments.PdBootstrapPort)
	// Endpoint Picker (EPP) client. Absent ⇒ zero values ⇒ the rule's own
	// selection ladder, byte-identical to a rule without these fields.
	applyEppArguments(&lbRules.Serv, params.Attr.ServiceArguments)

	// Custom session header configuration - supports both RR and Persist modes
	if pres.svcPresent("mcp_protocol_version") || params.Attr.ServiceArguments.McpProtocolVersion != "" {
		lbRules.Serv.MCPProtocolVersion = cmn.MCPVersion(params.Attr.ServiceArguments.McpProtocolVersion)
		lbRules.Serv.MCPProtocolVersionPresent = true
	}
	lbRules.Serv.SessionHeaderName = params.Attr.ServiceArguments.SessionHeaderName
	if (lbRules.Serv.Sel == cmn.LbSelRr || lbRules.Serv.Sel == cmn.LbSelRrPersist) && lbRules.Serv.SessionHeaderName != "" {
		tk.LogIt(tk.LogInfo, "api: lb-rule %s:%v session header: %s (mode: %s)\n",
			lbRules.Serv.ServIP, lbRules.Serv.ServPort, lbRules.Serv.SessionHeaderName,
			map[cmn.EpSelect]string{cmn.LbSelRr: "RR+session-learning", cmn.LbSelRrPersist: "Persist+IP-fallback"}[lbRules.Serv.Sel])
	} else if lbRules.Serv.Sel == cmn.LbSelRrPersist {
		tk.LogIt(tk.LogInfo, "api: lb-rule %s:%v persist mode: IP-based (no custom header)\n",
			lbRules.Serv.ServIP, lbRules.Serv.ServPort)
	}

	// CHWBL/WRR_HASH declarations retain their exact wire presence so a replace
	// can distinguish omission (preserve) from an explicit default/reset.
	pres.applyCHWBLArguments(&lbRules.Serv, params.Attr.ServiceArguments)

	// Log CHWBL configuration if sel=8 (CHWBL) or sel=10 (WRR_HASH)
	if lbRules.Serv.Sel == cmn.LbSelCHWBL || lbRules.Serv.Sel == cmn.LbSelWRRHash {
		tk.LogIt(tk.LogInfo, "api: lb-rule %s:%v CHWBL config: level=%d flags=0x%02x load_factor=%d replication=%d cache_salt=%v\n",
			lbRules.Serv.ServIP, lbRules.Serv.ServPort,
			lbRules.Serv.CHWBLPrefixHashLevel, lbRules.Serv.CHWBLPrefixHashFlags,
			lbRules.Serv.CHWBLMeanLoadFactor, lbRules.Serv.CHWBLReplication,
			lbRules.Serv.CHWBLEnableCacheSalt)
	}

	// mTLS Frontend Configuration
	if params.Attr.ServiceArguments.MtlsFrontend != nil {
		tk.LogIt(tk.LogDebug, "api: POST LB - parsing mTLS frontend config\n")
		lbRules.Serv.MTLSFrontend = &cmn.MTLSFrontendConfig{
			ClientCAPath:     params.Attr.ServiceArguments.MtlsFrontend.ClientCaPath,
			ClientCACertData: params.Attr.ServiceArguments.MtlsFrontend.ClientCaCertData,
			ClientCACertID:   params.Attr.ServiceArguments.MtlsFrontend.ClientCaCertID,
			ClientCNPattern:  params.Attr.ServiceArguments.MtlsFrontend.ClientCnPattern,
		}
		// Convert pointer fields to values
		if params.Attr.ServiceArguments.MtlsFrontend.ClientCertMode != nil {
			lbRules.Serv.MTLSFrontend.ClientCertMode = *params.Attr.ServiceArguments.MtlsFrontend.ClientCertMode
			tk.LogIt(tk.LogDebug, "api: POST LB - ClientCertMode='%s'\n", lbRules.Serv.MTLSFrontend.ClientCertMode)
		}
		if params.Attr.ServiceArguments.MtlsFrontend.RequireClientCn != nil {
			lbRules.Serv.MTLSFrontend.RequireClientCN = *params.Attr.ServiceArguments.MtlsFrontend.RequireClientCn
			tk.LogIt(tk.LogDebug, "api: POST LB - RequireClientCN=%v\n", lbRules.Serv.MTLSFrontend.RequireClientCN)
		}
		// explicit client-cert CRL path (leaf-only X509_V_FLAG_CRL_CHECK).
		// Additive/default-off — empty preserves today's behaviour (77-04 sibling-crl convention).
		lbRules.Serv.MTLSFrontend.ClientCRLPath = params.Attr.ServiceArguments.MtlsFrontend.ClientCrlPath
	}

	// mTLS Backend Configuration
	if params.Attr.ServiceArguments.MtlsBackend != nil {
		lbRules.Serv.MTLSBackend = &cmn.MTLSBackendConfig{}
		// Convert pointer field to value
		if params.Attr.ServiceArguments.MtlsBackend.VerifyServerCert != nil {
			lbRules.Serv.MTLSBackend.VerifyServerCert = *params.Attr.ServiceArguments.MtlsBackend.VerifyServerCert
		}
	}

	// ingest opaque projectId + annotations from the request so they
	// reach the control plane (stored + round-tripped on GET). Mirrors the serialize path;
	// without this the POSTed values are dropped and the ?projectId= filter + round-trip fail.
	lbRules.Serv.ProjectId = params.Attr.ServiceArguments.ProjectID
	lbRules.Serv.Annotations = params.Attr.ServiceArguments.Annotations

	// vip_qos_policy_id — associate a pre-existing /config/policy ident to the
	// VIP rule (policer association). Additive/default-off (empty ⇒ rule unchanged).
	lbRules.Serv.VipQosPolicyId = params.Attr.ServiceArguments.VipQosPolicyID

	// TLS-hardening additive fields. All optional/default-off —
	// empty/nil/0 ⇒ today's behaviour, round-trips byte-identical when unset.
	// Threaded to the proxy_arg scalars 77-02 added via the CGO export in dpebpf_linux.go.
	lbRules.Serv.AlpnProtocols = params.Attr.ServiceArguments.AlpnProtocols                 //
	lbRules.Serv.TlsCiphers = params.Attr.ServiceArguments.TLSCiphers                       //
	lbRules.Serv.TlsVersions = params.Attr.ServiceArguments.TLSVersions                     //
	lbRules.Serv.HstsMaxAge = uint32(params.Attr.ServiceArguments.HstsMaxAge)               //
	lbRules.Serv.HstsIncludeSubdomains = params.Attr.ServiceArguments.HstsIncludeSubdomains //
	lbRules.Serv.HstsPreload = params.Attr.ServiceArguments.HstsPreload                     //
	lbRules.Serv.BackendCaCertId = params.Attr.ServiceArguments.BackendCaCertID             //
	lbRules.Serv.BackendClientCertId = params.Attr.ServiceArguments.BackendClientCertID     //
	lbRules.Serv.BackendTLSServerName = params.Attr.ServiceArguments.BackendTLSServerName

	if lbRules.Serv.Proto == "sctp" {
		for _, data := range params.Attr.SecondaryIPs {
			lbRules.SecIPs = append(lbRules.SecIPs, cmn.LbSecIPArg{
				SecIP: data.SecondaryIP,
			})
		}
	}

	// Octavia /07: ingest structured secondaryVIPs[] (ALL protocols, ALONGSIDE
	// the flat SCTP-gated secondaryIPs above). Stored opaque + round-tripped on GET.
	for _, data := range params.Attr.SecondaryVIPs {
		lbRules.SecVIPs = append(lbRules.SecVIPs, cmn.LbSecVIPArg{
			Address:  data.Address,
			SubnetId: data.SubnetID,
			PortId:   data.PortID,
			Proto:    data.Proto,
		})
	}

	for _, data := range params.Attr.AllowedSources {
		lbRules.SrcIPs = append(lbRules.SrcIPs, cmn.LbAllowedSrcIPArg{
			Prefix: data.Prefix,
		})
	}

	for _, data := range params.Attr.Endpoints {

		var epIP string
		var epTargetPort uint16
		var epWeight uint8
		if data.EndpointIP != nil {
			epIP = *data.EndpointIP
		}
		if data.TargetPort != nil {
			epTargetPort = uint16(*data.TargetPort)
		}
		if data.Weight != nil {
			epWeight = uint8(*data.Weight)
		}

		// ingest the additive member fields so backup-tier
		// selection, monitorAddress probing, and subnetId round-trip actually receive them.
		// Backup is a *bool in the regenerated model (absent => primary, today's behavior).
		epBackup := false
		if data.Backup != nil {
			epBackup = *data.Backup
		}
		lbRules.Eps = append(lbRules.Eps, cmn.LbEndPointArg{
			EpIP:           epIP,
			EpPort:         epTargetPort,
			Weight:         epWeight,
			EpRole:         int(data.EpRole),
			NixlPort:       uint16(data.NixlPort),
			Backup:         epBackup,
			SubnetId:       data.SubnetID,
			MonitorAddress: data.MonitorAddress,
		})
	}

	if lbRules.Serv.Mode == cmn.LBModeDSR && lbRules.Serv.Sel != cmn.LbSelHash {
		return &ResultResponse{Result: "Error: Only Hash Selection criteria allowed for DSR mode"}
	}

	// The rule layer makes the same check for every way a rule arrives; here
	// it turns a refused request away before anything is touched.
	if err := cmn.ValidateBackendTLS(&lbRules.Serv); err != nil {
		return &ErrorResponse{Payload: ResultErrorResponseError(&cmn.RuleArgumentError{Err: err})}
	}

	tk.LogIt(tk.LogDebug, "api: lbRules : %v\n", lbRules)
	_, err = ApiHooks.NetLbRuleAdd(&lbRules)
	if err != nil {
		tk.LogIt(tk.LogDebug, "api: Error occur : %v\n", err)
		return &ErrorResponse{Payload: ResultErrorResponseError(err)}
	}
	// The rule is in. What is worth saying about it goes into the same
	// reply and refuses nothing: a tenant share on a node that knows more
	// tenants than a pool tracks.
	var warnings []string
	if w, ok := ApiHooks.(fcTenantSlotsWarner); ok {
		if msg := w.NetFcTenantSlotsWarning(&lbRules); msg != "" {
			warnings = append(warnings, msg)
		}
	}
	if len(warnings) != 0 {
		return &ResultResponse{Result: "Success; warning: " + strings.Join(warnings, "; warning: ")}
	}
	return &ResultResponse{Result: "Success"}
}

// fcTenantSlotsWarner is the part of the net layer that knows whether a
// rule's tenant share outgrows the tenant table.
type fcTenantSlotsWarner interface {
	NetFcTenantSlotsWarning(*cmn.LbRuleMod) string
}

func ConfigDeleteLoadbalancer(params operations.DeleteConfigLoadbalancerHosturlHosturlExternalipaddressIPAddressPortPortProtocolProtoParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: Load balancer %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)

	var lbServ cmn.LbServiceArg
	var lbRules cmn.LbRuleMod
	// Normalize a bracketed IPv6 path param to the bare form the rule key stores (ServIP is
	// unbracketed); net.ParseIP inside stripV6Brackets gates malformed input.
	lbServ.ServIP = stripV6Brackets(params.IPAddress)
	lbServ.ServPort = uint16(params.Port)
	lbServ.Proto = params.Proto
	if params.Hosturl == "any" {
		lbServ.HostUrl = ""
	} else {
		lbServ.HostUrl = params.Hosturl
	}
	if params.Block != nil {
		lbServ.BlockNum = uint32(*params.Block)
	}
	if params.Bgp != nil {
		lbServ.Bgp = *params.Bgp
	}
	// Support selective deletion by path prefix (P6)
	if params.PathPrefix != nil {
		lbServ.PathPrefix = *params.PathPrefix
	}
	if params.PathMatchMode != nil {
		lbServ.PathMatchMode = *params.PathMatchMode
	} else {
		// CRITICAL FIX: Always default to "disabled" to match creation behavior
		// Previously only set when HostUrl != "", causing deletion failures for rules without HostUrl
		lbServ.PathMatchMode = "disabled"
	}
	// model_name is part of the rule key: a rule created with one can only be
	// matched by naming it, and omitting it matches only the model-less rule.
	if params.ModelName != nil {
		lbServ.ModelName = *params.ModelName
	}

	lbRules.Serv = lbServ
	tk.LogIt(tk.LogDebug, "api: lbRules : %v\n", lbRules)
	_, err := ApiHooks.NetLbRuleDel(&lbRules)

	// Backward compatibility: If deletion fails and PathMatchMode was defaulted to "disabled",
	// retry with empty PathMatchMode to match rules created before PathMatchMode default was added
	if err != nil && params.PathMatchMode == nil && lbServ.PathMatchMode == "disabled" {
		tk.LogIt(tk.LogDebug, "api: Retry deletion with empty PathMatchMode for backward compatibility\n")
		lbServ.PathMatchMode = ""
		lbRules.Serv = lbServ
		_, err = ApiHooks.NetLbRuleDel(&lbRules)
	}

	if err != nil {
		tk.LogIt(tk.LogDebug, "api: Error occur : %v\n", err)
		return &ErrorResponse{Payload: ResultErrorResponseErrorMessage(err.Error())}
	}
	return &ResultResponse{Result: "Success"}
}

func ConfigDeleteLoadbalancerPortRange(params operations.DeleteConfigLoadbalancerHosturlHosturlExternalipaddressIPAddressPortPortPortmaxPortmaxProtocolProtoParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: Load balancer %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)

	var lbServ cmn.LbServiceArg
	var lbRules cmn.LbRuleMod
	// Normalize a bracketed IPv6 path param to the bare form the rule key stores (ServIP is
	// unbracketed); net.ParseIP inside stripV6Brackets gates malformed input.
	lbServ.ServIP = stripV6Brackets(params.IPAddress)
	lbServ.ServPort = uint16(params.Port)
	lbServ.ServPortMax = uint16(params.Portmax)
	lbServ.Proto = params.Proto
	if params.Hosturl == "any" {
		lbServ.HostUrl = ""
	} else {
		lbServ.HostUrl = params.Hosturl
	}
	if params.Block != nil {
		lbServ.BlockNum = uint32(*params.Block)
	}
	if params.Bgp != nil {
		lbServ.Bgp = *params.Bgp
	}
	// Support selective deletion by path prefix (P6)
	if params.PathPrefix != nil {
		lbServ.PathPrefix = *params.PathPrefix
	}
	if params.PathMatchMode != nil {
		lbServ.PathMatchMode = *params.PathMatchMode
	} else {
		// CRITICAL FIX: Always default to "disabled" to match creation behavior
		// Previously only set when HostUrl != "", causing deletion failures for rules without HostUrl
		lbServ.PathMatchMode = "disabled"
	}
	// model_name is part of the rule key: a rule created with one can only be
	// matched by naming it, and omitting it matches only the model-less rule.
	if params.ModelName != nil {
		lbServ.ModelName = *params.ModelName
	}

	lbRules.Serv = lbServ
	tk.LogIt(tk.LogDebug, "api: lbRules : %v\n", lbRules)
	_, err := ApiHooks.NetLbRuleDel(&lbRules)

	// Backward compatibility: If deletion fails and PathMatchMode was defaulted to "disabled",
	// retry with empty PathMatchMode to match rules created before PathMatchMode default was added
	if err != nil && params.PathMatchMode == nil && lbServ.PathMatchMode == "disabled" {
		tk.LogIt(tk.LogDebug, "api: Retry deletion with empty PathMatchMode for backward compatibility\n")
		lbServ.PathMatchMode = ""
		lbRules.Serv = lbServ
		_, err = ApiHooks.NetLbRuleDel(&lbRules)
	}

	if err != nil {
		tk.LogIt(tk.LogDebug, "api: Error occur : %v\n", err)
		return &ErrorResponse{Payload: ResultErrorResponseErrorMessage(err.Error())}
	}
	return &ResultResponse{Result: "Success"}
}

func ConfigDeleteLoadbalancerWithoutPath(params operations.DeleteConfigLoadbalancerExternalipaddressIPAddressPortPortProtocolProtoParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: Load balancer %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)

	var lbServ cmn.LbServiceArg
	var lbRules cmn.LbRuleMod
	// Normalize a bracketed IPv6 path param to the bare form the rule key stores (ServIP is
	// unbracketed); net.ParseIP inside stripV6Brackets gates malformed input.
	lbServ.ServIP = stripV6Brackets(params.IPAddress)
	lbServ.ServPort = uint16(params.Port)
	lbServ.ServPortMax = 0
	lbServ.Proto = params.Proto
	lbServ.HostUrl = ""
	if params.Block != nil {
		lbServ.BlockNum = uint32(*params.Block)
	}
	if params.Bgp != nil {
		lbServ.Bgp = *params.Bgp
	}
	// CRITICAL FIX: Default PathMatchMode to "disabled" for backward compatibility
	// This ensures deletion rule keys match creation rule keys (rule key includes pathMatchMode)
	lbServ.PathMatchMode = "disabled"
	// model_name is part of the rule key: a rule created with one can only be
	// matched by naming it, and omitting it matches only the model-less rule.
	if params.ModelName != nil {
		lbServ.ModelName = *params.ModelName
	}

	lbRules.Serv = lbServ
	tk.LogIt(tk.LogDebug, "api: lbRules (w/o Path): %v\n", lbRules)
	_, err := ApiHooks.NetLbRuleDel(&lbRules)
	if err != nil {
		tk.LogIt(tk.LogDebug, "api: Error occur : %v\n", err)
		return &ErrorResponse{Payload: ResultErrorResponseErrorMessage(err.Error())}
	}
	return &ResultResponse{Result: "Success"}
}

func ConfigDeleteLoadbalancerPortRangeWithoutPath(params operations.DeleteConfigLoadbalancerExternalipaddressIPAddressPortPortPortmaxPortmaxProtocolProtoParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: Load balancer %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)

	var lbServ cmn.LbServiceArg
	var lbRules cmn.LbRuleMod
	// Normalize a bracketed IPv6 path param to the bare form the rule key stores (ServIP is
	// unbracketed); net.ParseIP inside stripV6Brackets gates malformed input.
	lbServ.ServIP = stripV6Brackets(params.IPAddress)
	lbServ.ServPort = uint16(params.Port)
	lbServ.ServPortMax = uint16(params.Portmax)
	lbServ.Proto = params.Proto
	lbServ.HostUrl = ""
	if params.Block != nil {
		lbServ.BlockNum = uint32(*params.Block)
	}
	if params.Bgp != nil {
		lbServ.Bgp = *params.Bgp
	}
	// CRITICAL FIX: Default PathMatchMode to "disabled" for backward compatibility
	// This ensures deletion rule keys match creation rule keys (rule key includes pathMatchMode)
	lbServ.PathMatchMode = "disabled"
	// model_name is part of the rule key: a rule created with one can only be
	// matched by naming it, and omitting it matches only the model-less rule.
	if params.ModelName != nil {
		lbServ.ModelName = *params.ModelName
	}

	lbRules.Serv = lbServ
	tk.LogIt(tk.LogDebug, "api: lbRules (w/o Path): %v\n", lbRules)
	_, err := ApiHooks.NetLbRuleDel(&lbRules)
	if err != nil {
		tk.LogIt(tk.LogDebug, "api: Error occur : %v\n", err)
		return &ErrorResponse{Payload: ResultErrorResponseErrorMessage(err.Error())}
	}
	return &ResultResponse{Result: "Success"}
}

// serializeLBRule maps a single control-plane cmn.LbRuleMod into the generated
// models.LoadbalanceEntry. Extracted from ConfigGetLoadbalancer so the GET-all,
// GET-by-key, and GET-by-id handlers share one mapping (Octavia).
func serializeLBRule(lb cmn.LbRuleMod) *models.LoadbalanceEntry {
	var tmpLB models.LoadbalanceEntry
	var tmpSvc models.LoadbalanceEntryServiceArguments
	// A rule with no endpoints reads back "endpoints": [], not null.
	tmpLB.Endpoints = []*models.LoadbalanceEntryEndpointsItems0{}

	// opaque id + admin_state on every GET.
	tmpSvc.ID = lb.Serv.Id
	if lb.Serv.AdminStateUp != nil {
		tmpSvc.AdminStateUp = *lb.Serv.AdminStateUp
	} else {
		tmpSvc.AdminStateUp = true
	}
	// Octavia + : opaque projectId + annotations round-trip on
	// every GET. NOTE: ProjectID/Annotations are surfaced by go-swagger regen of the new
	// serviceArguments props (deferred to the remote/AWS gate; handler will not compile until then).
	tmpSvc.ProjectID = lb.Serv.ProjectId
	tmpSvc.Annotations = lb.Serv.Annotations

	// Service Arg match
	tmpSvc.ExternalIP = &lb.Serv.ServIP
	tmpSvc.Bgp = lb.Serv.Bgp
	port := int64(lb.Serv.ServPort)
	tmpSvc.Port = &port
	tmpSvc.PortMax = int64(lb.Serv.ServPortMax)
	tmpSvc.Protocol = lb.Serv.Proto
	tmpSvc.Block = uint32(lb.Serv.BlockNum)
	tmpSvc.Sel = int64(lb.Serv.Sel)
	tmpSvc.Mode = int32(lb.Serv.Mode)
	tmpSvc.Security = int32(lb.Serv.Security)
	tmpSvc.InactiveTimeOut = int32(lb.Serv.InactiveTimeout)
	// The stored ceiling, so a client reads back what it set; zero (unlimited)
	// stays absent on the wire through omitempty.
	tmpSvc.ConnectionLimit = lb.Serv.ConnectionLimit
	tmpSvc.Monitor = lb.Serv.Monitor
	tmpSvc.Managed = lb.Serv.Managed
	tmpSvc.Probetype = lb.Serv.ProbeType
	tmpSvc.Probeport = lb.Serv.ProbePort
	tmpSvc.Probereq = lb.Serv.ProbeReq
	tmpSvc.Proberesp = lb.Serv.ProbeResp
	tmpSvc.ProbeTimeout = lb.Serv.ProbeTimeout
	tmpSvc.ProbeRetries = int32(lb.Serv.ProbeRetries)
	tmpSvc.Name = lb.Serv.Name
	tmpSvc.Snat = lb.Serv.Snat
	tmpSvc.Host = lb.Serv.HostUrl
	tmpSvc.PathPrefix = lb.Serv.PathPrefix // P6: Return path prefix in GET
	// P6: PathMatchMode is a pointer in the API model
	if lb.Serv.PathMatchMode != "" {
		pathMatchMode := lb.Serv.PathMatchMode
		tmpSvc.PathMatchMode = &pathMatchMode
	}
	tmpSvc.Proxyprotocolv2 = lb.Serv.ProxyProtocolV2
	tmpSvc.NoEndpointStatus = int32(lb.Serv.NoEndpointStatus) // absent on a rule that may not have no endpoints
	tmpSvc.ForwardedFor = lb.Serv.ForwardedFor
	tmpSvc.Egress = lb.Serv.Egress
	tmpSvc.TraceType = lb.Serv.TraceType // Tracing catalog (independent from GPU routing)
	// Backend protocol capability - only meaningful for fullproxy mode (mode 4)
	if lb.Serv.Mode == cmn.LBModeFullProxy {
		backendProtocol := lb.Serv.BackendProtocol
		if backendProtocol == "" {
			backendProtocol = "http1" // Show explicit default
		}
		tmpSvc.BackendProtocol = &backendProtocol
		// Directional sockmap acceleration - only meaningful for fullproxy mode
		sockMapMode := cmn.SockMapCodeToMode(0)
		if lb.Serv.SockMapMode != "" {
			sockMapMode = lb.Serv.SockMapMode
		}
		tmpSvc.SockMapMode = &sockMapMode
		tmpSvc.HalfCloseMode = lb.Serv.HalfCloseMode
		if eff := lb.Serv.HalfCloseEffective; eff != nil {
			tmpSvc.HalfCloseEffective = &models.LoadbalanceEntryServiceArgumentsHalfCloseEffective{
				Mode:       eff.Mode,
				Source:     eff.Source,
				NotApplied: eff.NotApplied,
			}
		}
	}

	// AI model name for pool selection
	if lb.Serv.ModelName != "" {
		tmpSvc.ModelName = lb.Serv.ModelName
	}

	if lb.Serv.MCPProtocolVersion != "" {
		version := string(lb.Serv.MCPProtocolVersion)
		tmpSvc.McpProtocolVersion = version
	}

	// Custom session header name - supports both RR and Persist modes
	if (lb.Serv.Sel == cmn.LbSelRr || lb.Serv.Sel == cmn.LbSelRrPersist) && lb.Serv.SessionHeaderName != "" {
		tmpSvc.SessionHeaderName = lb.Serv.SessionHeaderName
	}

	// SSE streaming configuration
	if lb.Serv.SSEMode {
		tmpSvc.SseMode = lb.Serv.SSEMode
	}
	// Report the policy AS DECLARED and omit it when nothing was declared.
	// What this API returns is what operators replay as backups, and a
	// resolved value here is a lossy export: an undeclared service would
	// come back as a DECLARED-disabled one, which claims the gateway's
	// credential namespace and strips X-Api-Key from traffic that used to
	// pass byte-identical. The default is documented; fidelity is not.
	// The empty string serializes as ABSENT (omitempty), preserving the
	// omitted declaration on the wire.
	tmpSvc.APIKeyAuth = lb.Serv.ApiKeyAuth
	tmpSvc.JwtAuthProfile = lb.Serv.JwtAuthProfile
	if lb.Serv.MaxStreamDurationSec != 0 {
		tmpSvc.MaxStreamDurationSec = int32(lb.Serv.MaxStreamDurationSec)
	}
	if lb.Serv.BackendKeepaliveIntervalSec != 0 {
		tmpSvc.BackendKeepaliveIntervalSec = int32(lb.Serv.BackendKeepaliveIntervalSec)
	}
	// Member timeouts (ms) and the TLS hardening values, as the rule stores them.
	tmpSvc.TimeoutMemberConnect = lb.Serv.TimeoutMemberConnect
	tmpSvc.TimeoutMemberData = lb.Serv.TimeoutMemberData
	tmpSvc.TimeoutTCPInspect = lb.Serv.TimeoutTcpInspect
	tmpSvc.AlpnProtocols = lb.Serv.AlpnProtocols
	tmpSvc.TLSCiphers = lb.Serv.TlsCiphers
	tmpSvc.TLSVersions = lb.Serv.TlsVersions
	tmpSvc.HstsMaxAge = lb.Serv.HstsMaxAge
	tmpSvc.HstsIncludeSubdomains = lb.Serv.HstsIncludeSubdomains
	tmpSvc.HstsPreload = lb.Serv.HstsPreload

	// P/D disaggregation mode
	if lb.Serv.PDDisaggMode {
		tmpSvc.PdDisaggMode = lb.Serv.PDDisaggMode
	}

	// P/D cache-aware routing (US-PD801)
	if lb.Serv.PDCacheAwareMode {
		tmpSvc.PdCacheAwareMode = lb.Serv.PDCacheAwareMode
	}
	if lb.Serv.PDSessionTTLSec != 0 {
		tmpSvc.PdSessionTTLSec = int32(lb.Serv.PDSessionTTLSec)
	}
	if lb.Serv.PDPrefillTimeoutSec != 0 {
		tmpSvc.PdPrefillTimeoutSec = int32(lb.Serv.PDPrefillTimeoutSec)
	}
	if lb.Serv.PDCacheThreshold != 0 {
		tmpSvc.PdCacheThreshold = int32(lb.Serv.PDCacheThreshold)
	}
	if lb.Serv.PDBalanceAbsThreshold != 0 {
		tmpSvc.PdBalanceAbsThreshold = int32(lb.Serv.PDBalanceAbsThreshold)
	}
	// Prefix affinity: the mode only when radix, each threshold only when
	// declared nonzero, so off and never named read back the same.
	if lb.Serv.PrefixAffinityMode == "radix" {
		tmpSvc.PrefixAffinityMode = lb.Serv.PrefixAffinityMode
	}
	if lb.Serv.PrefixAffinityMatchPct != 0 {
		tmpSvc.PrefixAffinityMatchPct = int32(lb.Serv.PrefixAffinityMatchPct)
	}
	if lb.Serv.PrefixAffinityBalanceAbs != 0 {
		tmpSvc.PrefixAffinityBalanceAbs = int32(lb.Serv.PrefixAffinityBalanceAbs)
	}

	// Capacity admission queue: the declared fields as posted (zero stays
	// absent) and the gate's resolved state on the pool, read-only.
	if lb.Serv.FcMaxQueueDepth != 0 {
		tmpSvc.FcMaxQueueDepth = int32(lb.Serv.FcMaxQueueDepth)
	}
	if lb.Serv.FcMaxQueueWaitMs != 0 {
		tmpSvc.FcMaxQueueWaitMs = int32(lb.Serv.FcMaxQueueWaitMs)
	}
	// The rest of the gate as declared: an inherited mode reads as absent.
	tmpSvc.FcMode = lb.Serv.FcMode
	tmpSvc.FcMaxOutstanding = int32(lb.Serv.FcMaxOutstanding)
	tmpSvc.FcEpMaxInflight = int32(lb.Serv.FcEpMaxInflight)
	tmpSvc.FcPrefillMaxInflight = int32(lb.Serv.FcPrefillMaxInflight)
	tmpSvc.FcDecodeMaxInflight = int32(lb.Serv.FcDecodeMaxInflight)
	tmpSvc.FcTelemetryStaleMs = int32(lb.Serv.FcTelemetryStaleMs)
	tmpSvc.FcAdaptive = lb.Serv.FcAdaptive
	tmpSvc.FcWarmupMs = int32(lb.Serv.FcWarmupMs)
	tmpSvc.FcTtftTargetMs = int32(lb.Serv.FcTtftTargetMs)
	tmpSvc.FcTenantMaxSharePct = int32(lb.Serv.FcTenantMaxSharePct)
	tmpSvc.FcExposeHeaders = lb.Serv.FcExposeHeaders
	tmpSvc.FcWakePolicy = lb.Serv.FcWakePolicy
	tmpSvc.FcBandWeights = lb.Serv.FcBandWeights
	tmpSvc.FcBandMinSharePct = lb.Serv.FcBandMinSharePct
	tmpSvc.FcCriticalReservePct = int32(lb.Serv.FcCriticalReservePct)
	tmpSvc.FcBandWaitMs = lb.Serv.FcBandWaitMs
	tmpSvc.FcBandQueuePct = lb.Serv.FcBandQueuePct
	tmpSvc.FcShedQueue = lb.Serv.FcShedQueue
	tmpSvc.FcTenantWake = lb.Serv.FcTenantWake
	tmpSvc.FcLlmdHeaders = lb.Serv.FcLlmdHeaders
	tmpSvc.AiDefaultReservation = lb.Serv.AIDefaultReservation
	tmpSvc.AiDefaultMaxTokens = int32(lb.Serv.AIDefaultMaxTokens)
	tmpSvc.AiObjectiveStrict = lb.Serv.AIObjectiveStrict
	if eff := lb.Serv.FcEffective; eff != nil {
		tmpSvc.FcEffective = &models.LoadbalanceEntryServiceArgumentsFcEffective{
			Mode:                     eff.Mode,
			MaxOutstanding:           int32(eff.MaxOutstanding),
			EpMaxInflight:            int32(eff.EpMaxInflight),
			PrefillMaxInflight:       int32(eff.PrefillMaxInflight),
			DecodeMaxInflight:        int32(eff.DecodeMaxInflight),
			QueueDepth:               int32(eff.QueueDepth),
			QueueWaitMs:              int32(eff.QueueWaitMs),
			Inflight:                 int32(eff.Inflight),
			Queued:                   int32(eff.Queued),
			QueueMemoryBoundMib:      int64(eff.QueueMemoryBoundMib),
			TelemetryStaleMs:         int32(eff.TelemetryStaleMs),
			Adaptive:                 eff.Adaptive,
			WarmupMs:                 int32(eff.WarmupMs),
			TtftTargetMs:             int32(eff.TtftTargetMs),
			EffectiveMaxOutstanding:  int32(eff.EffectiveMaxOutstanding),
			AdaptState:               eff.AdaptState,
			AdaptReason:              eff.AdaptReason,
			WarmingEndpoints:         int32(eff.WarmingEndpoints),
			TenantMaxSharePct:        int32(eff.TenantMaxSharePct),
			TenantsActive:            int32(eff.TenantsActive),
			TenantSlots:              int32(eff.TenantSlots),
			ExposeHeaders:            eff.ExposeHeaders,
			WakePolicy:               eff.WakePolicy,
			WakePolicyEffective:      eff.WakePolicyEffective,
			WeightsInUse:             eff.WeightsInUse,
			ShedQueue:                eff.ShedQueue,
			ShedQueueEffective:       eff.ShedQueueEffective,
			TenantWake:               eff.TenantWake,
			TenantWakeEffective:      eff.TenantWakeEffective,
			BandFallbackReason:       eff.BandFallbackReason,
			LlmdHeaders:              eff.LlmdHeaders,
			BandsConfigured:          eff.BandsConfigured,
			Bands:                    fcBandsModel(eff.Bands),
			DefaultReservation:       eff.DefaultReservation,
			DefaultMaxTokens:         int32(eff.DefaultMaxTokens),
			ReservationClampedBurst:  int64(eff.ReservationClampedBurst),
			ReservationClampedBudget: int64(eff.ReservationClampedBudget),
			ReservationEpoch:         eff.ReservationEpoch,
			ConfigSource:             eff.ConfigSource,
			StoreReachable:           eff.StoreReachable,
			StoreLastRead:            fcStoreLastRead(eff.StoreLastRead),
			ReservationHeldClaims:    int64(eff.ReservationHeldClaims),
			ReservationHeldTruncated: eff.ReservationHeldTruncated,
			ReservationHeld:          fcReservationHeldModel(eff.ReservationHeld),
			Source: &models.LoadbalanceEntryServiceArgumentsFcEffectiveSource{
				Mode:               eff.Source.Mode,
				MaxOutstanding:     eff.Source.MaxOutstanding,
				EpMaxInflight:      eff.Source.EpMaxInflight,
				PrefillMaxInflight: eff.Source.PrefillMaxInflight,
				DecodeMaxInflight:  eff.Source.DecodeMaxInflight,
				QueueDepth:         eff.Source.QueueDepth,
				QueueWaitMs:        eff.Source.QueueWaitMs,
				TelemetryStaleMs:   eff.Source.TelemetryStaleMs,
				Adaptive:           eff.Source.Adaptive,
				WarmupMs:           eff.Source.WarmupMs,
				TtftTargetMs:       eff.Source.TtftTargetMs,
				TenantMaxSharePct:  eff.Source.TenantMaxSharePct,
				ExposeHeaders:      eff.Source.ExposeHeaders,
				DefaultReservation: eff.Source.DefaultReservation,
				DefaultMaxTokens:   eff.Source.DefaultMaxTokens,
				WakePolicy:         eff.Source.WakePolicy,
				BandWeights:        eff.Source.BandWeights,
				BandMinSharePct:    eff.Source.BandMinSharePct,
				CriticalReservePct: eff.Source.CriticalReservePct,
				BandWaitMs:         eff.Source.BandWaitMs,
				BandQueuePct:       eff.Source.BandQueuePct,
				ShedQueue:          eff.Source.ShedQueue,
				TenantWake:         eff.Source.TenantWake,
				LlmdHeaders:        eff.Source.LlmdHeaders,
			},
		}
	}

	// Per-endpoint circuit breaker — report the RESOLVED value, so a P/D
	// rule that took the default reads true rather than absent (the API
	// used to read absent while the datapath had the breaker enabled).
	// False stays omitted, keeping GET output for non-P/D rules unchanged.
	if lb.Serv.CbEnable {
		cbOn := true
		tmpSvc.CbEnable = &cbOn
	}

	// KV-Cache Exact Routing
	if lb.Serv.KvExactMode != 0 {
		tmpSvc.KvExactMode = int64(lb.Serv.KvExactMode)
	}
	if lb.Serv.KvBlockSize != 0 {
		tmpSvc.KvBlockSize = int64(lb.Serv.KvBlockSize)
	}
	if lb.Serv.KvHashAlgo != "" {
		tmpSvc.KvHashAlgo = lb.Serv.KvHashAlgo
	}
	if lb.Serv.KvZmqPort != 0 {
		tmpSvc.KvZmqPort = int64(lb.Serv.KvZmqPort)
	}
	if lb.Serv.KvWarmupSec != 0 {
		tmpSvc.KvWarmupSec = int64(lb.Serv.KvWarmupSec)
	}
	// zero-suppressed — legacy rules round-trip with the
	// fields absent (swagger additive-only contract).
	if lb.Serv.KvEngineType != "" {
		tmpSvc.KvEngineType = lb.Serv.KvEngineType
	}
	if lb.Serv.KvDpRankCount != 0 {
		tmpSvc.KvDpRankCount = int32(lb.Serv.KvDpRankCount)
	}
	if lb.Serv.KvExactApiMode != "" {
		tmpSvc.KvExactAPIMode = lb.Serv.KvExactApiMode
	}
	if lb.Serv.KvModelProfile != "" {
		tmpSvc.KvModelProfile = lb.Serv.KvModelProfile
	}
	if lb.Serv.PDBootstrapPort != 0 {
		tmpSvc.PdBootstrapPort = int32(lb.Serv.PDBootstrapPort)
	}
	serializeEppArguments(&tmpSvc, lb.Serv)

	// CHWBL configuration (present when sel=8 CHWBL or sel=10 WRR_HASH)
	if lb.Serv.Sel == cmn.LbSelCHWBL || lb.Serv.Sel == cmn.LbSelWRRHash {
		level := int64(lb.Serv.CHWBLPrefixHashLevel)
		flags := int64(lb.Serv.CHWBLPrefixHashFlags)
		cacheSalt := lb.Serv.CHWBLEnableCacheSalt
		tmpSvc.ChwblPrefixHashLevel = &level
		tmpSvc.ChwblPrefixHashFlags = &flags
		tmpSvc.ChwblMeanLoadFactor = int64(lb.Serv.CHWBLMeanLoadFactor)
		tmpSvc.ChwblReplication = int64(lb.Serv.CHWBLReplication)
		tmpSvc.ChwblEnableCacheSalt = &cacheSalt
	}

	// mTLS Frontend Configuration
	if lb.Serv.MTLSFrontend != nil {
		clientCertMode := lb.Serv.MTLSFrontend.ClientCertMode
		requireClientCN := lb.Serv.MTLSFrontend.RequireClientCN
		mtlsFrontend := &models.LoadbalanceEntryServiceArgumentsMtlsFrontend{
			ClientCertMode:   &clientCertMode,
			ClientCaPath:     lb.Serv.MTLSFrontend.ClientCAPath,
			ClientCaCertData: lb.Serv.MTLSFrontend.ClientCACertData,
			ClientCaCertID:   lb.Serv.MTLSFrontend.ClientCACertID,
			RequireClientCn:  &requireClientCN,
			ClientCnPattern:  lb.Serv.MTLSFrontend.ClientCNPattern,
			ClientCrlPath:    lb.Serv.MTLSFrontend.ClientCRLPath,
		}
		tmpSvc.MtlsFrontend = mtlsFrontend
	}

	// mTLS Backend Configuration
	if lb.Serv.MTLSBackend != nil {
		verifyServerCert := lb.Serv.MTLSBackend.VerifyServerCert
		mtlsBackend := &models.LoadbalanceEntryServiceArgumentsMtlsBackend{
			VerifyServerCert: &verifyServerCert,
		}
		tmpSvc.MtlsBackend = mtlsBackend
	}
	// What the rule asks of its backend leg, by name only: the certificate
	// IDs, never the material behind them.
	tmpSvc.BackendCaCertID = lb.Serv.BackendCaCertId
	tmpSvc.BackendClientCertID = lb.Serv.BackendClientCertId
	tmpSvc.BackendTLSServerName = lb.Serv.BackendTLSServerName
	if eff := lb.Serv.BackendTLSEffective; eff != nil {
		tmpSvc.BackendTLSEffective = &models.LoadbalanceEntryServiceArgumentsBackendTLSEffective{
			Status:       eff.Status,
			Verify:       eff.Verify,
			Ca:           eff.CA,
			ClientCert:   eff.ClientCert,
			ClientCertID: eff.ClientCertID,
			ServerName:   eff.ServerName,
			Generation:   int64(eff.Generation),
		}
	}

	if eff := lb.Serv.FrontendTLSEffective; eff != nil {
		tmpSvc.FrontendTLSEffective = &models.LoadbalanceEntryServiceArgumentsFrontendTLSEffective{
			Status:          eff.Status,
			ClientCertMode:  eff.ClientCertMode,
			ClientCa:        eff.ClientCA,
			RequireClientCn: eff.RequireClientCN,
			ClientCnPattern: eff.ClientCNPattern,
			Generation:      int64(eff.Generation),
		}
	}

	tmpLB.ServiceArguments = &tmpSvc

	for _, sip := range lb.SecIPs {
		tmpSIP := new(models.LoadbalanceEntrySecondaryIPsItems0)
		tmpSIP.SecondaryIP = sip.SecIP
		tmpLB.SecondaryIPs = append(tmpLB.SecondaryIPs, tmpSIP)
	}

	// Octavia /07: structured secondaryVIPs round-trip on every GET, ALONGSIDE
	// the flat secondaryIPs above (left untouched). Stored opaque for all protocols.
	// SecondaryVIPs / LoadbalanceEntrySecondaryVIPsItems0 are surfaced by go-swagger regen
	// (deferred to the remote/AWS gate; handler will not compile until then).
	for _, svip := range lb.SecVIPs {
		tmpSVIP := new(models.LoadbalanceEntrySecondaryVIPsItems0)
		tmpSVIP.Address = svip.Address
		tmpSVIP.SubnetID = svip.SubnetId
		tmpSVIP.PortID = svip.PortId
		tmpSVIP.Proto = svip.Proto
		tmpLB.SecondaryVIPs = append(tmpLB.SecondaryVIPs, tmpSVIP)
	}

	for _, src := range lb.SrcIPs {
		tmpSIP := new(models.LoadbalanceEntryAllowedSourcesItems0)
		tmpSIP.Prefix = src.Prefix
		tmpLB.AllowedSources = append(tmpLB.AllowedSources, tmpSIP)
	}

	// Endpoints match
	for _, ep := range lb.Eps {
		tmpEp := new(models.LoadbalanceEntryEndpointsItems0)
		tmpEp.EndpointIP = &ep.EpIP
		targetPort := int64(ep.EpPort)
		tmpEp.TargetPort = &targetPort
		weight := int64(ep.Weight)
		tmpEp.Weight = &weight
		tmpEp.State = ep.State
		tmpEp.Counter = ep.Counters
		if ep.EpRole != 0 {
			tmpEp.EpRole = int32(ep.EpRole)
		}
		if ep.NixlPort != 0 {
			tmpEp.NixlPort = int32(ep.NixlPort)
		}
		// round-trip the additive member fields. Backup/SubnetID/
		// MonitorAddress are surfaced by go-swagger regen (deferred to the remote/AWS gate).
		// wires backup/monitorAddress dataplane behavior; subnetId is round-trip only.
		epBackup := ep.Backup
		tmpEp.Backup = &epBackup
		tmpEp.SubnetID = ep.SubnetId
		tmpEp.MonitorAddress = ep.MonitorAddress
		tmpLB.Endpoints = append(tmpLB.Endpoints, tmpEp)
	}

	return &tmpLB
}

// resolveEffectiveAdminStateUp mirrors the control-plane resolveAdminStateUp back-compat
// rule in the handler layer: nil/absent AdminStateUp resolves to enabled (true); only an
// explicit false pauses the rule (Octavia).
func resolveEffectiveAdminStateUp(lb cmn.LbRuleMod) bool {
	return lb.Serv.AdminStateUp == nil || *lb.Serv.AdminStateUp
}

// deriveOperatingStatus aggregates per-endpoint State into the Octavia
// operatingStatus vocabulary: NO_MONITOR when health monitoring is off, ONLINE when
// all endpoints are up, OFFLINE when all are down, DEGRADED when some are down.
//
// a service whose EFFECTIVE adminStateUp is false is PAUSED — it
// forwards no new connections (the control plane drains the active backend set, Plan
// 72-04). A paused service therefore surfaces as OFFLINE regardless of endpoint
// health, because no backend is selectable for new traffic. Membership is intact (the
// endpoint list is unchanged); only the operating status reflects the pause.
func deriveOperatingStatus(lb cmn.LbRuleMod) string {
	if !resolveEffectiveAdminStateUp(lb) {
		return "OFFLINE"
	}
	if !lb.Serv.Monitor {
		return "NO_MONITOR"
	}
	if len(lb.Eps) == 0 {
		return "OFFLINE"
	}
	up, down := 0, 0
	for _, ep := range lb.Eps {
		// GetLBRule serializes a healthy endpoint State as "active"; an out-of-service
		// endpoint as "inactive".
		if ep.State == "active" {
			up++
		} else {
			down++
		}
	}
	switch {
	case down == 0:
		return "ONLINE"
	case up == 0:
		return "OFFLINE"
	default:
		return "DEGRADED"
	}
}

// findLBRuleByKey returns the rule matching the VIP/port/proto composite key, or nil.
// The ip path param is normalized with stripV6Brackets BEFORE the raw-string ServIP ==
// comparison (ServIP is stored UNBRACKETED, net.IP.String), so a bracketed IPv6 literal
// ("[2001:db8::1]") resolves the rule rather than 404ing. Centralizing the strip here covers
// every caller routed through findLBRuleByKey (GET-by-key, .../status, .../stats); DELETE
// handlers that build the rule key directly apply the strip at their own key-construction
// site. Idempotent for bare IPv4 (Trim is a no-op).
func findLBRuleByKey(ip string, port int64, proto string) (*cmn.LbRuleMod, error) {
	ip = stripV6Brackets(ip)
	res, err := ApiHooks.NetLbRuleGet()
	if err != nil {
		return nil, err
	}
	for i := range res {
		if res[i].Serv.ServIP == ip && int64(res[i].Serv.ServPort) == port && res[i].Serv.Proto == proto {
			return &res[i], nil
		}
	}
	return nil, nil
}

// findLBRuleByOpaqueID returns the rule carrying the opaque id, or nil.
func findLBRuleByOpaqueID(id string) (*cmn.LbRuleMod, error) {
	res, err := ApiHooks.NetLbRuleGet()
	if err != nil {
		return nil, err
	}
	for i := range res {
		if res[i].Serv.Id == id {
			return &res[i], nil
		}
	}
	return nil, nil
}

// ConfigGetLoadbalancerByKey - GET a single LB rule by its VIP/port/protocol
// composite key (Octavia).
func ConfigGetLoadbalancerByKey(params operations.GetConfigLoadbalancerExternalipaddressIPAddressPortPortProtocolProtoParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: Load balancer %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)

	lb, err := findLBRuleByKey(params.IPAddress, int64(params.Port), params.Proto)
	if err != nil {
		tk.LogIt(tk.LogDebug, "api: Error occur : %v\n", err)
		return &ErrorResponse{Payload: ResultErrorResponseErrorMessage(err.Error())}
	}
	if lb == nil {
		return operations.NewGetConfigLoadbalancerExternalipaddressIPAddressPortPortProtocolProtoNotFound()
	}
	return operations.NewGetConfigLoadbalancerExternalipaddressIPAddressPortPortProtocolProtoOK().WithPayload(serializeLBRule(*lb))
}

// ConfigGetLoadbalancerByID - GET a single LB rule by its stable opaque id
// (Octavia).
func ConfigGetLoadbalancerByID(params operations.GetConfigLoadbalancerIDParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: Load balancer %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)

	lb, err := findLBRuleByOpaqueID(params.ID)
	if err != nil {
		tk.LogIt(tk.LogDebug, "api: Error occur : %v\n", err)
		return &ErrorResponse{Payload: ResultErrorResponseErrorMessage(err.Error())}
	}
	if lb == nil {
		return operations.NewGetConfigLoadbalancerIDNotFound()
	}
	return operations.NewGetConfigLoadbalancerIDOK().WithPayload(serializeLBRule(*lb))
}

// ConfigPostLoadbalancerSockmapReset stops sockmap acceleration on the live
// connections of one service and reports how many were closed.
//
// A configuration change applies to new connections only: the sockmap verdict
// decides on the socket pairing installed when a connection was accepted, so a
// connection already accelerated keeps redirecting until it closes. This is the
// operation that stops it on connections that are already running.
//
// 200 with zero is a correct answer, not a miss: a service with nothing
// accelerated, including one whose sockMapMode is off, has nothing to close. Only
// a service that does not exist is a 404.
func ConfigPostLoadbalancerSockmapReset(params operations.PostConfigLoadbalancerSockmapResetParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: Load balancer %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)

	dropped, err := ApiHooks.NetSockMapResetAccel(params.IPAddress, uint16(params.Port), params.Proto)
	if err != nil {
		tk.LogIt(tk.LogDebug, "api: sockmap reset failed: %v\n", err)
		// The datapath reports an absent sockproxy rule distinctly, which is the
		// only 404 here; anything else is a failure of the operation itself. The
		// error VALUE is passed on, not its text, so a typed rejection keeps the
		// status its type carries.
		if errors.Is(err, cmn.ErrSockMapNoRule) {
			return operations.NewPostConfigLoadbalancerSockmapResetNotFound()
		}
		return &ErrorResponse{Payload: ResultErrorResponseError(err)}
	}

	return operations.NewPostConfigLoadbalancerSockmapResetOK().WithPayload(
		&models.SockMapResetResult{DroppedConnections: int64(dropped)})
}

// ConfigGetLoadbalancerStatus - GET per-LB lifecycle status
// {adminStateUp, operatingStatus, lastUpdated} for a rule by composite key
// (Octavia).
func ConfigGetLoadbalancerStatus(params operations.GetConfigLoadbalancerStatusParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: Load balancer %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)

	lb, err := findLBRuleByKey(params.IPAddress, int64(params.Port), params.Proto)
	if err != nil {
		tk.LogIt(tk.LogDebug, "api: Error occur : %v\n", err)
		return &ErrorResponse{Payload: ResultErrorResponseErrorMessage(err.Error())}
	}
	if lb == nil {
		return operations.NewGetConfigLoadbalancerStatusNotFound()
	}

	adminStateUp := true
	if lb.Serv.AdminStateUp != nil {
		adminStateUp = *lb.Serv.AdminStateUp
	}

	// report the rule's ACTUAL in-memory last-mutation timestamp,
	// plumbed through GetNatLbRule -> LbServiceArg.LastUpdated (transient json:"-").
	// This is decoupled from the request time, so a client polling status twice with no
	// intervening mutation sees a STABLE lastUpdated (not a fresh "now" on every read).
	// If unset (zero value — a rule that has never been mutated since boot), fall back to
	// the request time so the field is always a valid RFC3339 value.
	lastUpdated := lb.Serv.LastUpdated
	if lastUpdated.IsZero() {
		lastUpdated = time.Now()
	}

	status := &models.LoadbalanceStatus{
		AdminStateUp:    adminStateUp,
		OperatingStatus: deriveOperatingStatus(*lb),
		LastUpdated:     strfmt.DateTime(lastUpdated.UTC()),
	}
	return operations.NewGetConfigLoadbalancerStatusOK().WithPayload(status)
}

// ConfigGetLoadbalancerKvExactStatus - GET the resolved KV-exact composition
// status of every KV-exact rule on a composite key (optionally narrowed to one
// model). Served from a DEDICATED read model (cmn.KvExactStatusMod), never the
// GET/POST-shared LoadbalanceEntry: a client echoing a GET body back into a
// POST must never be able to replay resolved status as configuration.
func ConfigGetLoadbalancerKvExactStatus(params operations.GetConfigLoadbalancerKvExactStatusParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: Load balancer %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)

	modelName := ""
	if params.ModelName != nil {
		modelName = *params.ModelName
	}
	mods, err := ApiHooks.NetKvExactStatusGet(stripV6Brackets(params.IPAddress), uint16(params.Port), params.Proto, modelName)
	if err != nil {
		tk.LogIt(tk.LogDebug, "api: Error occur : %v\n", err)
		// Explicit status mapping, never the shared message-text classifier:
		// this read-only operation declares its full response surface in
		// swagger, and the classifier can leak statuses outside it (a lookup
		// failure worded with " exists" would surface as 409). A key that can
		// never hold a rule is the same answer as an empty key; everything
		// else the hook reports is a server fault.
		if errors.Is(err, cmn.ErrKvExactKeyUnservable) {
			return operations.NewGetConfigLoadbalancerKvExactStatusNotFound()
		}
		return errorResponseWithCode(http.StatusInternalServerError, err.Error())
	}
	if len(mods) == 0 {
		return operations.NewGetConfigLoadbalancerKvExactStatusNotFound()
	}

	entries := make([]*models.KvExactStatusEntry, 0, len(mods))
	for i := range mods {
		m := &mods[i]
		// The always-present fields are schema-required (generated as
		// pointers); the strict-only and registry-served groups stay value
		// typed and omit when empty.
		e := &models.KvExactStatusEntry{
			RuleIdentity:          swag.String(m.RuleIdentity),
			ModelName:             swag.String(m.ModelName),
			EngineFamily:          swag.String(m.EngineFamily),
			APIMode:               swag.String(m.ApiMode),
			ModelProfileID:        m.ModelProfileID,
			ModelProfileGen:       m.ModelProfileGen,
			EngineContractID:      m.EngineContractID,
			EngineContractGen:     m.EngineContractGen,
			BindingGen:            m.BindingGen,
			BindingDigest:         m.BindingDigest,
			HashContractID:        m.HashContractID,
			WireSchemaID:          m.WireSchemaID,
			PdDialectID:           m.PdDialectID,
			RequiredEvidenceLevel: m.RequiredEvidenceLevel,
			DesiredState:          swag.String(m.DesiredState),
			EnforcedState:         swag.String(m.EnforcedState),
			ReasonCodes:           m.ReasonCodes,
		}
		// reasonCodes is declared required and always present: an empty set
		// serializes as [] ("no qualifying reason"), never as null/absent
		// ("unknown"). The attestation controller hands back nil at READY.
		if e.ReasonCodes == nil {
			e.ReasonCodes = []string{}
		}
		if m.Enforcement != nil {
			e.Enforcement = &models.KvExactEnforcement{
				Desired:   swag.String(m.Enforcement.Desired),
				Enforced:  swag.String(m.Enforcement.Enforced),
				LastAckAt: m.Enforcement.LastAckAt,
				Fault:     m.Enforcement.Fault,
				GoFenced:  m.Enforcement.GoFenced,
			}
		}
		entries = append(entries, e)
	}
	return operations.NewGetConfigLoadbalancerKvExactStatusOK().WithPayload(
		&operations.GetConfigLoadbalancerKvExactStatusOKBody{KvExactStatusAttr: entries})
}

// ConfigGetLoadbalancerStats - GET the per-service statistics quad
// {activeConnections, bytesIn, bytesOut, totalConnections} for a rule by its composite key
// (Octavia). Structural sibling of ConfigGetLoadbalancerStatus: it reuses
// findLBRuleByKey (no new internal lookup walk) and the id index, returns 404 on miss, and
// serializes a small typed payload on hit.
//
// The IPv6 path param is normalized with stripV6Brackets BEFORE the lookup so a bracketed
// IPv6 literal ("[2001:db8::1]") resolves the moment /stats ships (findLBRuleByKey compares
// against the UNBRACKETED ServIP). The four values come from the rule's in-memory counters
// (recomputed each RulesSync from the conntrack walk): activeConns is the SAME selector-
// agnostic live count the connectionLimit gate enforces; bytesIn/bytesOut are the
// real per-direction CT_DIR_IN/CT_DIR_OUT byte totals ((a)); totalConns is the
// monotonic cumulative counter.
func ConfigGetLoadbalancerStats(params operations.GetConfigLoadbalancerStatsParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: Load balancer %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)

	lb, err := findLBRuleByKey(stripV6Brackets(params.IPAddress), int64(params.Port), params.Proto)
	if err != nil {
		tk.LogIt(tk.LogDebug, "api: Error occur : %v\n", err)
		return &ErrorResponse{Payload: ResultErrorResponseErrorMessage(err.Error())}
	}
	if lb == nil {
		return operations.NewGetConfigLoadbalancerStatsNotFound()
	}

	stats := &models.LoadbalanceStats{
		ActiveConnections: lb.Serv.ActiveConns,
		BytesIn:           lb.Serv.BytesIn,
		BytesOut:          lb.Serv.BytesOut,
		TotalConnections:  lb.Serv.TotalConns,
	}
	return operations.NewGetConfigLoadbalancerStatsOK().WithPayload(stats)
}

func ConfigGetLoadbalancer(params operations.GetConfigLoadbalancerAllParams, principal interface{}) middleware.Responder {
	// Get LB rules
	tk.LogIt(tk.LogTrace, "api: Load balancer %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)

	res, err := ApiHooks.NetLbRuleGet()
	if err != nil {
		tk.LogIt(tk.LogDebug, "api: Error occur : %v\n", err)
		return &ErrorResponse{Payload: ResultErrorResponseErrorMessage(err.Error())}
	}
	var result []*models.LoadbalanceEntry
	result = make([]*models.LoadbalanceEntry, 0)
	for _, lb := range res {
		// optional ?projectId= convenience filter — when supplied,
		// skip rules whose projectId does not match. This is NOT a tenant-isolation/authz
		// boundary: an unfiltered GET (params.ProjectID nil) returns ALL rules regardless of
		// projectId. params.ProjectID *string is surfaced by go-swagger regen of the new /all
		// query parameter (deferred to the remote/AWS gate; handler will not compile until then).
		if params.ProjectID != nil && lb.Serv.ProjectId != *params.ProjectID {
			continue
		}
		result = append(result, serializeLBRule(lb))
	}
	return operations.NewGetConfigLoadbalancerAllOK().WithPayload(&operations.GetConfigLoadbalancerAllOKBody{LbAttr: result})
}

func ConfigDeleteAllLoadbalancer(params operations.DeleteConfigLoadbalancerAllParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogDebug, "api: Load balancer %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)

	res, err := ApiHooks.NetLbRuleGet()
	if err != nil {
		tk.LogIt(tk.LogDebug, "api: Error occur : %v\n", err)
		return &ErrorResponse{Payload: ResultErrorResponseErrorMessage(err.Error())}
	}
	for _, lbRules := range res {

		tk.LogIt(tk.LogDebug, "api: lbRules : %v\n", lbRules)
		_, err := ApiHooks.NetLbRuleDel(&lbRules)
		if err != nil {
			tk.LogIt(tk.LogDebug, "api: Error occur : %v\n", err)
		}
	}

	return &ResultResponse{Result: "Success"}
}

func ConfigDeleteLoadbalancerByName(params operations.DeleteConfigLoadbalancerNameLbNameParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogDebug, "api: Load balancer %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)

	res, err := ApiHooks.NetLbRuleGet()
	if err != nil {
		tk.LogIt(tk.LogDebug, "api: Error occur : %v\n", err)
		return &ErrorResponse{Payload: ResultErrorResponseErrorMessage(err.Error())}
	}
	for _, lbRules := range res {

		if lbRules.Serv.Name != params.LbName {
			continue
		}

		tk.LogIt(tk.LogDebug, "api: lbRules : %v\n", lbRules)
		_, err := ApiHooks.NetLbRuleDel(&lbRules)
		if err != nil {
			tk.LogIt(tk.LogDebug, "api: Error : %v\n", err)
		}
	}

	return &ResultResponse{Result: "Success"}
}

// applyEppArguments copies the Endpoint Picker declaration of a POST body
// into the rule arguments. eppTimeoutMs is range-checked by the swagger
// schema (0..600000) before the body reaches here, so the narrowing cast
// cannot wrap; the rule layer resolves the FailClose / 3000 ms defaults.
func applyEppArguments(dst *cmn.LbServiceArg, src *models.LoadbalanceEntryServiceArguments) {
	if src == nil {
		return
	}
	dst.EppEndpoint = src.EppEndpoint
	dst.EppFailureMode = src.EppFailureMode
	dst.EppTimeoutMs = uint32(src.EppTimeoutMs)
	dst.EppPlaintext = src.EppPlaintext
}

// serializeEppArguments reports the stored Endpoint Picker declaration on
// GET, zero-suppressed so a rule without an EPP reads exactly as before.
func serializeEppArguments(dst *models.LoadbalanceEntryServiceArguments, src cmn.LbServiceArg) {
	if src.EppEndpoint != "" {
		dst.EppEndpoint = src.EppEndpoint
	}
	if src.EppFailureMode != "" {
		dst.EppFailureMode = src.EppFailureMode
	}
	if src.EppTimeoutMs != 0 {
		dst.EppTimeoutMs = int64(src.EppTimeoutMs)
	}
	if src.EppState != "" {
		dst.EppState = src.EppState
		dst.EppStateSince = src.EppStateSince
		dst.EppLastError = src.EppLastError
	}
	if src.EppPlaintext {
		dst.EppPlaintext = true
	}
}
