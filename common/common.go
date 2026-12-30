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

package common

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"time"
)

// Version is the release identifier, stamped at link time by the build:
//
//	go build -ldflags "-X github.com/loxilb-io/loxilb/common.Version=v0.9.8.7"
//
// The Makefile derives it from `git describe --tags`, so a tagged build
// reports the tag verbatim and a working build reports its distance from the
// last tag (e.g. v0.9.8.7-3-gabc1234-dirty). It must stay a var, not a const:
// -ldflags -X cannot write to a const, which is why this used to be pinned to
// a stale literal that disagreed with the tag it shipped under.
//
// "dev" is only ever seen when the tree has no git metadata and no VERSION was
// passed in — notably inside container builds, since .dockerignore strips
// .git. Those pass VERSION explicitly as a build-arg.
var Version = "dev"

var BuildInfo string = ""

// BuildTags names the optional build tags compiled into this binary, for
// the ones a deployment has to be able to see from the outside. It is
// stamped at link time by the Makefile.
//
// Only audit_faults sets it today. That tag compiles in fault points the
// audit trail's failure tests drive, selected at run time by an
// environment variable, so a binary carrying it must be identifiable as
// one that can be told to break its own audit trail. An empty string is a
// binary with no such tag, which is what a release is.
var BuildTags string = ""

// Product is the flavor identifier surfaced on GET /version so shared
// clients (loxilb-ui) can distinguish this gateway from plain upstream
// loxilb, which never sets the field. Clients treat an absent product as
// upstream loxilb, so this must ship in any release the UI flavor-gates on.
const Product = "loxilb-inference-gateway"

// FeatureEpp - the Endpoint Picker integration: loadbalancer rules accept the
// epp* fields and the data plane consults the picker. kube-loxilb gates on it.
const FeatureEpp = "epp"

// Feature tokens GET /netlox/v1/version lists under "features": gateway-only
// capabilities a controller checks for before it sends the matching rule fields.
const (
	// FeatureAPIKeyAuth - serviceArguments.api_key_auth is accepted and enforced.
	FeatureAPIKeyAuth = "api_key_auth"
	// FeatureJWTAuthProfile - the Bearer arm and serviceArguments.jwt_auth_profile.
	FeatureJWTAuthProfile = "jwt_auth_profile"
	// FeatureNoEndpointRule - a host|path fullproxy rule is accepted with no
	// endpoints, created or replaced, and answers the requests it takes by
	// serviceArguments.no_endpoint_status on HTTP/1.1 and HTTP/2; emptying or
	// refilling it is applied in place.
	FeatureNoEndpointRule = "no_endpoint_rule"
	// FeatureWildcardHost - a rule host "*.<suffix>" routes the requests whose
	// host has one or more labels in front of <suffix> (Gateway API hostname
	// semantics), after the exact host and before the host-less rules; any
	// other host holding "*" is refused 400. Hosts compare without case.
	FeatureWildcardHost = "wildcard_host"
	// FeaturePrefixAffinity - serviceArguments.prefix_affinity_mode,
	// prefix_affinity_match_pct and prefix_affinity_balance_abs are accepted
	// and applied in place on a replace.
	FeaturePrefixAffinity = "prefix_affinity"
	// FeatureForwardedFor - serviceArguments.forwarded_for: every request a
	// rule with it set takes leaves with X-Forwarded-For, X-Forwarded-Proto
	// and X-Forwarded-Host written by the gateway, the client's removed.
	FeatureForwardedFor = "forwarded_for"
)

// VersionFeatures - the features this build advertises, in a fixed order. A
// fresh slice each call: callers may append to it.
func VersionFeatures() []string {
	return []string{FeatureEpp, FeatureAPIKeyAuth, FeatureJWTAuthProfile, FeatureNoEndpointRule, FeatureWildcardHost,
		FeaturePrefixAffinity, FeatureForwardedFor}
}

// The answers no_endpoint_status may name: what a rule with no endpoints
// answers the requests it takes. 0 on input is the default, 503.
const (
	// NoEndpointStatusUnavailable - 503 no_healthy_backend, the default.
	NoEndpointStatusUnavailable = 503
	// NoEndpointStatusInternal - 500 no_backend, for a rule whose backend is invalid.
	NoEndpointStatusInternal = 500
)

// This file defines the go interface implementation needed to interact with loxinet go module

const (
	// CIStateMaster - HA Master state
	CIStateMaster = 1 + iota
	// CIStateBackup - HA Backup/Slave state
	CIStateBackup
	// CIStateConflict - HA Fault/Conflict State
	CIStateConflict
	// CIStateNotDefined - HA State not enabled or stopped
	CIStateNotDefined
)

const BFDPort = 3784
const BFDDefRetryCount = 3

const (
	KAHookScript = "/opt/loxilb/ka_hook.sh"
)

const (
	// CIDefault - Default CI Instance name
	CIDefault = "llb-inst0"
	// CIMasterStateString - Master state string for a cluster instance
	CIMasterStateString = "MASTER"
	// CIBackupStateString - Backup state string for a cluster instance
	CIBackupStateString = "BACKUP"
	// CIFaultStateString - Fault state string for a cluster instance
	CIFaultStateString = "FAULT"
	// CIStopStateString - Stop state string for a cluster instance
	CIStopStateString = "STOP"
	// CIUnDefStateString - Undefined state string for a cluster instance
	CIUnDefStateString = "NOT_DEFINED"
)

const (
	// HighLocalPref - High local preference for advertising BGP route(Default or Master)
	HighLocalPref = 5000
	// LowLocalPref - Low local preference for advertising BGP route(Backup)
	LowLocalPref = 100
	// HighMed - Low metric means higher probability for selection outside AS
	HighMed = 10
	// LowMed - High metric means lower probability for selection outside AS
	LowMed = 20
)

const (
	// CertPath - SSL certificates path
	CertPath = "/opt/loxilb/cert/"

	// CACertFileName - loxilb CA cert file
	CACertFileName = "rootCA.crt"

	// PrivateCertName - loxilb private certificate name
	PrivateCertName = "server.crt"

	// PrivateKeyName - loxilb private key name
	PrivateKeyName = "server.key"
)

const (
	// AuWorkqLen - Address worker channel depth
	AuWorkqLen = 2048
	// LuWorkQLen - Link worker channel depth
	LuWorkQLen = 2048
	// NuWorkQLen - Neigh worker channel depth
	NuWorkQLen = 2048
	// RuWorkQLen - Route worker channel depth
	RuWorkQLen = 40827
)

const (
	// PortReal - Base port type
	PortReal = 1 << iota
	// PortBondSif - Bond slave port type
	PortBondSif
	// PortBond - Bond port type
	PortBond
	// PortVlanSif - Vlan slave port type
	PortVlanSif
	// PortVlanBr - Vlan Br port type
	PortVlanBr
	// PortVxlanSif - Vxlan slave port type
	PortVxlanSif
	// PortVxlanBr - Vxlan br port type
	PortVxlanBr
	// PortWg - Wireguard port type
	PortWg
	// PortVti - Vti port type
	PortVti
	// PortIPTun - IPInIP port type
	PortIPTun
	// PortGre - GRE port type
	PortGre
)

// PortProp - Defines auxiliary port properties
type PortProp uint8

const (
	// PortPropUpp - User-plane processing enabled
	PortPropUpp PortProp = 1 << iota
	// PortPropSpan - SPAN is enabled
	PortPropSpan
	// PortPropPol - Policer is active
	PortPropPol
	// PortPropPolEgress - egress-direction policer is active
	PortPropPolEgress
)

// DpStatusT - Generic status of operation
type DpStatusT uint8

// PortDump - Generic dump info of a port
type PortDump struct {
	// Name - name of the port
	Name string `json:"portName"`
	// PortNo - port number
	PortNo int `json:"portNo"`
	// Zone - security zone info
	Zone string `json:"zone"`
	// SInfo - software specific port information
	SInfo PortSwInfo `json:"portSoftwareInformation"`
	// HInfo - hardware specific port information
	HInfo PortHwInfo `json:"portHardwareInformation"`
	// Stats - port statistics related information
	Stats PortStatsInfo `json:"portStatisticInformation"`
	// L3 - layer3 info related to port
	L3 PortLayer3Info `json:"portL3Information"`
	// L2 - layer2 info related to port
	L2 PortLayer2Info `json:"portL2Information"`
	// Sync - sync state
	Sync DpStatusT `json:"DataplaneSync"`
}

// EbpfAttachmentDump - live per-interface eBPF attachment status. Mode
// "tc" entries cover every port the control plane dispatched a program
// load for (Attached is the kernel-verified truth, so false means the
// intent and the kernel disagree); mode "xdp" entries are emitted only
// for interfaces where an XDP program is verifiably attached.
type EbpfAttachmentDump struct {
	// Name - interface name
	Name string `json:"name"`
	// Mode - attachment hook, "tc" or "xdp"
	Mode string `json:"mode"`
	// Attached - kernel-verified attachment state
	Attached bool `json:"attached"`
}

// PortStatsInfo - stats information of port
type PortStatsInfo struct {
	// RxBytes - rx Byte count
	RxBytes uint64 `json:"rxBytes"`
	// TxBytes - tx Byte count
	TxBytes uint64 `json:"txBytes"`
	// RxPackets - tx Packets count
	RxPackets uint64 `json:"rxPackets"`
	// TxPackets - tx Packets count
	TxPackets uint64 `json:"txPackets"`
	// RxError - rx error count
	RxError uint64 `json:"rxErrors"`
	// TxError - tx error count
	TxError uint64 `json:"txErrors"`
}

// PortHwInfo - hw info of a port
type PortHwInfo struct {
	// MacAddr - mac address as byte array
	MacAddr [6]byte `json:"rawMacAddress"`
	// MacAddrStr - mac address in string format
	MacAddrStr string `json:"macAddress"`
	// Link - lowerlayer state
	Link bool `json:"link"`
	// State - administrative state
	State bool `json:"state"`
	// Mtu - maximum transfer unit
	Mtu int `json:"mtu"`
	// Master - master of this port if any
	Master string `json:"master"`
	// Real - underlying real dev info if any
	Real string `json:"real"`
	// TunID - tunnel info if any
	TunID uint32 `json:"tunnelId"`
}

// PortLayer3Info - layer3 info of a port
type PortLayer3Info struct {
	// Routed - routed mode or not
	Routed bool `json:"routed"`
	// Ipv4Addrs - ipv4 address set
	Ipv4Addrs []string `json:"IPv4Address"`
	// Ipv6Addrs - ipv6 address set
	Ipv6Addrs []string `json:"IPv6Address"`
}

// PortSwInfo - software specific info of a port
type PortSwInfo struct {
	// OsID - interface id of an OS
	OsID int `json:"osId"`
	// PortType - type of port
	PortType int `json:"portType"`
	// PortProp - port property
	PortProp PortProp `json:"portProp"`
	// PortActive - port enabled/disabled
	PortActive bool `json:"portActive"`
	// PortReal - pointer to real port if any
	PortReal *PortDump `json:"portReal"`
	// PortOvl - pointer to ovl port if any
	PortOvl *PortDump `json:"portOvl"`
	// BpfLoaded - eBPF loaded or not flag
	BpfLoaded bool `json:"bpfLoaded"`
}

// PortLayer2Info - layer2 info of a port
type PortLayer2Info struct {
	// IsPvid - this vid is Pvid or not
	IsPvid bool `json:"isPvid"`
	// Vid - vid related to prot
	Vid int `json:"vid"`
}

// PortMod - port modification info
type PortMod struct {
	// Dev - name of port
	Dev string
	// LinkIndex - OS allocated index
	LinkIndex int
	// Ptype - port type
	Ptype int
	// MacAddr - mac address
	MacAddr [6]byte
	// Link - lowerlayer state
	Link bool
	// State - administrative state
	State bool
	// Mtu - maximum transfer unit
	Mtu int
	// Master - master of this port if any
	Master string
	// Real - underlying real dev info if any
	Real string
	// TunID - tunnel info if any
	TunID int
	// TunSrc - tunnel source
	TunSrc net.IP
	// TunDst - tunnel dest
	TunDst net.IP
}

// VlanMod - Info about a vlan
type VlanMod struct {
	// Vid - vlan identifier
	Vid int `json:"vid"`
	// Dev - name of the related device
	Dev string `json:"dev"`
	// LinkIndex - OS allocated index
	LinkIndex int
	// MacAddr - mac address
	MacAddr [6]byte
	// Link - lowerlayer state
	Link bool
	// State - administrative state
	State bool
	// Mtu - maximum transfer unit
	Mtu int
	// TunID - tunnel info if any
	TunID uint32
}

// VlanPortMod - Info about a port attached to a vlan
type VlanPortMod struct {
	// Vid - vlan identifier
	Vid int `json:"vid"`
	// Dev - name of the related device
	Dev string `json:"dev"`
	// Tagged - tagged or not
	Tagged bool `json:"tagged"`
}

// VlanStat - statistics for vlan interface
type VlanStat struct {
	InBytes    uint64
	InPackets  uint64
	OutBytes   uint64
	OutPackets uint64
}

// VlanGet - Info for vlan interface to get
type VlanGet struct {
	// Vid - vlan identifier
	Vid int `json:"vid"`
	// Dev - name of port
	Dev string `json:"dev"`
	// Slaves - name of slave ports
	Member []VlanPortMod `json:"member"`
	// Stat Vlan traffic statistics
	Stat VlanStat `json:"vlanStatistic"`
}

const (
	// FdbPhy - fdb of a real dev
	FdbPhy = 0
	// FdbTun - fdb of a tun dev
	FdbTun = 1
	// FdbVlan - fdb of a vlan dev
	FdbVlan = 2
)

// FdbMod - Info about a forwarding data-base
type FdbMod struct {
	// MacAddr - mac address
	MacAddr [6]byte
	// BridgeID - bridge domain-id
	BridgeID int
	// Dev - name of the related device
	Dev string
	// Dst - ip addr related to fdb
	Dst net.IP
	// Type - One of FdbPhy/FdbTun/FdbVlan
	Type int
}

// IPAddrMod - Info about an ip address
type IPAddrMod struct {
	// Dev - name of the related device
	Dev string
	// IP - Actual IP address
	IP string
}

// NeighMod - Info about an neighbor
type NeighMod struct {
	// IP - The IP address
	IP net.IP
	// LinkIndex - OS allocated index
	LinkIndex int
	// State - active or inactive
	State int
	// HardwareAddr - resolved hardware address if any
	HardwareAddr net.HardwareAddr
}

// IPAddrGet - Info about an ip addresses
type IPAddrGet struct {
	// Dev - name of the related device
	Dev string
	// IP - Actual IP address
	IP []string
	// Sync - sync state
	Sync DpStatusT
}

// RouteGetEntryStatistic - Info about an route statistic
type RouteGetEntryStatistic struct {
	// Statistic of the ingress port bytes.
	Bytes int
	// Statistic of the egress port bytes.
	Packets int
}

// RouteGet - Info about an route
type RouteGet struct {
	// Protocol - Protocol type
	Protocol int
	// Flags - flag type
	Flags string
	// Gw - gateway information if any
	Gw string
	// LinkIndex - OS allocated index
	LinkIndex int
	// Dst - ip addr
	Dst string
	// index of the route
	HardwareMark int
	// statistic
	Statistic RouteGetEntryStatistic
	// sync
	Sync DpStatusT
}

// GWInfo - Info about gateway
type GWInfo struct {
	// Gw - gateway information if any
	Gw net.IP
	// LinkIndex - OS allocated index
	LinkIndex int
}

// RouteMod - Info about a route
type RouteMod struct {
	// Protocol - Protocol type
	Protocol int
	// Flags - flag type
	Flags int
	// GWs - gateway information if any
	GWs []GWInfo
	// Dst - ip addr
	Dst net.IPNet
}

// FwOptArg - Information related to Firewall options
type FwOptArg struct {
	// Drop - Drop any matching rule
	Drop bool `json:"drop"`
	// Trap - Trap anything matching rule
	Trap bool `json:"trap"`
	// Record - Record packets matching rule
	Record bool `json:"record"`
	// Redirect - Redirect any matching rule
	Rdr     bool   `json:"redirect"`
	RdrPort string `json:"redirectPortName"`
	// Allow - Allow any matching rule
	Allow bool `json:"allow"`
	// Mark - Mark the matching rule
	Mark uint32 `json:"fwMark"`
	// DoSnat - Do snat on matching rule
	DoSnat bool   `json:"doSnat"`
	ToIP   string `json:"toIP"`
	ToPort uint16 `json:"toPort"`
	// OnDefault - Trigger only on default cases
	OnDefault bool `json:"onDefault"`
	// Counter - Traffic counter
	Counter string `json:"counter"`
}

// FwRuleArg - Information related to firewall rule
type FwRuleArg struct {
	// SrcIP - Source IP in CIDR notation
	SrcIP string `json:"sourceIP"`
	// DstIP - Destination IP in CIDR notation
	DstIP string `json:"destinationIP"`
	// SrcPortMin - Minimum source port range
	SrcPortMin uint16 `json:"minSourcePort"`
	// SrcPortMax - Maximum source port range
	SrcPortMax uint16 `json:"maxSourcePort"`
	// DstPortMin - Minimum destination port range
	DstPortMin uint16 `json:"minDestinationPort"`
	// SrcPortMax - Maximum source port range
	DstPortMax uint16 `json:"maxDestinationPort"`
	// Proto - the protocol
	Proto uint8 `json:"protocol"`
	// InPort - the incoming port
	InPort string `json:"portName"`
	// Pref - User preference for ordering
	Pref uint32 `json:"preference"`
	// HwOffload - Opt-IN per-rule flag requesting DOCA HW offload via the
	// ingress ACL pipeline (DENY_PIPE + ALLOW_PIPE). Default false.
	// When true, the rule MUST be expressible in HW (5-tuple TRANSPORT,
	// IPv4, no port range, no proto-specific match); rules.go hard-rejects
	// at AddFwRule. HW-flagged rules are mirrored into
	// both eBPF and HW (eBPF is the authoritative fallback).
	// Operator owns Pref-ordering correctness across the HW/eBPF split per
	// See
	HwOffload bool `json:"hwOffload"`
}

// FwRuleMod - Info related to a firewall entry
type FwRuleMod struct {
	// Rule - service argument of type FwRuleArg
	Rule FwRuleArg `json:"ruleArguments"`
	// Opts - firewall options
	Opts FwOptArg `json:"opts"`
}

// IPFilterMod - Info related to an IP filter entry (whitelist/blacklist)
type IPFilterMod struct {
	// FilterType - "whitelist" or "blacklist"
	FilterType string `json:"filterType"`
	// CIDR - CIDR notation (e.g., "192.168.1.0/24" or "2001:db8::/32")
	CIDR string `json:"cidr"`
	// Zone - Security zone (0 = all zones)
	Zone uint8 `json:"zone"`
	// Priority - Rule priority (higher = more important)
	Priority uint16 `json:"priority"`
	// Action - "allow" or "drop"
	Action string `json:"action"`
}

// IPFilterEntry - Information related to an existing IP filter rule
type IPFilterEntry struct {
	IPFilterMod
	// Packets - Number of packets matched
	Packets uint64 `json:"packets"`
	// Bytes - Number of bytes matched
	Bytes uint64 `json:"bytes"`
}

// SecurityRateConfig - Unified configuration for P0-5 SYN Flood + P0-6 Connection Rate Limiting + P0-7 UDP Flood
// This is the NEW unified approach that combines all three features into single eBPF maps
type SecurityRateConfig struct {
	// Gateway-wide IPv4/IPv6 budgets; zero disables each budget. Whitelisted sources bypass them.
	// Omit additive zeros to preserve the canonical bytes/checksums of pre-aggregate snapshots.
	AggregateSYNThreshold    uint32 `json:"aggregateSynThreshold,omitempty"`
	AggregateConnRatePerSec  uint32 `json:"aggregateConnRatePerSec,omitempty"`
	AggregateUDPPktThreshold uint32 `json:"aggregateUdpPktThreshold,omitempty"`
	AggregateUDPBandwidthMB  uint32 `json:"aggregateUdpBandwidthMB,omitempty"`

	// P0-5: SYN Flood Protection
	SYNEnabled      bool   `json:"synEnabled"`
	SYNThreshold    uint32 `json:"synThreshold"`    // Max SYNs/sec before dropping (default: 100)
	CookieThreshold uint32 `json:"cookieThreshold"` // SYN threshold telemetry only; no cookie exchange (default: 50)

	// P0-6: Connection Rate Limiting
	ConnRateEnabled bool   `json:"connRateEnabled"`
	RatePerSec      uint32 `json:"ratePerSec"` // Max connections/sec (default: 50)

	// P0-7: UDP Flood Protection (NEW)
	UDPEnabled      bool   `json:"udpEnabled"`
	UDPPktThreshold uint32 `json:"udpPktThreshold"` // Max UDP packets/sec before dropping (default: 1000)
	UDPBandwidthMB  uint32 `json:"udpBandwidthMB"`  // Max UDP bandwidth in MB/sec (default: 100)

	// Shared Configuration
	WhitelistIPs []string `json:"whitelistIps"` // IPs to bypass all rate limiting
}

// SecurityRateStats - Unified statistics for P0-5 + P0-6 + P0-7 from eBPF maps
type SecurityRateStats struct {
	UnsupportedPacketBlocked uint64     `json:"unsupportedPacketBlocked,omitempty"`
	ResetGenerations         [16]uint64 `json:"-"` // Internal exporter epoch; not a public metric or API field.
	TrackingFailures         uint64     `json:"trackingFailures,omitempty"`
	AggregateSYNBlocked      uint64     `json:"aggregateSynBlocked,omitempty"`
	AggregateConnBlocked     uint64     `json:"aggregateConnBlocked,omitempty"`
	AggregateUDPBlocked      uint64     `json:"aggregateUdpBlocked,omitempty"`

	// P0-5: SYN Flood Statistics
	SYNBlocked uint64 `json:"synBlocked"` // SYN packets blocked
	SYNPassed  uint64 `json:"synPassed"`  // SYN packets passed
	SYNCookies uint64 `json:"synCookies"` // SYN threshold events, not kernel cookie handshakes

	// P0-6: Connection Rate Statistics
	ConnBlocked uint64 `json:"connBlocked"` // Connections blocked by rate
	ConnPassed  uint64 `json:"connPassed"`  // Connections passed

	// P0-7: UDP Flood Statistics (NEW)
	UDPBlocked      uint64 `json:"udpBlocked"`      // UDP packets blocked
	UDPPassed       uint64 `json:"udpPassed"`       // UDP packets passed
	UDPBytesBlocked uint64 `json:"udpBytesBlocked"` // UDP bytes blocked
	UDPBytesPassed  uint64 `json:"udpBytesPassed"`  // UDP bytes passed

	// Shared Statistics
	UniqueIPs uint64 `json:"uniqueIps"` // Unique source IPs tracked
}

// CtErrorStats - always-on, unsampled L4 connection-error counters (metric-only,
// trace-independent). Populated by the CT state machine on RST/abort/error
// transitions and surfaced as loxilb_l4_error_events_total. See CtErrorStats in
// pkg/loxinet/dpebpf_linux.go and CT_ERR_STAT_* in llb_kern_ct.c.
type CtErrorStats struct {
	TCPRstClient uint64 `json:"tcpRstClient"` // TCP RST from client  (CT_TCP_CW, dir IN)
	TCPRstServer uint64 `json:"tcpRstServer"` // TCP RST from backend (CT_TCP_CW, dir OUT)
	TCPErr       uint64 `json:"tcpErr"`       // TCP protocol error / half-open (CT_TCP_ERR)
	SCTPAbort    uint64 `json:"sctpAbort"`    // SCTP ABORT (CT_SCTP_ABRT)
	SCTPErr      uint64 `json:"sctpErr"`      // SCTP error (CT_SCTP_ERR)
}

// SecurityRateState - Combined configuration and statistics for unified security rate limiting
type SecurityRateState struct {
	Config SecurityRateConfig `json:"config"`
	Stats  SecurityRateStats  `json:"stats"`
}

// EndPointMod - Info related to a end-point entry
type EndPointMod struct {
	// HostName - hostname in CIDR
	HostName string `json:"hostName"`
	//  Name - Endpoint Identifier
	Name string `json:"name"`
	// InActTries - No. of inactive probes to mark
	// an end-point inactive
	InActTries int `json:"inactiveReTries"`
	// ProbeType - Type of probe : "icmp","connect-tcp", "connect-udp", "connect-sctp", "http", "https"
	ProbeType string `json:"probeType"`
	// ProbeReq - Request string in case of http probe
	ProbeReq string `json:"probeReq"`
	// ProbeResp - Response string in case of http probe
	ProbeResp string `json:"probeResp"`
	// ProbeDuration - How frequently (in seconds) to check activity
	ProbeDuration uint32 `json:"probeDuration"`
	// ProbePort - Port to probe for connect type
	ProbePort uint16 `json:"probePort"`
	// RuleManaged - true when this end-point entry exists because an LB
	// rule references it (loxinet ruleCount > 0), not because a client
	// created it via the endpoint API. Such entries are (re)created
	// automatically when their LB rule is applied, so snapshot capture
	// skips them (pkg/snapshot registry).
	RuleManaged bool `json:"ruleManaged,omitempty"`
	// MinDelay - Minimum delay in this end-point
	MinDelay string `json:"minDelay"`
	// AvgDelay - Average delay in this end-point
	AvgDelay string `json:"avgDelay"`
	// MaxDelay - Max delay in this end-point
	MaxDelay string `json:"maxDelay"`
	// CurrState - Current state of this end-point
	CurrState string `json:"currState"`
	// Octavia HTTP(S) health-monitor content checks.
	// All additive + optional (omitempty) — unset ⇒ today's behaviour (probeReq/probeResp
	// retained as the lower-level escape hatch). Control-plane only (no has_l7_policy gate).
	// HttpMethod - HM HTTP method (e.g. "GET","HEAD"); empty ⇒ GET
	HttpMethod string `json:"httpMethod,omitempty"`
	// UrlPath - HM request path (e.g. "/healthz"); empty ⇒ probeReq / "/"
	UrlPath string `json:"urlPath,omitempty"`
	// ExpectedCodes - Octavia expected_codes: single "200", list "200,202", range "200-204"; empty ⇒ "200"
	ExpectedCodes string `json:"expectedCodes,omitempty"`
	// HttpVersion - "1.0" or "1.1"; when "1.1" a Host header is sent (DomainName, else member addr)
	HttpVersion string `json:"httpVersion,omitempty"`
	// DomainName - doubles as TLS SNI for HTTPS monitors AND the Host header
	DomainName string `json:"domainName,omitempty"`
	// residual: per-health-monitor CA override + verify opt-out.
	// Additive + optional, control-plane only (no proxy_arg / data-plane impact). Parallels the
	// health-monitor field pattern. Maps onto epHostOpts in NetEpHostAdd.
	// ProbeCaPath - override CA bundle (PEM file) for the HTTPS content probe; empty ⇒ default pool
	ProbeCaPath string `json:"probeCaPath,omitempty"`
	// ProbeVerify - probe TLS verification toggle. POINTER on purpose for back-compat (mirrors
	// AdminStateUp): verification defaults to ON, so nil/absent (a legacy entry or a body
	// that omits the field) MUST resolve to verify-ON, never verify-off. Only an explicit false
	// sets InsecureSkipVerify (: a conscious operator opt-out, never the default).
	ProbeVerify *bool `json:"probeVerify,omitempty"`
	// ProbeCrlPath - residual: optional static CRL (PEM file) the HTTPS
	// content probe checks the server-cert chain against (leaf-only revocation). Additive +
	// optional, control-plane only — empty ⇒ no CRL (today's behaviour). Rides the same health/
	// verify surface as ProbeCaPath; maps onto epHostOpts in NetEpHostAdd.
	ProbeCrlPath string `json:"probeCrlPath,omitempty"`
}

const (
	// HostStateGreen - Host is healthy
	HostStateGreen = "green"
	// HostStateYellow - Host is under load
	HostStateYellow = "yellow"
	// HostStateRed - Host is not healthy
	HostStateRed = "red"
	// HostStateUnknown - Host state is not known
	HostStateUnknown = ""
)

// EndPointHostMod - Info related to an end-point host entry
type EndPointHostMod struct {
	// HostName - hostname in CIDR
	HostName string `json:"hostName"`
	// EPPort - The end-point port (0 if not applicable)
	EPPort uint16 `json:"epPort"`
	// EPProto - The end-point prototype (empty if not applicable)
	EPProto string `json:"epProto"`
	//  State - Host state string
	State string `json:"state"`
}

// EpSelect - Selection method of load-balancer end-point
type EpSelect uint

const (
	// LbSelRr - select the lb end-points based on round-robin
	LbSelRr EpSelect = iota
	// LbSelHash - select the lb end-points based on hashing
	LbSelHash
	// LbSelPrio - select the lb based on weighted round-robin
	LbSelPrio
	// LbSelRrPersist - persist connections from same client
	LbSelRrPersist
	// LbSelLeastConnections - select client based on least connections
	LbSelLeastConnections
	// LbSelN2 - select client based on N2 SCTP interface
	LbSelN2
	// LbSelN3 - select client based on N3 interface
	LbSelN3
	_ // 7 - reserved (was QUIC selection)
	// LbSelCHWBL - Consistent Hash with Bounded Loads (for FullProxy mode)
	LbSelCHWBL
	// LbSelGPUAware - GPU-aware load balancing (for LLM workloads)
	LbSelGPUAware
	// LbSelWRRHash - Weighted Consistent Hash with Bounded Loads (P3.5)
	LbSelWRRHash
)

// CHWBL/WRR_HASH public defaults. Keep these in the control-plane package so
// REST admission, rule storage, tests, and the data-plane encoder resolve an
// omitted declaration identically.
const (
	CHWBLPrefixHashLevelDefault = 1
	CHWBLMeanLoadFactorDefault  = 175
	CHWBLReplicationDefault     = 256
)

// LBMode - Variable to define LB mode
type LBMode int32

const (
	// LBModeDefault - Default Mode(DNAT)
	LBModeDefault LBMode = iota
	// LBModeOneArm - One Arm Mode
	LBModeOneArm
	// LBModeFullNAT - Full NAT Mode
	LBModeFullNAT
	// LBModeDSR - DSR Mode
	LBModeDSR
	// LBModeFullProxy
	LBModeFullProxy
	// LBModeHostOneArm
	LBModeHostOneArm
)

// LBOp - Variable to LB operation
type LBOp int32

const (
	// LBOPAdd - Add the LB rule (replace if existing)
	LBOPAdd LBOp = iota
	// LBOPAttach - Attach End-Points
	LBOPAttach
	// LBOPDetach - Detach End-Points
	LBOPDetach
)

// Directional sockmap acceleration modes (wire/API values).
const (
	// SockMapModeOff - sockmap acceleration disabled (default)
	SockMapModeOff = "off"
	// SockMapModeBoth - offload both request and response directions
	SockMapModeBoth = "both"
	// SockMapModeRequest - offload only the request direction (client->backend)
	SockMapModeRequest = "request"
	// SockMapModeResponse - offload only the response direction (backend->client)
	SockMapModeResponse = "response"
)

// SockMapModeToCode maps a sockMapMode string to the dataplane code
// (0=off, 1=both, 2=request, 3=response). The second return is false for an
// unrecognized value.
func SockMapModeToCode(mode string) (uint8, bool) {
	switch mode {
	case "", SockMapModeOff:
		return 0, true
	case SockMapModeBoth:
		return 1, true
	case SockMapModeRequest:
		return 2, true
	case SockMapModeResponse:
		return 3, true
	default:
		return 0, false
	}
}

// SockMapCodeToMode maps a dataplane sockmap code back to its wire string.
func SockMapCodeToMode(code uint8) string {
	switch code {
	case 1:
		return SockMapModeBoth
	case 2:
		return SockMapModeRequest
	case 3:
		return SockMapModeResponse
	default:
		return SockMapModeOff
	}
}

// LBSec - Variable to define LB front-end security
type LBSec int32

const (
	// LBServPlain - Plain mode
	LBServPlain LBSec = iota
	// LBServHTTPS - HTTPS termination
	LBServHTTPS
	// LBServE2EHTTPS - HTTPS proxy
	LBServE2EHTTPS
)

// MTLSFrontendConfig - Client certificate verification configuration
type MTLSFrontendConfig struct {
	// ClientCertMode - Client certificate requirement level
	// "disabled" = No client cert verification (default)
	// "optional" = Accept connections with or without client cert
	// "required" = Reject connections without valid client cert
	ClientCertMode string `json:"client_cert_mode"`

	// ClientCAPath - Path to client CA certificate bundle (PEM format)
	// Example: "/opt/loxilb/cert/client_ca_bundle.crt"
	ClientCAPath string `json:"client_ca_path,omitempty"`

	// ClientCACertData - Inline CA certificate data (base64-encoded PEM)
	// Alternative to ClientCAPath for Kubernetes secrets or dynamic config
	// If both are provided, ClientCAPath takes precedence
	ClientCACertData string `json:"client_ca_cert_data,omitempty"`

	// ClientCACertID - certificate ID of a CA bundle in the certificate
	// registry (/config/cert, usage "ca"). Not with ClientCAPath or
	// ClientCACertData. Replacing the material under the ID reloads the
	// listeners whose rules name it.
	ClientCACertID string `json:"client_ca_cert_id,omitempty"`

	// RequireClientCN - Require specific CN pattern in client certificate
	// Provides additional security by restricting accepted certificates
	RequireClientCN bool `json:"require_client_cn,omitempty"`

	// ClientCNPattern - Required CN pattern (e.g., "*.corp.example.com")
	// Supports wildcard matching (*, ?)
	// Only used if RequireClientCN is true
	ClientCNPattern string `json:"client_cn_pattern,omitempty"`

	// ClientCRLPath - (08): operator-supplied static CRL file (PEM) loaded into
	// the verify X509_STORE with leaf-only X509_V_FLAG_CRL_CHECK. A revoked client LEAF cert is
	// rejected; a valid one passes. Empty ⇒ no CRL (today's behaviour). This is the explicit
	// drop-in replacement for 77-04's convention-derived sibling crl.pem (mtls_derive_crl_path).
	ClientCRLPath string `json:"client_crl_path,omitempty"`
}

// MTLSBackendConfig - Backend server certificate verification request.
// Backend trust anchors and the client identity are named by certificate ID
// on the rule (BackendCaCertId, BackendClientCertId); this object carries no
// certificate or key material.
type MTLSBackendConfig struct {
	// VerifyServerCert - Enable backend server certificate verification
	// true = verify backend server cert (SSL_VERIFY_PEER)
	// false = skip verification (SSL_VERIFY_NONE, default for backward compatibility)
	VerifyServerCert bool `json:"verify_server_cert"`

	// retired holds the path and inline-material keys this object used to
	// carry, when a document written by an earlier release still has them.
	// They are kept only so that document re-encodes to the bytes its
	// checksum was computed over; the loader then calls DropRetired. They are
	// never applied, stored on a rule or returned.
	retired *mtlsBackendRetired
}

// mtlsBackendRetired is the set of keys MTLSBackendConfig no longer carries.
type mtlsBackendRetired struct {
	BackendCAPath  string `json:"backend_ca_path,omitempty"`
	ClientCertPath string `json:"client_cert_path,omitempty"`
	ClientKeyPath  string `json:"client_key_path,omitempty"`
	ClientCertData string `json:"client_cert_data,omitempty"`
	ClientKeyData  string `json:"client_key_data,omitempty"`
}

// mtlsBackendDoc is the on-disk shape of MTLSBackendConfig, in the key order
// earlier releases wrote.
type mtlsBackendDoc struct {
	VerifyServerCert bool `json:"verify_server_cert"`
	mtlsBackendRetired
}

// UnmarshalJSON accepts the current object and the one earlier releases
// wrote. Any other key is refused, so a strict document decoder stays strict
// for this object.
func (m *MTLSBackendConfig) UnmarshalJSON(b []byte) error {
	var doc mtlsBackendDoc
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return err
	}
	m.VerifyServerCert = doc.VerifyServerCert
	m.retired = nil
	if doc.mtlsBackendRetired != (mtlsBackendRetired{}) {
		retired := doc.mtlsBackendRetired
		m.retired = &retired
	}
	return nil
}

// MarshalJSON writes verify_server_cert only, unless retired keys decoded
// from an earlier document have not been dropped yet.
func (m MTLSBackendConfig) MarshalJSON() ([]byte, error) {
	doc := mtlsBackendDoc{VerifyServerCert: m.VerifyServerCert}
	if m.retired != nil {
		doc.mtlsBackendRetired = *m.retired
	}
	// Escaping is left to the caller's encoder, which re-escapes this output
	// when it is configured to.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// DropRetired discards the retired keys decoded from an earlier document and
// returns their names (never their values), nil when there were none.
func (m *MTLSBackendConfig) DropRetired() []string {
	if m == nil || m.retired == nil {
		return nil
	}
	var names []string
	for _, f := range []struct{ name, val string }{
		{"backend_ca_path", m.retired.BackendCAPath},
		{"client_cert_path", m.retired.ClientCertPath},
		{"client_key_path", m.retired.ClientKeyPath},
		{"client_cert_data", m.retired.ClientCertData},
		{"client_key_data", m.retired.ClientKeyData},
	} {
		if f.val != "" {
			names = append(names, f.name)
		}
	}
	m.retired = nil
	return names
}

// ResetUnverifiable clears a verification request that names no CA, as a
// document written by an earlier release can carry, and reports whether there
// was one. Such a request never had an effect and cannot be honoured: there is
// nothing to verify against. A create request with the same shape is refused;
// a stored rule is loaded as it behaved, unverified, and says so.
func (m *MTLSBackendConfig) ResetUnverifiable(caCertID string) bool {
	if m == nil || !m.VerifyServerCert || caCertID != "" {
		return false
	}
	m.VerifyServerCert = false
	return true
}

// Stored returns the copy of m a rule keeps: the request fields only.
func (m *MTLSBackendConfig) Stored() *MTLSBackendConfig {
	if m == nil {
		return nil
	}
	return &MTLSBackendConfig{VerifyServerCert: m.VerifyServerCert}
}

// CertArg - (11/12/13/16): the canonical TLS-material handle.
// An opaque short certId plus the inline PEM material (cert + key [+ chain]). The
// hostnames are AUTO-DERIVED from the leaf cert SAN-DNS (CN fallback) on upload
// — the operator never supplies them; they are populated on GET round-trip
// only. The handler persists the inline PEM to PROXY_SSL_CERTID_DIR/<certId>/ (0700 dir,
// 0600 key —) and drives the 77-02 C registry (proxy_register_cert /
// proxy_rotate_cert / proxy_delete_cert). certId is purely the upload/rotate/delete
// handle; the SNI selection path stays keyed by hostname.
type CertArg struct {
	// CertId - opaque management handle (<= CERTID_MAX-1 chars). Client-supplied verbatim;
	// when absent on POST the handler mints one. Stable across rotation.
	CertId string `json:"certId"`
	// CertPEM - the leaf (server) certificate in PEM. REQUIRED on POST/PUT.
	CertPEM string `json:"certPem"`
	// KeyPEM - the private key in PEM. REQUIRED on POST/PUT. Persisted 0600.
	KeyPEM string `json:"keyPem"`
	// ChainPEM - optional intermediate-chain PEM appended after the leaf.
	ChainPEM string `json:"chainPem,omitempty"`
	// Usage - what the entry is for: CertUsageServer (default), CertUsageCA or
	// CertUsageClient. Set on POST and fixed for the life of the ID.
	Usage string `json:"usage,omitempty"`
	// Hostnames - SAN-DNS/CN auto-derived hostnames the certId registered into the SNI
	// store. Output-only — populated on GET, ignored on POST/PUT.
	Hostnames []string `json:"hostnames,omitempty"`
}

// KVBlockSizeMax is the largest token block the data-plane hashing pipeline can
// represent in one request. It matches KV_MAX_TOKENS in the pinned eBPF
// contract and bounds every later int conversion and fixed CBOR work buffer.
const KVBlockSizeMax uint32 = 4096

// PDPrefillTimeoutSecMax is the largest per-rule P/D prefill wait bound a rule
// may declare, in seconds. The data plane carries the value in 16 bits; the
// bound itself is a guard against a typo that would park client connections
// for hours.
const PDPrefillTimeoutSecMax uint16 = 3600

// Endpoint Picker (EPP) rule arguments. An EPP is a Gateway API Inference
// Extension endpoint picker that loxilb asks, over Envoy's ext_proc gRPC
// protocol, which backend should serve each request of a fullproxy rule.
const (
	// EppFailureModeFailOpen falls back to the rule's own selection ladder
	// when the EPP cannot answer.
	EppFailureModeFailOpen = "FailOpen"
	// EppFailureModeFailClose answers 503 when the EPP cannot answer. It is
	// the resolved default of an empty eppFailureMode on an EPP rule.
	EppFailureModeFailClose = "FailClose"
	// EppDefaultTimeoutMs is what an omitted or zero eppTimeoutMs resolves
	// to on an EPP rule: the request-phase decision deadline in ms.
	EppDefaultTimeoutMs uint32 = 3000
	// EppTimeoutMsMax bounds eppTimeoutMs (ten minutes); the data plane
	// carries the value in 32 bits, the bound guards against a typo that
	// would park client connections for hours.
	EppTimeoutMsMax uint32 = 600000
	// EppEndpointMaxBytes bounds the UTF-8 length of eppEndpoint.
	EppEndpointMaxBytes = 255
)

// IsValidEppFailureMode reports whether mode is one of the closed set of
// eppFailureMode values; the empty string is accepted (resolved at
// admission).
func IsValidEppFailureMode(mode string) bool {
	switch mode {
	case "", EppFailureModeFailOpen, EppFailureModeFailClose:
		return true
	}
	return false
}

// LbServiceArg - Information related to load-balancer service
type LbServiceArg struct {
	// ServIP - the service ip or vip  of the load-balancer rule
	ServIP string `json:"externalIP"`
	// PrivateIP - the private service ip or vip of the load-balancer rule
	PrivateIP string `json:"privateIP"`
	// ServPort - the min service port of the load-balancer rule
	ServPort uint16 `json:"port"`
	// ServPortMax - the max service port of the load-balancer rule
	ServPortMax uint16 `json:"portMax"`
	// Proto - the service protocol of the load-balancer rule
	Proto string `json:"protocol"`
	// BlockNum - An arbitrary block num to further segregate a service
	BlockNum uint32 `json:"block"`
	// Sel - one of LbSelRr,LbSelHash, or LbSelHash
	Sel EpSelect `json:"sel"`
	// Bgp - export this rule with goBGP
	Bgp bool `json:"bgp"`
	// Monitor - monitor end-points of this rule
	Monitor bool `json:"monitor"`
	// Oper - Attach/Detach if the LB already exists
	Oper LBOp `json:"oper"`
	// Security - Security mode if any
	Security LBSec `json:"lbsec"`
	// Mode - NAT mode
	Mode LBMode `json:"mode"`
	// InactiveTimeout - Forced session reset after inactive timeout
	InactiveTimeout uint32 `json:"inactiveTimeout"`
	// Managed - This rule is managed by external entity e.g k8s
	Managed bool `json:"managed"`
	// ProbeType - Liveness check type for this rule : ping, tcp, udp, sctp, none, http(s)
	ProbeType string `json:"probetype"`
	// ProbePort - Liveness check port number. Only valid for tcp, udp, sctp, http(s)
	ProbePort uint16 `json:"probeport"`
	// ProbeReq - Request string for liveness check
	ProbeReq string `json:"probereq"`
	// ProbeResp - Response string for liveness check
	ProbeResp string `json:"proberesp"`
	// ProbeTimeout - Probe Timeout
	ProbeTimeout uint32 `json:"probeTimeout"`
	// ProbeRetries - Probe Retries
	ProbeRetries int `json:"probeRetries"`
	// Name - Service name
	Name string `json:"name"`
	// PersistTimeout - Persistence timeout in seconds
	PersistTimeout uint32 `json:"persistTimeout"`
	// Snat - Do SNAT
	Snat bool `json:"snat"`
	// HostUrl - Ingress Specific URL path
	HostUrl string `json:"path"`
	// PathPrefix - URL path prefix for L7 routing (P6)
	PathPrefix string `json:"path_prefix,omitempty"`
	// PathMatchMode - Path matching mode: disabled, prefix, exact (P6)
	PathMatchMode string `json:"path_match_mode,omitempty"`
	// NoEndpointStatus - what a rule with no endpoints answers the requests it
	// takes: 503 (NoEndpointStatusUnavailable, the default; 0 on input) or
	// 500 (NoEndpointStatusInternal). Only a rule that may have no endpoints
	// takes 500 (see the rules' zero-endpoint conditions); read back on such
	// a rule as the value in force, absent on any other.
	NoEndpointStatus int `json:"no_endpoint_status,omitempty"`
	// ForwardedFor - every request the rule takes, HTTP/1.1 and HTTP/2, leaves
	// with X-Forwarded-For (the client socket's peer), X-Forwarded-Proto (the
	// client connection's scheme) and X-Forwarded-Host (the request's own
	// host) written by the gateway; what the client sent under those names is
	// removed. A fullproxy tcp rule whose backend_protocol is http1 only.
	ForwardedFor bool `json:"forwarded_for,omitempty"`
	// ProxyProtocolV2 - Enable proxy protocol v2
	ProxyProtocolV2 bool `json:"proxyprotocolv2"`
	// SockMapMode - Directional sockmap acceleration for this FullProxy service.
	// One of "off" (default), "both", "request", "response".
	// "request" offloads only client->backend, "response" only backend->client.
	SockMapMode string `json:"sockMapMode,omitempty"`
	// HalfCloseMode - what this FullProxy service does with a client that
	// half-closes after its request: "hold" keeps it open until its answer
	// is out, "off" cuts it at its FIN. Empty (or "inherit" on input) runs on
	// the process default, which is off.
	HalfCloseMode string `json:"half_close_mode,omitempty"`
	// HalfCloseModePresent is the presence bit for replace semantics.
	HalfCloseModePresent bool `json:"-"`
	// AIDefaultReservation - "on" makes the admission gate reserve a default
	// number of completion tokens for a request that declares no max_tokens;
	// "off" reserves the prompt estimate alone. Empty (or "inherit" on
	// input) runs on LLB_AI_DEFAULT_RESERVATION, else off.
	AIDefaultReservation string `json:"ai_default_reservation,omitempty"`
	// AIDefaultReservationPresent is the presence bit for replace semantics.
	AIDefaultReservationPresent bool `json:"-"`
	// AIDefaultMaxTokens - the default reservation in tokens. 0 leaves
	// LLB_AI_DEFAULT_MAX_TOKENS, else the built-in 512, in force.
	AIDefaultMaxTokens uint32 `json:"ai_default_max_tokens,omitempty"`
	// AIDefaultMaxTokensPresent is the presence bit for replace semantics.
	AIDefaultMaxTokensPresent bool `json:"-"`
	// AIObjectiveStrict - true refuses, with 403 objective_not_allowed, a
	// request that names an objective or a tier it may not use (unknown, not
	// for this service, or a raise it was not granted); false lets it fall
	// to its default objective. Read where the admission gate runs.
	AIObjectiveStrict bool `json:"ai_objective_strict,omitempty"`
	// AIObjectiveStrictPresent is the presence bit for replace semantics.
	AIObjectiveStrictPresent bool `json:"-"`
	// Egress - Egress Rule
	Egress bool `json:"egress"`
	// Id - Stable opaque identifier for the LB rule (Octavia).
	// Client-supplied (e.g. the Octavia driver's loadbalancer UUID) is stored verbatim;
	// when absent a UUIDv4 is minted control-plane side. Persisted to lbconfig.txt so the
	// id->rule index rebuilds on restart. Optional/omitempty for back-compat.
	Id string `json:"id,omitempty"`
	// AdminStateUp - Octavia admin_state_up lifecycle flag. POINTER on purpose for
	// back-compat: Octavia's admin_state_up defaults to true (enabled), so nil/absent (a
	// legacy lbconfig.txt entry or a POST that omits the field) MUST resolve to enabled,
	// never paused. Only an explicit false pauses the rule. nil also makes
	// merge-patch presence detection natural (nil = "not in body"). Dedicated field —
	// NEVER reuse Managed.
	AdminStateUp *bool `json:"adminStateUp,omitempty"`
	// ProjectId - Octavia tenant/project identifier. First-class
	// typed AND indexed field (NOT folded into Annotations) because the
	// GET /config/loadbalancer/all?projectId={id} filter needs an efficient queryable
	// lookup. Opaque tenant string: stored verbatim, persisted to lbconfig.txt, echoed
	// on GET, filtered on /all. NOT a tenant-isolation/authz boundary — a rule with a
	// non-matching projectId is still visible to an unfiltered GET (Octavia RBAC stays
	// driver-side). Optional/omitempty for back-compat. NEVER interpreted at the dataplane.
	ProjectId string `json:"projectId,omitempty"`
	// Annotations - General opaque key/value map that round-trips
	// octaviaProtocol and any future Octavia field verbatim. Store-as-given, return-as-
	// stored; loxilb NEVER interprets it. Persisted to lbconfig.txt. Optional/omitempty
	// for back-compat. Input bounds (key count / value length) applied in AddLbRule
	// validation to prevent unbounded-storage DoS (T-73-DOS).
	Annotations map[string]string `json:"annotations,omitempty"`
	// ConnectionLimit - Octavia listener/pool concurrent-connection ceiling.
	// Per-SERVICE (per-rule) max number of simultaneous connections across ALL the rule's
	// endpoints. 0 (or absent) = unlimited (legacy behavior). Additive omitempty (same discipline
	// as Id/ProjectId), persisted to lbconfig.txt so the limit survives restart. Enforced in the
	// eBPF data plane: when the rule's live concurrent count >= ConnectionLimit the SYN is refused
	// via the sel=-1 -> pm.nf=0 no-EP drop path (no CT created), and a slot frees on teardown
	// (05). This Octavia per-rule ceiling is DISTINCT from the SecurityRate per-SOURCE-IP
	// limiters (P0-5/P0-6/P0-7) — do NOT conflate. NOT per-EP. Bounded to uint32 at ingest.
	ConnectionLimit uint32 `json:"connectionLimit,omitempty"`
	// FcMaxQueueDepth - capacity admission queue of the service's model
	// pool: how many inference requests may wait for a capacity unit
	// instead of being refused. 0 (or omitted) leaves the process default
	// (LLB_FC_MAX_QUEUE_DEPTH) in force; at most 65536. Each waiting
	// request parks a client connection holding about a megabyte of
	// receive buffer, so the depth is a memory bound as much as a queue
	// bound: depth x 1 MiB.
	FcMaxQueueDepth uint32 `json:"fc_max_queue_depth,omitempty"`
	// FcMaxQueueDepthPresent is the presence bit for replace semantics
	// (an explicit zero resets to the process default). Transaction
	// metadata, not persisted configuration.
	FcMaxQueueDepthPresent bool `json:"-"`
	// FcMaxQueueWaitMs - the longest a request may wait in that queue
	// before it is answered 504; required (> 0) when FcMaxQueueDepth > 0.
	FcMaxQueueWaitMs uint32 `json:"fc_max_queue_wait_ms,omitempty"`
	// FcMaxQueueWaitMsPresent is the presence bit for replace semantics.
	FcMaxQueueWaitMsPresent bool `json:"-"`
	// FcMode - the service's capacity admission gate: "off", "observe" or
	// "enforce". Empty (or "inherit" on input) runs on the process default
	// (LLB_FC_MODE); a rule may switch the gate off under an enforcing
	// environment.
	FcMode string `json:"fc_mode,omitempty"`
	// FcModePresent is the presence bit for replace semantics.
	FcModePresent bool `json:"-"`
	// FcMaxOutstanding - the service ceiling on executing inference
	// requests of the rule's pool. 0 (or omitted) leaves the process default
	// (LLB_FC_MAX_OUTSTANDING) in force; at most 100000.
	FcMaxOutstanding uint32 `json:"fc_max_outstanding,omitempty"`
	// FcMaxOutstandingPresent is the presence bit for replace semantics.
	FcMaxOutstandingPresent bool `json:"-"`
	// FcEpMaxInflight - the per-endpoint ceiling for normal (non-P/D)
	// requests. 0 leaves LLB_FC_EP_MAX_INFLIGHT in force; at most 100000.
	FcEpMaxInflight uint32 `json:"fc_ep_max_inflight,omitempty"`
	// FcEpMaxInflightPresent is the presence bit for replace semantics.
	FcEpMaxInflightPresent bool `json:"-"`
	// FcPrefillMaxInflight - the per-endpoint ceiling for prefill legs. 0
	// leaves LLB_FC_PREFILL_MAX_INFLIGHT (or LLB_PD_MAX_INFLIGHT_PER_EP) in
	// force; at most 100000.
	FcPrefillMaxInflight uint32 `json:"fc_prefill_max_inflight,omitempty"`
	// FcPrefillMaxInflightPresent is the presence bit for replace semantics.
	FcPrefillMaxInflightPresent bool `json:"-"`
	// FcDecodeMaxInflight - the per-endpoint ceiling for decode legs. 0
	// leaves LLB_FC_DECODE_MAX_INFLIGHT in force; at most 100000.
	FcDecodeMaxInflight uint32 `json:"fc_decode_max_inflight,omitempty"`
	// FcDecodeMaxInflightPresent is the presence bit for replace semantics.
	FcDecodeMaxInflightPresent bool `json:"-"`
	// FcTelemetryStaleMs - how long an endpoint's scraped queue depth is
	// trusted by the P/D scorers without a refresh. 0 leaves
	// LLB_FC_TELEMETRY_STALE_MS, else 30000, in force; at most 3600000. The
	// scraper stamps whole seconds, so the window is effectively rounded to
	// them.
	FcTelemetryStaleMs uint32 `json:"fc_telemetry_stale_ms,omitempty"`
	// FcTelemetryStaleMsPresent is the presence bit for replace semantics.
	FcTelemetryStaleMsPresent bool `json:"-"`
	// FcAdaptive - "on" lets the service ceiling tighten while the rule's
	// endpoints report backpressure (waiting requests, or a time to first
	// token over FcTtftTargetMs) and recover as they clear; "off" keeps it
	// fixed. Empty (or "inherit" on input) runs on LLB_FC_ADAPTIVE.
	FcAdaptive string `json:"fc_adaptive,omitempty"`
	// FcAdaptivePresent is the presence bit for replace semantics.
	FcAdaptivePresent bool `json:"-"`
	// FcWarmupMs - an endpoint back in service (its breaker closed, or it
	// was added or re-enabled) ramps from a quarter of its ceiling to all of
	// it over this window. 0 leaves LLB_FC_WARMUP_MS (else no ramp) in
	// force; at most 3600000.
	FcWarmupMs uint32 `json:"fc_warmup_ms,omitempty"`
	// FcWarmupMsPresent is the presence bit for replace semantics.
	FcWarmupMsPresent bool `json:"-"`
	// FcTtftTargetMs - an endpoint whose streamed responses take longer than
	// this to their first token is backpressure for the adaptive ceiling. 0
	// leaves LLB_FC_TTFT_TARGET_MS (else TTFT unused) in force; at most
	// 3600000.
	FcTtftTargetMs uint32 `json:"fc_ttft_target_ms,omitempty"`
	// FcTtftTargetMsPresent is the presence bit for replace semantics.
	FcTtftTargetMsPresent bool `json:"-"`
	// FcTenantMaxSharePct - the most of the service ceiling, and of the
	// queue depth, one tenant (the credential-resolved tenant; requests
	// without one are one tenant) may hold, in percent. A tenant at its
	// share waits for one of its own units, or is refused with 429
	// admission_tenant_share, while other tenants still admit. 0 leaves
	// LLB_FC_TENANT_MAX_SHARE_PCT (else no share) in force; 100 is no share.
	FcTenantMaxSharePct uint32 `json:"fc_tenant_max_share_pct,omitempty"`
	// FcTenantMaxSharePctPresent is the presence bit for replace semantics.
	FcTenantMaxSharePctPresent bool `json:"-"`
	// FcExposeHeaders - "on" puts the admission headers (inflight, queued,
	// limit) on every admitted inference response; "off" leaves responses
	// as the backend sent them. Empty (or "inherit" on input) runs on
	// LLB_FC_EXPOSE_HEADERS. Refused with a sockMapMode that accelerates the
	// response direction.
	FcExposeHeaders string `json:"fc_expose_headers,omitempty"`
	// FcExposeHeadersPresent is the presence bit for replace semantics.
	FcExposeHeadersPresent bool `json:"-"`
	// FcWakePolicy - which waiting priority band a freed unit wakes:
	// "strict" (the highest band with a runnable waiter) or "weighted"
	// (FcBandWeights shares of the wake-ups). Empty (or "inherit" on input)
	// runs on LLB_FC_WAKE_POLICY, else strict.
	FcWakePolicy string `json:"fc_wake_policy,omitempty"`
	// FcWakePolicyPresent is the presence bit for replace semantics.
	FcWakePolicyPresent bool `json:"-"`
	// FcBandWeights - the weighted wake's weights, "c:s:b" (critical,
	// standard, sheddable), each 1..62, at most 64 together. Empty or
	// "0:0:0" is none; a zero beside non-zero weights is refused.
	FcBandWeights string `json:"fc_band_weights,omitempty"`
	// FcBandWeightsPresent is the presence bit for replace semantics.
	FcBandWeightsPresent bool `json:"-"`
	// FcBandMinSharePct - each band's floor, "c:s:b", in percent of the
	// service ceiling in force, at most 100 together. A floor is a guarantee
	// under contention, not a reservation: it binds only while that band has
	// a waiter. Empty or "0:0:0" is no floor.
	FcBandMinSharePct string `json:"fc_band_min_share_pct,omitempty"`
	// FcBandMinSharePctPresent is the presence bit for replace semantics.
	FcBandMinSharePctPresent bool `json:"-"`
	// FcCriticalReservePct - the only true reservation: the percent of the
	// ceiling in force that no other band may take, even when critical is
	// idle. With the standard and sheddable floors, at most 100. 0 is none.
	FcCriticalReservePct uint32 `json:"fc_critical_reserve_pct,omitempty"`
	// FcCriticalReservePctPresent is the presence bit for replace semantics.
	FcCriticalReservePctPresent bool `json:"-"`
	// FcBandWaitMs - each band's wait window, "c:s:b", in milliseconds,
	// each at most 3600000; 0 is FcMaxQueueWaitMs.
	FcBandWaitMs string `json:"fc_band_wait_ms,omitempty"`
	// FcBandWaitMsPresent is the presence bit for replace semantics.
	FcBandWaitMsPresent bool `json:"-"`
	// FcBandQueuePct - the most of the queue depth each band may hold,
	// "c:s:b", in percent; 0 is the shared depth.
	FcBandQueuePct string `json:"fc_band_queue_pct,omitempty"`
	// FcBandQueuePctPresent is the presence bit for replace semantics.
	FcBandQueuePctPresent bool `json:"-"`
	// FcShedQueue - "on" lets a sheddable request at the ceiling wait in
	// its band instead of 429 admission_shed. Empty (or "inherit" on input)
	// runs on LLB_FC_SHED_QUEUE, else off.
	FcShedQueue string `json:"fc_shed_queue,omitempty"`
	// FcShedQueuePresent is the presence bit for replace semantics.
	FcShedQueuePresent bool `json:"-"`
	// FcTenantWake - the order inside one band: "fifo" (the oldest
	// runnable entry) or "rr" (rotate across tenants). Empty (or "inherit"
	// on input) runs on LLB_FC_TENANT_WAKE, else fifo.
	FcTenantWake string `json:"fc_tenant_wake,omitempty"`
	// FcTenantWakePresent is the presence bit for replace semantics.
	FcTenantWakePresent bool `json:"-"`
	// FcLlmdHeaders - "on" adds x-llm-d-request-dropped-reason to refusals
	// and lets x-llm-d-inference-ttl shorten a request's wait. Empty (or
	// "inherit" on input) runs on LLB_FC_LLMD_HEADERS, else off.
	FcLlmdHeaders string `json:"fc_llmd_headers,omitempty"`
	// FcLlmdHeadersPresent is the presence bit for replace semantics.
	FcLlmdHeadersPresent bool `json:"-"`
	// FcEffective - the capacity gate's resolved state on the rule's pool,
	// read from the data plane for GET only. Never persisted, never read
	// on input.
	FcEffective *FcEffectiveArg `json:"-"`
	// HalfCloseEffective - the half-close mode in force for new holds and
	// where it came from, for a FullProxy service: GET only. Never
	// persisted, never read on input.
	HalfCloseEffective *HalfCloseEffectiveArg `json:"-"`
	// BackendTLSEffective - what the data plane has installed for the
	// backend TLS leg of the rule's listener. A read model filled on GET,
	// never stored and never replayed into a POST.
	BackendTLSEffective *BackendTLSEffectiveArg `json:"-"`
	// FrontendTLSEffective - what the data plane has installed for the
	// client side of the rule's listener. A read model filled on GET, never
	// stored and never replayed into a POST.
	FrontendTLSEffective *FrontendTLSEffectiveArg `json:"-"`
	// MustExist - Octavia PATCH must-exist semantics. When true, AddLbRule
	// refuses to CREATE an absent rule and returns the RuleNotExistsErr sentinel so the
	// PATCH handler can map it to 404. POST callers leave this false (default), preserving
	// the forgiving create-or-update upsert behavior. In-memory only (json:"-"): it is a
	// per-request control flag, never persisted to lbconfig.txt.
	MustExist bool `json:"-"`
	// ActiveConns - Octavia live concurrent-connection count for the rule,
	// surfaced from the control-plane ruleEnt.activeConns on the GET read path so the stats
	// endpoint reports the SAME selector-agnostic live count the connectionLimit gate enforces
	// (NOT the LC-only active_sess[]). Transient (json:"-"): recomputed each RulesSync from the
	// CT walk, in-memory only, reset to zero on restart. Populated by GetNatLbRule.
	ActiveConns uint64 `json:"-"`
	// TotalConns - Octavia monotonic cumulative connection count (++ on
	// first-seen CT for the rule, never decremented). The only genuinely new counter. Transient
	// (json:"-"): in-memory only, reset to zero on restart (mirrors LastUpdated). Populated by
	// GetNatLbRule from ruleEnt.totalConns.
	TotalConns uint64 `json:"-"`
	// BytesIn - Octavia (a) real per-direction byte total for the forward
	// CT_DIR_IN (client->VIP request) entries of the rule. Transient (json:"-"): recomputed each
	// RulesSync from the CT walk, in-memory, reset on restart. NOT a 50/50 heuristic and NOT the
	// direction-collapsed nat_stats_map. Populated by GetNatLbRule from ruleEnt.bytesIn.
	BytesIn uint64 `json:"-"`
	// BytesOut - Octavia (a) real per-direction byte total for the reverse
	// CT_DIR_OUT (VIP->client response) entries of the rule. Transient (json:"-"): in-memory,
	// reset on restart. Populated by GetNatLbRule from ruleEnt.bytesOut.
	BytesOut uint64 `json:"-"`
	// LastUpdated - Octavia in-memory monotonic last-mutation timestamp,
	// surfaced from the control-plane ruleEnt.lastUpdated on the GET read path so the
	// status endpoint reflects the ACTUAL last mutation (not the request time). Transient
	// and json:"-": it is NEVER serialized to lbconfig.txt (keeps lastUpdated in
	// memory only, reset-to-now on restart). Populated by GetNatLbRule from data.lastUpdated.
	LastUpdated time.Time `json:"-"`
	// TraceType - Tracing catalog name for deep inspection (e.g., "v1", "anthropic", "default")
	// Optional: If not specified, no deep inspection.
	TraceType string `json:"trace_type,omitempty"`
	// BackendProtocol - Backend protocol capability for ALPN negotiation
	// "http1" = HTTP/1.1 only (default), "http2" = HTTP/2 only, "both" = supports both
	// Optional: Defaults to "http1" for backward compatibility
	BackendProtocol string `json:"backend_protocol,omitempty"`
	// SessionHeaderName - Custom session header for persist mode (sel=3)
	// e.g., "mcp-session-id", "x-session-token", "authorization"
	// If empty and sel=3, falls back to IP-based persistence
	SessionHeaderName string `json:"session_header_name,omitempty"`
	// MCPProtocolVersion opts this rule into stateless MCP validation and per-request selection.
	// Empty preserves legacy transport. Immutable after create; omission preserves on replace.
	MCPProtocolVersion        MCPVersion `json:"mcp_protocol_version,omitempty"`
	MCPProtocolVersionPresent bool       `json:"-"`
	// ModelName - LB endpoint pool selection key for AI model routing
	// e.g. "llama-70b", "mistral-7b"; empty = wildcard pool (backward compatible)
	ModelName string `json:"model_name,omitempty"`
	// SSEMode - Enable SSE (Server-Sent Events) streaming mode for this rule.
	// When enabled, idle-timeout is suppressed while a streaming LLM response is active.
	SSEMode bool `json:"sse_mode,omitempty"`
	// ApiKeyAuth - data-plane X-Api-Key enforcement policy for this service.
	// "disabled" (default) admits without a key; "required" enforces.
	// Independent of the management-plane authentication mode, and independent
	// of sse_mode and pd_disagg_mode: an unset value resolves to "disabled" on
	// every rule, with no reference to how the service streams.
	ApiKeyAuth string `json:"api_key_auth,omitempty"`
	// JwtAuthProfile - name of the JWT auth profile deciding the Bearer arm.
	// Required by (and only valid with) the "jwt" and "apikey-or-jwt" modes.
	JwtAuthProfile string `json:"jwt_auth_profile,omitempty"`
	// MaxStreamDurationSec - Absolute wall-clock cap for SSE streams in seconds.
	// 0 = use system hard cap (PROXY_SSE_HARD_CAP_SEC = 86400s / 24h).
	MaxStreamDurationSec uint32 `json:"max_stream_duration_sec,omitempty"`
	// BackendKeepaliveIntervalSec - Sets SO_KEEPALIVE + TCP_KEEPIDLE on backend socket.
	// Keeps TCP CT entries alive through cloud NAT. 0 = disabled.
	BackendKeepaliveIntervalSec uint32 `json:"backend_keepalive_interval_sec,omitempty"`
	// PDDisaggMode - Enable prefill/decode disaggregation for vLLM P/D serving
	// Requires mode=FullProxy(4) and backend_protocol=http1. Endpoints must have ep_role set.
	PDDisaggMode bool `json:"pd_disagg_mode,omitempty"`
	// PDCacheAwareMode - Enable Tier-1 P/D radix-trie prefix affinity.
	// Requires PDDisaggMode=true. Tier-0 session stickiness is independent of this flag.
	PDCacheAwareMode bool `json:"pd_cache_aware_mode,omitempty"`
	// PDSessionTTLSec - Tier-0 P/D sliding idle TTL in seconds; omitted/0 uses 300s.
	// Positive values override the default. Independent of PDCacheAwareMode and engine KV lifetime.
	PDSessionTTLSec uint32 `json:"pd_session_ttl_sec,omitempty"`
	// PDPrefillTimeoutSec - longest wait for the prefill stage of a P/D request
	// in seconds before the gateway answers 504 pd_prefill_timeout; omitted/0
	// uses the process default (30s or LLB_PD_PREFILL_TIMEOUT_SEC). Only
	// meaningful with PDDisaggMode=true; rejected on any other rule shape.
	PDPrefillTimeoutSec uint16 `json:"pd_prefill_timeout_sec,omitempty"`
	// PDCacheThreshold - Cache match threshold (0-100, default 20)
	PDCacheThreshold uint8 `json:"pd_cache_threshold,omitempty"`
	// PDCacheThresholdPresent records request presence without changing the
	// stored/public JSON shape. It lets an explicit zero reset a live rule to
	// the system default while an omitted field preserves the declaration.
	PDCacheThresholdPresent bool `json:"-"`
	// PDBalanceAbsThreshold - Load imbalance threshold (default 3)
	PDBalanceAbsThreshold uint8 `json:"pd_balance_abs_threshold,omitempty"`
	// PDBalanceAbsThresholdPresent is the presence bit for replace semantics.
	// It is transaction metadata, not persisted configuration.
	PDBalanceAbsThresholdPresent bool `json:"-"`
	// PrefixAffinityMode - non-P/D prefix affinity: "off" or "radix"; ""
	// (omitted) means off on create and keeps the stored mode on a replace.
	PrefixAffinityMode string `json:"prefix_affinity_mode,omitempty"`
	// PrefixAffinityMatchPct - share of the prefix that must match before
	// radix replaces the selector's choice (0-100, 0 = default 20)
	PrefixAffinityMatchPct uint8 `json:"prefix_affinity_match_pct,omitempty"`
	// PrefixAffinityMatchPctPresent is the presence bit for replace semantics.
	// It is transaction metadata, not persisted configuration.
	PrefixAffinityMatchPctPresent bool `json:"-"`
	// PrefixAffinityBalanceAbs - in-flight bound over the least-loaded
	// eligible endpoint above which radix keeps the selector's choice
	// (0 = default 3)
	PrefixAffinityBalanceAbs uint8 `json:"prefix_affinity_balance_abs,omitempty"`
	// PrefixAffinityBalanceAbsPresent is the presence bit for replace semantics.
	// It is transaction metadata, not persisted configuration.
	PrefixAffinityBalanceAbsPresent bool `json:"-"`
	// CbEnable - Enable the per-endpoint circuit breaker for full-proxy rules.
	// After 5 consecutive backend connect failures an endpoint is skipped by all
	// selection paths until a 30s open-timeout expires and a half-open probe
	// succeeds. Complements (does not replace) the liveness prober: the breaker
	// reacts within one failed request, the prober within one probe interval.
	// This value arrives RESOLVED from the API layer (an omitted cb_enable on
	// a pd_disagg_mode rule resolves to true there); everything below the
	// handler treats it as an ordinary boolean with no default of its own.
	CbEnable bool `json:"cb_enable,omitempty"`

	// KV-Cache Exact Routing configuration
	// KvExactMode - KV-cache exact routing mode: 0=off, 1=zmq
	KvExactMode uint8 `json:"kvExactMode,omitempty"`
	// KvBlockSize - Token block size for KV hash computation (default 16).
	// Values above KVBlockSizeMax cannot fit the data-plane token/CBOR work
	// buffers and are rejected before this uint32 representation is populated.
	KvBlockSize uint32 `json:"kvBlockSize,omitempty"`
	// KvHashAlgo - Hash algorithm for KV block matching: "sha256_cbor" or "xxhash_cbor"
	KvHashAlgo string `json:"kvHashAlgo,omitempty"`
	// KvZmqPort - ZMQ PUB socket port on vLLM prefill endpoints (default 5557)
	KvZmqPort uint16 `json:"kvZmqPort,omitempty"`
	// KvWarmupSec - Seconds to wait after ZMQ connect before activating Tier 1.5 (default 30)
	KvWarmupSec uint32 `json:"kvWarmupSec,omitempty"`
	// KvEngineType - KV-event engine behind this rule: "vllm" (default, ""≡"vllm") or "sglang".
	// One framework per VIP; immutable after create (delete+recreate to change).
	// Drives the hash-algo default: sglang ⇒ sha256_sglang when KvHashAlgo is unset.
	KvEngineType string `json:"kvEngineType,omitempty"`
	// PDBootstrapPort - SGLang disaggregation bootstrap port on every prefill EP
	// (0 ⇒ SGLang's default 8998). Only meaningful with PDDisaggMode=true and
	// KvEngineType="sglang"; rejected on any other rule shape.
	PDBootstrapPort uint16 `json:"pdBootstrapPort,omitempty"`
	// KvDpRankCount - SGLang data-parallel rank count (18, 0 ⇒ default 1).
	// Rank N publishes KV events at KvZmqPort+N; all ranks union into one per-EP inventory.
	KvDpRankCount uint16 `json:"kvDpRankCount,omitempty"`
	// KvExactApiMode - request API surfaces this KV-exact rule serves:
	// "completions", "chat" or "both". Absent ("") on a profile-less rule
	// keeps the legacy behavior (both surfaces, unattested); with a bound
	// model profile the effective surface set defaults to the profile's
	// declared supportedApis and an explicit value must be a subset of them.
	// Declaring a chat surface requires a validated chat renderer for the
	// rule's model — an unsupported chat declaration is refused at create
	// time, never degraded into a silent runtime fallback.
	// Immutable on a live rule (delete+recreate to change).
	KvExactApiMode string `json:"kvExactApiMode,omitempty"`
	// KvModelProfile - ID of the ModelPromptProfile this rule binds to.
	// Naming a profile makes the rule STRICT: the profile must be published,
	// its alias policy must admit the rule's model_name, its tokenizer
	// artifacts must load and digest-match, and a composed KV-exact binding
	// (profile@generation + engine-contract@generation) is allocated at
	// create time. Empty = legacy profile-less rule (no binding, documented
	// migration behavior). Immutable on a live rule (delete+recreate).
	KvModelProfile string `json:"kvModelProfile,omitempty"`

	// Endpoint Picker (EPP) client configuration — Gateway API Inference
	// Extension ext_proc. Zero values on every field keep the rule, the
	// stored JSON and the data-plane push byte-identical to a rule that
	// never heard of the EPP (default-OFF additive chain).
	// EppEndpoint - gRPC host:port of the EPP; "" = EPP off.
	EppEndpoint string `json:"eppEndpoint,omitempty"`
	// EppFailureMode - "FailOpen" or "FailClose" ("" resolves to FailClose at
	// admission when EppEndpoint is set).
	EppFailureMode string `json:"eppFailureMode,omitempty"`
	// EppTimeoutMs - request-phase decision deadline in ms (0 resolves to
	// EppDefaultTimeoutMs at admission when EppEndpoint is set).
	EppTimeoutMs uint32 `json:"eppTimeoutMs,omitempty"`
	// EppPlaintext - true connects to the EPP without TLS.
	EppPlaintext bool `json:"eppPlaintext,omitempty"`
	// EppState - read-only, GET only: the gateway's connection to the EPP
	// ("up", "connecting", "down", "unknown"); ignored on create.
	EppState string `json:"eppState,omitempty"`
	// EppStateSince - read-only, GET only: RFC3339 time EppState last changed.
	EppStateSince string `json:"eppStateSince,omitempty"`
	// EppLastError - read-only, GET only: last error on this connection, from a
	// request or a liveness check ("probe: ..."); cleared when EppState turns up.
	EppLastError string `json:"eppLastError,omitempty"`
	// RestoreReplay - set by the snapshot engine when this rule add is a
	// restore replay rather than a fresh POST. A replayed strict rule must
	// NOT allocate a new KV-exact binding generation: the snapshot's
	// kvexactbinding domain applies right after the loadbalancer domain and
	// carries the authoritative binding (including the allocation high-water
	// mark that prevents generation reuse). In-memory only (json:"-").
	RestoreReplay bool `json:"-"`
	// BootReplay - set when this rule add replays the saved lbconfig.txt at
	// start. Like a restore, the saved configuration is kept whole: a rule
	// the data plane cannot install yet stays and is retried, and a rule
	// that disagrees with its listener is admitted and logged. In-memory
	// only (json:"-").
	BootReplay bool `json:"-"`

	// CHWBL/WRR_HASH configuration. Presence bits are wire-only metadata used to
	// distinguish replace omission from an explicit reset to the public default.
	CHWBLPresenceTracked bool `json:"-"`
	// CHWBLPrefixHashLevel - maximum hash-input level: 1=L1, 2=L1+L2, 3=L1+L2+L3
	CHWBLPrefixHashLevel        int  `json:"chwbl_prefix_hash_level,omitempty"`
	CHWBLPrefixHashLevelPresent bool `json:"-"`
	// CHWBLPrefixHashFlags - Optional field inclusion bitfield (0=auto-detect)
	CHWBLPrefixHashFlags        int  `json:"chwbl_prefix_hash_flags,omitempty"`
	CHWBLPrefixHashFlagsPresent bool `json:"-"`
	// CHWBLMeanLoadFactor - Max load factor percentage (100-300, default 175)
	CHWBLMeanLoadFactor        int  `json:"chwbl_mean_load_factor,omitempty"`
	CHWBLMeanLoadFactorPresent bool `json:"-"`
	// CHWBLReplication - CHWBL vnodes/endpoint or WRR_HASH total vnode budget (default 256)
	CHWBLReplication        int  `json:"chwbl_replication,omitempty"`
	CHWBLReplicationPresent bool `json:"-"`
	// CHWBLEnableCacheSalt - Require a non-empty request cache_salt hash input.
	// This is not authentication and does not establish tenant isolation.
	CHWBLEnableCacheSalt        bool `json:"chwbl_enable_cache_salt,omitempty"`
	CHWBLEnableCacheSaltPresent bool `json:"-"`

	// MTLSFrontend - Frontend mTLS configuration (optional)
	// Enables client certificate verification
	// Only valid with Security=LBServHTTPS or LBServE2EHTTPS and Mode=LBModeFullProxy
	MTLSFrontend *MTLSFrontendConfig `json:"mtls_frontend,omitempty"`

	// MTLSBackend - Backend mTLS configuration (optional)
	// Enables backend server cert verification and/or client cert presentation
	// Only valid with Security=LBServE2EHTTPS and Mode=LBModeFullProxy
	MTLSBackend *MTLSBackendConfig `json:"mtls_backend,omitempty"`

	// per-listener member timeouts in MILLISECONDS (Octavia native unit).
	// All additive + optional (omitempty) — 0/absent ⇒ preserve today's hardcoded behaviour:
	// connect default 500ms (NOT Octavia's 5000ms —). Enforced only on the L7_Proxy peer
	// (has_l7_policy==1) in the sockproxy data plane (Plans 06/07); plumbed via proxy_arg.
	// TimeoutMemberConnect - backend connect-poll deadline (ms); 0 ⇒ 500
	TimeoutMemberConnect uint32 `json:"timeoutMemberConnect,omitempty"`
	// TimeoutMemberData - member-side relay idle timeout (ms); 0 ⇒ existing client-idle value
	TimeoutMemberData uint32 `json:"timeoutMemberData,omitempty"`
	// TimeoutTcpInspect - header-accumulation deadline (ms). NO Gateway-API equivalent —
	// Octavia-only; a future Gateway controller MUST hard-error, never silent-drop.
	TimeoutTcpInspect uint32 `json:"timeoutTcpInspect,omitempty"`
	// VipQosPolicyId - : references an EXISTING loxilb policy ident (pre-created
	// by the external Octavia driver via /config/policy). On LB-create, when non-empty, loxilb
	// ASSOCIATES that policy to the VIP rule reusing policer association
	// (GetLBRuleMarkByKey / PolAttachLbRule). loxilb adds only the reference field — the driver
	// owns the Neutron-QoS→loxilb-policy translation (separate-repos boundary). Additive +
	// optional (omitempty): empty/absent ⇒ rule unchanged, round-trips byte-identical
	// An UNRESOLVABLE ident surfaces an error (no silent-drop).
	VipQosPolicyId string `json:"vip_qos_policy_id,omitempty"`

	// ----------------------------------------------------------------------------
	// TLS-hardening additive fields. All optional + omitempty,
	// default-off: empty/nil/0 ⇒ today's behaviour, round-trips byte-identical when unset
	//. Threaded to the proxy_arg scalars 77-02 added via the CGO export in
	// dpebpf_linux.go (enforced only on the L7_Proxy peer; the AI peer is unchanged).
	// ----------------------------------------------------------------------------

	// AlpnProtocols - : Octavia alpn_protocols list. Mapped to the EXISTING
	// backend_protocol_cap enum: [h2,http/1.1]⇒2, [h2]⇒1, [http/1.1]⇒0. Empty ⇒ today's
	// BackendProtocol-driven value (no override). Advertised on listener + pool.
	AlpnProtocols []string `json:"alpn_protocols,omitempty"`
	// TlsCiphers - : OpenSSL cipher string, passed to BOTH SSL_CTX_set_cipher_list
	// (TLS1.2) and SSL_CTX_set_ciphersuites (TLS1.3). Empty ⇒ today's hardcoded ciphers.
	TlsCiphers string `json:"tls_ciphers,omitempty"`
	// TlsVersions - : Octavia tls_versions list (e.g. ["TLSv1.2","TLSv1.3"]).
	// Collapsed to a min..max range driving tls_version_min/max. Empty ⇒ today's TLS1.2..1.3.
	TlsVersions []string `json:"tls_versions,omitempty"`
	// HstsMaxAge - : Strict-Transport-Security max-age. 0 ⇒ no HSTS injection.
	HstsMaxAge uint32 `json:"hsts_max_age,omitempty"`
	// HstsIncludeSubdomains - : append "; includeSubDomains" when true.
	HstsIncludeSubdomains bool `json:"hsts_include_subdomains,omitempty"`
	// HstsPreload - : append "; preload" when true.
	HstsPreload bool `json:"hsts_preload,omitempty"`
	// BackendCaCertId - (16): certId of the backend re-encryption CA bundle
	// (resolved to managed-dir ca.crt at backend SSL_CTX build). Empty ⇒ system default.
	BackendCaCertId string `json:"backend_ca_cert_id,omitempty"`
	// BackendClientCertId - (16): certId of loxilb's backend client cert+key.
	// Empty ⇒ no backend client cert (today's behaviour).
	BackendClientCertId string `json:"backend_client_cert_id,omitempty"`
	// BackendTLSServerName - name sent as SNI to the endpoints and, when the
	// endpoint's certificate is verified, expected among its DNS names.
	// Empty ⇒ no SNI, and a verified endpoint must carry its own address.
	BackendTLSServerName string `json:"backend_tls_server_name,omitempty"`
}

// LbEndPointArg - Information related to load-balancer end-point
type LbEndPointArg struct {
	// EpIP - endpoint IP address
	EpIP string `json:"endpointIP"`
	// EpPort - endpoint Port
	EpPort uint16 `json:"targetPort"`
	// Weight - weight associated with end-point
	// Only valid for weighted round-robin selection
	Weight uint8 `json:"weight"`
	// EpRole - P/D endpoint role: 0=normal (default), 1=prefill, 2=decode
	EpRole int `json:"ep_role,omitempty"`
	// NixlPort - NIXL side-channel port for KV cache transfer; 0=use targetPort
	NixlPort uint16 `json:"nixl_port,omitempty"`
	// Backup - Octavia standby member flag. A backup endpoint carries
	// traffic ONLY when all primary endpoints are effectively unavailable, and auto-
	// deactivates the instant any primary recovers. Additive omitempty: absent ⇒
	// backup=false ⇒ a primary (today's behavior, no standby tier). wires the
	// dataplane selection semantics; declared here so the struct is complete.
	Backup bool `json:"backup,omitempty"`
	// SubnetId - Octavia member subnet identifier. Additive omitempty
	// round-trip field: stored verbatim, returned as stored, NOT interpreted (no routing
	// effect this phase). Optional for back-compat.
	SubnetId string `json:"subnetId,omitempty"`
	// MonitorAddress - Octavia per-member health-probe address. When
	// set, the health probe targets this address (with the existing probePort/monitorPort)
	// instead of the traffic IP; when absent, probe falls back to the traffic IP. Additive
	// omitempty. wires the prober override; declared here so the struct is complete.
	MonitorAddress string `json:"monitorAddress,omitempty"`
	// State - current state of the end-point
	State string `json:"state"`
	// Counters -  traffic counters of the end-point
	Counters string `json:"counters"`
}

// ============================================================================
// L7 content-routing policy.
//
// A dedicated L7_POLICY resource (policy + ordered child rules) attached to an
// existing L4 load-balancer by its stable opaque id. The model
// types below mirror the swagger L7Policy/L7Rule/L7Condition/L7Action shape and
// are the translation-neutral SUPERSET of OpenStack Octavia l7policy/l7rule AND
// the Kubernetes Gateway API HTTPRoute. They are additive omitempty; the L7 API
// is unreleased so there is NO backward-compat debt to carry.
//
// The handler validates these server-side (Octavia per-type rules), translates
// them to the L7RouteArg IR carried across the CGO boundary to the running
// sockproxy via a SEPARATE proxy_attach_l7_policy call (NEVER inline on the
// 4096-byte proxy_arg —).
// ============================================================================

// L7ConditionArg - one predicate, AND-combined within a match set.
type L7ConditionArg struct {
	// Field - one of HOST/PATH/HEADER/COOKIE/FILE_TYPE/METHOD/QUERY. The SSL_*
	// field range is reserved rejected here.
	Field string `json:"field,omitempty"`
	// Op - one of EQUAL_TO/STARTS_WITH/SEGMENT_PREFIX/ENDS_WITH/CONTAINS/REGEX.
	Op string `json:"op,omitempty"`
	// Key - header/cookie/query NAME; required for HEADER/COOKIE/QUERY.
	Key string `json:"key,omitempty"`
	// Value - operand the request field is compared against.
	Value string `json:"value,omitempty"`
	// Invert - negate this condition's result (Octavia-only; HARD ERROR on Gateway export).
	Invert bool `json:"invert,omitempty"`
}

// L7MatchSetArg - a set of AND-combined conditions (OR across sets at the route).
type L7MatchSetArg struct {
	Conditions []L7ConditionArg `json:"conditions,omitempty"`
}

// L7BackendRefArg - a weighted FORWARD backend (Gateway weighted backendRefs).
type L7BackendRefArg struct {
	Ep     uint32 `json:"ep,omitempty"`
	Weight int    `json:"weight,omitempty"`
}

// L7ForwardArg - FORWARD action target (re-enters the existing intra-pool EP-select).
type L7ForwardArg struct {
	PoolId      uint32            `json:"poolId,omitempty"`
	BackendRefs []L7BackendRefArg `json:"backendRefs,omitempty"`
}

// L7RedirectArg - REDIRECT action target. StatusCode restricted to {301,302,303,307,308} (default 302).
type L7RedirectArg struct {
	Scheme     string `json:"scheme,omitempty"`
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	PathOp     string `json:"pathOp,omitempty"`
	Value      string `json:"value,omitempty"`
	StatusCode int    `json:"statusCode,omitempty"`
}

// L7RejectArg - REJECT action target. StatusCode defaults to 403.
type L7RejectArg struct {
	StatusCode int `json:"statusCode,omitempty"`
}

// L7ActionArg - the single tagged-union action for a route.
type L7ActionArg struct {
	// Kind - FORWARD/REDIRECT/REJECT. REJECT is a HARD ERROR on Gateway export.
	Kind     string         `json:"kind,omitempty"`
	Forward  *L7ForwardArg  `json:"forward,omitempty"`
	Redirect *L7RedirectArg `json:"redirect,omitempty"`
	Reject   *L7RejectArg   `json:"reject,omitempty"`
}

// L7HeaderFilterArg - one request-header insertion op. A tagged
// op {SET|ADD|REMOVE} + name(+value) — a faithful superset of BOTH Octavia insert_headers
// (SET/ADD) AND Gateway API RequestHeaderModifier (set/add/remove). Additive/optional.
// Maps to the C l7_hdr_filter_t on l7_route_t; the data-plane engine is Plans 06/07.
type L7HeaderFilterArg struct {
	// Op - one of SET/ADD/REMOVE.
	Op string `json:"op,omitempty"`
	// Name - header name (required).
	Name string `json:"name,omitempty"`
	// Value - header value (ignored for REMOVE).
	Value string `json:"value,omitempty"`
}

// L7RuleArg - one ordered L7 route: explicit position + OR-of-AND match sets + one action.
type L7RuleArg struct {
	// Position - explicit precedence; routes evaluated ascending, FIRST-MATCH-WINS.
	Position int `json:"position,omitempty"`
	// MatchSets - OR across sets; AND within a set.
	MatchSets []L7MatchSetArg `json:"matchSets,omitempty"`
	// Action - the tagged-union action.
	Action L7ActionArg `json:"action,omitempty"`
	// InsertHeaders - bounded SET/ADD/REMOVE request-header filter list.
	// Additive/optional — empty ⇒ no header insertion. Bounded at ingest (Plans 06/07) to the
	// C-side L7_MAX_HDR_FILTERS (DoS bound).
	InsertHeaders []L7HeaderFilterArg `json:"insertHeaders,omitempty"`
	// SessionPersistence - session-persistence mode for this route.
	// "HTTP_COOKIE" enables LB-generated Set-Cookie + read-back affinity; empty ⇒ off. Mutually
	// exclusive with APP_COOKIE/SOURCE_IP per pool (Octavia semantics). Maps to cookie_persist.
	SessionPersistence string `json:"sessionPersistence,omitempty"`
}

// L7PolicyArg - a dedicated L7_POLICY resource attached to an L4 LB by its stable
// opaque id. CRUD'd independently of the LB.
type L7PolicyArg struct {
	// Id - stable opaque identifier for this policy (minted control-plane side if absent).
	Id string `json:"id,omitempty"`
	// Name - human-readable policy name.
	Name string `json:"name,omitempty"`
	// LbId - the stable opaque id of the L4 load-balancer this policy attaches to.
	LbId string `json:"lbId,omitempty"`
	// Rules - the ordered L7 routes (FIRST-MATCH-WINS by ascending position).
	Rules []L7RuleArg `json:"rules,omitempty"`
	// TrustedProxies - the address ranges, as "A.B.C.D" or "A.B.C.D/N", that
	// this listener's own upstreams occupy. A request arriving from one of them
	// may be attributed to the address that upstream recorded in its forwarding
	// chain rather than to the socket peer, and the chain is extended rather
	// than replaced. Empty means nothing is trusted, which is how a listener at
	// the edge of a network behaves and is the default.
	//
	// These ride the policy because the data plane rewrites headers only for a
	// listener that carries one: ranges left on a listener with no policy would
	// be recorded trust that nothing acts on. Detaching the policy drops them;
	// attaching one leaves them alone.
	TrustedProxies []string `json:"trustedProxies,omitempty"`
	// RestoreReplay - set by the snapshot engine when this attach is a restore
	// replay rather than a fresh POST. A replay must not be refused for a
	// conflict the snapshot already contains: the loadbalancer domain applies
	// before this one, so a rule that was accelerated when the snapshot was
	// taken is already back by the time its policy arrives, and refusing here
	// would abort the whole restore. In-memory only (json:"-"), and deliberately
	// not carried into the registry copy, so it can never reach a GET or a
	// captured document.
	RestoreReplay bool `json:"-"`
}

// JWTAuthProfileMod - named issuer configuration for data-plane bearer
// (JWT) admission. LB rules reference a profile by Name; several rules may
// share one profile and several profiles (realms/issuers) can be active at
// once. Claim extraction is configured dot-paths because the identity
// provider owns the claim schema; defaults are Keycloak-shaped. Zero-valued
// numeric fields select the documented defaults. Holds public key sources
// only -- no secret material.
type JWTAuthProfileMod struct {
	// Name - profile identity referenced by LB rules
	Name string `json:"name"`
	// Issuer - exact iss match; http(s) URL, also the OIDC discovery base
	Issuer string `json:"issuer"`
	// JWKSURL - overrides OIDC discovery when set
	JWKSURL string `json:"jwks_url,omitempty"`
	// Audiences - accept-list against aud/azp; empty skips the check
	Audiences []string `json:"audiences,omitempty"`
	// Algs - signature-algorithm accept-list (default RS256+ES256)
	Algs []string `json:"algs,omitempty"`
	// LeewaySec - clock-skew allowance for exp/nbf/iat (default 30)
	LeewaySec int `json:"leeway_sec,omitempty"`
	// RefreshSec - periodic JWKS refresh interval (default 3600)
	RefreshSec int `json:"refresh_sec,omitempty"`
	// TenantClaim - dot-path to the tenant claim (default tenant_id)
	TenantClaim string `json:"tenant_claim,omitempty"`
	// UserClaim - dot-path to the user claim (default sub)
	UserClaim string `json:"user_claim,omitempty"`
	// ModelsClaim - dot-path to an allowed-models array (unset: use roles)
	ModelsClaim string `json:"models_claim,omitempty"`
	// RolesClaim - dot-path to the roles array (default realm_access.roles)
	RolesClaim string `json:"roles_claim,omitempty"`
	// ModelRolePrefix - prefix turning roles into models (default "model:")
	ModelRolePrefix string `json:"model_role_prefix,omitempty"`
	// UsernameClaim - display-only username dot-path
	UsernameClaim string `json:"username_claim,omitempty"`
	// ModelAuthz - claims-required (default) or allow-all
	ModelAuthz string `json:"model_authz,omitempty"`
	// DefaultTenant - tenant for tokens without a tenant claim (empty: deny)
	DefaultTenant string `json:"default_tenant,omitempty"`
	// ForwardIdentity - inject verified X-Auth-* headers upstream
	ForwardIdentity bool `json:"forward_identity,omitempty"`
	// AuthorizationPassthrough - keep the Authorization header upstream
	AuthorizationPassthrough bool `json:"authorization_passthrough,omitempty"`
	// PriorityClass caps the class of the requests this profile's tokens
	// authenticate: standard, critical or sheddable. Empty is no cap.
	PriorityClass string `json:"priority_class,omitempty"`
}

// LbSecIPArg - Secondary IP
type LbSecIPArg struct {
	// SecIP - Secondary IP address
	SecIP string `json:"secondaryIP"`
}

// LbSecVIPArg - Structured secondary VIP (Octavia additional_vips).
// Added ALONGSIDE the flat LbSecIPArg (which stays unchanged for back-compat). Stored and
// round-tripped for ALL protocols (data-model fidelity), even though SCTP
// multi-homing remains the only protocol that consumes secondary VIPs at the dataplane.
// All fields are opaque store-verbatim strings; NEVER interpreted at the dataplane.
type LbSecVIPArg struct {
	// Address - secondary VIP address
	Address string `json:"address,omitempty"`
	// SubnetId - opaque Octavia subnet identifier for this VIP (round-trip only)
	SubnetId string `json:"subnetId,omitempty"`
	// PortId - opaque Octavia port identifier for this VIP (round-trip only)
	PortId string `json:"portId,omitempty"`
	// Proto - opaque protocol hint for this VIP (round-trip only)
	Proto string `json:"proto,omitempty"`
}

// LbAllowedSrcIPArg - Allowed Src IPs
type LbAllowedSrcIPArg struct {
	// Prefix - Allowed Prefix
	Prefix string `json:"prefix"`
}

// FcEffectiveArg - the capacity admission gate's resolved state on one
// rule's model pool, as the data plane holds it: the mode and ceilings in
// force (the environment's process defaults where the rule set nothing),
// the units executing and waiting right now, and what the queue depth
// costs when it is full (one parked client connection of about a
// megabyte per waiting request).
type FcEffectiveArg struct {
	Mode                string `json:"mode"`
	MaxOutstanding      uint32 `json:"max_outstanding"`
	EpMaxInflight       uint32 `json:"ep_max_inflight"`
	PrefillMaxInflight  uint32 `json:"prefill_max_inflight"`
	DecodeMaxInflight   uint32 `json:"decode_max_inflight"`
	QueueDepth          uint32 `json:"queue_depth"`
	QueueWaitMs         uint32 `json:"queue_wait_ms"`
	Inflight            uint32 `json:"inflight"`
	Queued              uint32 `json:"queued"`
	QueueMemoryBoundMib uint64 `json:"queue_memory_bound_mib"`
	TelemetryStaleMs    uint32 `json:"telemetry_stale_ms"`
	// Adaptive is "on" when the service ceiling adapts, else "off".
	Adaptive     string `json:"adaptive"`
	WarmupMs     uint32 `json:"warmup_ms"`
	TtftTargetMs uint32 `json:"ttft_target_ms"`
	// EffectiveMaxOutstanding is the service ceiling in force now: the
	// adaptive one while the pool adapts, else MaxOutstanding.
	EffectiveMaxOutstanding uint32 `json:"effective_max_outstanding"`
	// AdaptState is "off", "open" (at the ceiling), "tightened" or "frozen"
	// (below it, signals stale: held); AdaptReason why it last moved or
	// holds: "none", "queued", "ttft", "clear" or "stale".
	AdaptState  string `json:"adapt_state"`
	AdaptReason string `json:"adapt_reason"`
	// WarmingEndpoints counts endpoints inside their warm-up window.
	WarmingEndpoints uint32 `json:"warming_endpoints"`
	// TenantMaxSharePct is the tenant share in force (0 or 100: none);
	// TenantsActive counts tenants holding a unit or waiting right now;
	// TenantSlots is how many the pool tracks by name at once (tenants past
	// it share one budget), fixed when the pool was created.
	TenantMaxSharePct uint32 `json:"tenant_max_share_pct"`
	TenantsActive     uint32 `json:"tenants_active"`
	TenantSlots       uint32 `json:"tenant_slots"`
	// ExposeHeaders is "on" when admitted responses carry the admission
	// headers, else "off".
	ExposeHeaders string `json:"expose_headers"`
	// The priority bands. WakePolicy ("strict" or "weighted"), ShedQueue
	// ("on" or "off") and TenantWake ("fifo" or "rr") are as configured,
	// by the rule or inherited; the *Effective fields are what the gate
	// runs. They differ only when BandFallbackReason is not "none": a
	// combination the API refuses a rule to declare, reached by
	// inheritance, runs on the defaults ("sockmap_request": every band knob,
	// "zero_weight": strict, "no_queue": shed queue off). WeightsInUse is
	// false unless the effective wake is weighted. LlmdHeaders is "on" or
	// "off". BandsConfigured is true when any band knob in force differs
	// from its default. Bands holds each band's live counts and the knobs
	// in force.
	WakePolicy          string     `json:"wake_policy"`
	WakePolicyEffective string     `json:"wake_policy_effective"`
	WeightsInUse        bool       `json:"weights_in_use"`
	ShedQueue           string     `json:"shed_queue"`
	ShedQueueEffective  string     `json:"shed_queue_effective"`
	TenantWake          string     `json:"tenant_wake"`
	TenantWakeEffective string     `json:"tenant_wake_effective"`
	BandFallbackReason  string     `json:"band_fallback_reason"`
	LlmdHeaders         string     `json:"llmd_headers"`
	BandsConfigured     bool       `json:"bands_configured"`
	Bands               FcBandsArg `json:"bands"`
	// DefaultReservation is "on" when a request without max_tokens reserves
	// a default for its completion, else "off"; DefaultMaxTokens is that
	// default in tokens (0 while off). Both are what the gate runs the
	// rule's VIP and port on, which is one value per listener: where the
	// rule resolves to another, Source says "listener".
	// ReservationClampedBurst and ReservationClampedBudget count the
	// requests of the service (every model pool of its VIP and port) whose
	// default was admitted smaller than DefaultMaxTokens, since the process
	// started, by reason: Burst, the default beside the prompt is more
	// than a quota bucket can ever hold; Budget, the bucket's budget was
	// already taken.
	DefaultReservation       string `json:"default_reservation"`
	DefaultMaxTokens         uint32 `json:"default_max_tokens"`
	ReservationClampedBurst  uint64 `json:"reservation_clamped_burst"`
	ReservationClampedBudget uint64 `json:"reservation_clamped_budget"`
	// The token reservations outstanding right now on the quota buckets
	// the service's requests reserve on: what admitted requests hold and
	// have not settled. ReservationEpoch is the minute the read is of; a
	// claim does not outlive its minute. ReservationHeldClaims counts the
	// claims: one for each bucket each request holds a reservation on, so
	// a request whose ladder has three buckets is three claims. It is zero
	// exactly when nothing is held and says nothing about tokens.
	// ReservationHeld lists the buckets holding tokens, largest first, at
	// most FcResvHeldMax of them (ReservationHeldTruncated says more
	// exist). A tenant's bucket is shared by every service the tenant uses
	// and reads the same on each. Management read-back only; not exported
	// as metrics.
	ReservationEpoch         int64           `json:"reservation_epoch"`
	ReservationHeldClaims    uint64          `json:"reservation_held_claims"`
	ReservationHeldTruncated bool            `json:"reservation_held_truncated"`
	ReservationHeld          []FcResvHeldArg `json:"reservation_held"`
	// ConfigSource is where the objectives and the tenant and key classes
	// this gateway is applying came from: AIClassSourceStore, AIClassSourceLKG
	// or AIClassSourceNone. The gateway's, the same on every rule.
	ConfigSource string `json:"config_source,omitempty"`
	// StoreReachable says whether the AI key store answered the latest
	// read, and StoreLastRead when a read last answered, whatever
	// ConfigSource says: nil and zero without a key store.
	StoreReachable *bool      `json:"store_reachable,omitempty"`
	StoreLastRead  *time.Time `json:"store_last_read,omitempty"`
	// Source names where each value in force came from: "rule", "env" or
	// "default".
	Source FcEffectiveSource `json:"source"`
}

// FcResvHeldMax - the most buckets one read-back lists.
const FcResvHeldMax = 64

// The quota-bucket kinds of FcResvHeldArg.Kind: the levels of the ladder a
// request's reservation lands on.
const (
	FcResvBucketTenant      = "tenant"
	FcResvBucketTenantModel = "tenant_model"
	FcResvBucketUser        = "user"
	FcResvBucketUserModel   = "user_model"
	FcResvBucketKey         = "key"
	FcResvBucketService     = "service"
)

// FcResvHeldArg - one quota bucket holding a token reservation. Bucket is
// the bucket's key as the quota store names it: identifiers (tenant, user,
// model, key id, service), never a credential.
type FcResvHeldArg struct {
	Kind   string `json:"kind"`
	Bucket string `json:"bucket"`
	Tokens uint64 `json:"tokens"`
}

// FcBandArg - one priority band of a pool, as the data plane holds it:
// the service units it executes and the requests it has waiting right now,
// its wait window (0: the queue's), its share of the queue depth (0: the
// shared depth), its floor in percent of the ceiling in force and in units
// against that ceiling (a guarantee under contention, binding while the band
// has a waiter; the units are clamped so the claims fit the ceiling), and its wake weight with the weight's share of the
// round in percent (0 when no weight is set).
type FcBandArg struct {
	Inflight    uint32 `json:"inflight"`
	Queued      uint32 `json:"queued"`
	WaitMs      uint32 `json:"wait_ms"`
	QueuePct    uint32 `json:"queue_pct"`
	MinSharePct uint32 `json:"min_share_pct"`
	FloorUnits  uint32 `json:"floor_units"`
	Weight      uint32 `json:"weight"`
	WeightPct   uint32 `json:"weight_pct"`
}

// FcBandsArg - the three priority bands of a pool, by name.
type FcBandsArg struct {
	// CriticalReservePct and CriticalReserveUnits - the reserve in percent of
	// the ceiling in force and in units against it: units no other band may
	// take, even when critical is idle.
	CriticalReservePct   uint32    `json:"critical_reserve_pct"`
	CriticalReserveUnits uint32    `json:"critical_reserve_units"`
	Critical             FcBandArg `json:"critical"`
	Standard             FcBandArg `json:"standard"`
	Sheddable            FcBandArg `json:"sheddable"`
}

// FcEffectiveSource - the origin of each value in FcEffectiveArg.
type FcEffectiveSource struct {
	Mode               string `json:"mode"`
	MaxOutstanding     string `json:"max_outstanding"`
	EpMaxInflight      string `json:"ep_max_inflight"`
	PrefillMaxInflight string `json:"prefill_max_inflight"`
	DecodeMaxInflight  string `json:"decode_max_inflight"`
	QueueDepth         string `json:"queue_depth"`
	QueueWaitMs        string `json:"queue_wait_ms"`
	TelemetryStaleMs   string `json:"telemetry_stale_ms"`
	Adaptive           string `json:"adaptive"`
	WarmupMs           string `json:"warmup_ms"`
	TtftTargetMs       string `json:"ttft_target_ms"`
	TenantMaxSharePct  string `json:"tenant_max_share_pct"`
	ExposeHeaders      string `json:"expose_headers"`
	DefaultReservation string `json:"default_reservation"`
	DefaultMaxTokens   string `json:"default_max_tokens"`
	WakePolicy         string `json:"wake_policy"`
	BandWeights        string `json:"band_weights"`
	BandMinSharePct    string `json:"band_min_share_pct"`
	CriticalReservePct string `json:"critical_reserve_pct"`
	BandWaitMs         string `json:"band_wait_ms"`
	BandQueuePct       string `json:"band_queue_pct"`
	ShedQueue          string `json:"shed_queue"`
	TenantWake         string `json:"tenant_wake"`
	LlmdHeaders        string `json:"llmd_headers"`
}

// LbRuleMod - Info related to a load-balancer entry
type LbRuleMod struct {
	// Serv - service argument of type LbServiceArg
	Serv LbServiceArg `json:"serviceArguments"`
	// SecIPs - Secondary IPs for SCTP multi-homed service
	SecIPs []LbSecIPArg `json:"secondaryIPs"`
	// SecVIPs - Structured secondary VIPs (Octavia additional_vips).
	// Additive ALONGSIDE the flat SecIPs (kept unchanged). Stored and round-tripped for
	// all protocols; round-trip uncapped for fidelity, only ≤3 consumed by SCTP.
	SecVIPs []LbSecVIPArg `json:"secondaryVIPs,omitempty"`
	// SrcIPs - Allowed Source IPs
	SrcIPs []LbAllowedSrcIPArg `json:"allowedSources"`
	// Eps - slice containing LbEndPointArg
	Eps []LbEndPointArg `json:"endpoints"`
}

// CtInfo - Conntrack Information
type CtInfo struct {
	// Dip - destination ip address
	Dip net.IP `json:"destinationIP"`
	// Sip - source ip address
	Sip net.IP `json:"sourceIP"`
	// Dport - destination port information
	Dport uint16 `json:"destinationPort"`
	// Sport - source port information
	Sport uint16 `json:"sourcePort"`
	// Proto - IP protocol information
	Proto string `json:"protocol"`
	// Ident - Identity val
	Ident string `json:"ident"`
	// CState - current state of conntrack
	CState string `json:"conntrackState"`
	// CAct - any related action
	CAct string `json:"conntrackAct"`
	// Pkts - packets tracked by ct entry
	Pkts uint64 `json:"packets"`
	// Bytes - bytes tracked by ct entry
	Bytes uint64 `json:"bytes"`
	// ServiceName - Connection's service name
	ServiceName string `json:"servName"`
}

// UlClArg - ulcl argument information
type UlClArg struct {
	// Addr - filter ip addr
	Addr net.IP `json:"ulclIP"`
	// Qfi - qfi id related to this filter
	Qfi uint8 `json:"qfi"`
}

// SessTun - session tunnel(l3) information
type SessTun struct {
	// TeID - tunnel-id
	TeID uint32 `json:"TeID"`
	// Addr - tunnel ip addr of remote-end
	Addr net.IP `json:"tunnelIP"`
}

// ParamMod - Info related to a operational parameters
type ParamMod struct {
	// LogLevel - log level of loxilb
	LogLevel string `json:"logLevel"`
}

// GoBGPGlobalConfig - Info related to goBGP global config
type GoBGPGlobalConfig struct {
	// Local AS number
	LocalAs int64 `json:"localAs,omitempty"`
	// BGP Router ID
	RouterID   string `json:"routerId,omitempty"`
	SetNHSelf  bool   `json:"setNextHopSelf,omitempty"`
	ListenPort uint16 `json:"listenPort,omitempty"`
}

// GoBGPNeighMod - Info related to goBGP neigh
type GoBGPNeighMod struct {
	Addr       net.IP `json:"neighIP"`
	RemoteAS   uint32 `json:"remoteAS"`
	RemotePort uint16 `json:"remotePort"`
	MultiHop   bool   `json:"multiHop"`
}

// GoBGPNeighGetMod - Info related to goBGP neigh
type GoBGPNeighGetMod struct {
	Addr     string `json:"neighIP"`
	RemoteAS uint32 `json:"remoteAS"`
	State    string `json:"state"`
	Uptime   string `json:"uptime"`
	// RemotePort/MultiHop mirror the Add-side GoBGPNeighMod fields so a
	// neighbor's transport config survives a get/re-add round trip
	// (snapshot restore). Additive + omitempty: absent in older payloads,
	// zero values mean "defaults" (port 179, no multihop).
	RemotePort uint16 `json:"remotePort,omitempty"`
	MultiHop   bool   `json:"multiHop,omitempty"`
}

type GoBGPPolicyDefinedSetMod struct {
	Name              string   `json:"name"`
	DefinedTypeString string   `json:"definedTypeString"`
	List              []string `json:"list,omitempty"`
	PrefixList        []Prefix `json:"prefixList,omitempty"`
}

// GoBGPPolicyNeighMod - Info related to goBGP policy about neigh
type GoBGPPolicyNeighMod struct {
	Name             string   `json:"name"`
	NeighborInfoList []string `json:"neighborInfoList"`
}

// GoBGPPolicyCommunityMod - Info related to goBGP policy about neigh
type GoBGPPolicyCommunityMod struct {
	Name          string   `json:"name"`
	CommunityList []string `json:"communityList"`
}

// GoBGPPolicyExtCommunityListMod - Info related to goBGP policy about neigh
type GoBGPPolicyExtCommunityMod struct {
	Name             string   `json:"name"`
	ExtCommunityList []string `json:"extCommunityList"`
}

// GoBGPPolicyAsPAthMod - Info related to goBGP policy about neigh
type GoBGPPolicyAsPathMod struct {
	Name       string   `json:"name"`
	AsPathList []string `json:"asPathList"`
}

// GoBGPPolicyLargeCommunityMod - Info related to goBGP policy about neigh
type GoBGPPolicyLargeCommunityMod struct {
	Name               string   `json:"name"`
	LargeCommunityList []string `json:"largeCommunityList"`
}

// GoBGPPolicyPrefixSetMod - Info related to goBGP Policy prefix
type GoBGPPolicyPrefixSetMod struct {
	Name       string   `json:"name"`
	PrefixList []Prefix `json:"prefixList"`
}

// Prefix - Info related to goBGP Policy Prefix
type Prefix struct {
	IpPrefix        string `json:"ipPrefix"`
	MasklengthRange string `json:"masklengthRange"`
}

// GoBGPPolicyDefineSetMod -
type GoBGPPolicyDefinitionsMod struct {
	Name      string      `json:"name"`
	Statement []Statement `json:"prefixList"`
}

type Statement struct {
	Name       string     `json:"name,omitempty"`
	Conditions Conditions `json:"conditions,omitempty"`
	Actions    Actions    `json:"actions,omitempty"`
}

type Actions struct {
	RouteDisposition string     `json:"routeDisposition"`
	BGPActions       BGPActions `json:"bgpActions,omitempty"`
}

type BGPActions struct {
	SetMed            string           `json:"setMed,omitempty"`
	SetCommunity      SetCommunity     `json:"setCommunity,omitempty"`
	SetExtCommunity   SetCommunity     `json:"setExtCommunity,omitempty"`
	SetLargeCommunity SetCommunity     `json:"setLargeCommunity,omitempty"`
	SetNextHop        string           `json:"setNextHop,omitempty"`
	SetLocalPerf      int              `json:"setLocalPerf,omitempty"`
	SetAsPathPrepend  SetAsPathPrepend `json:"setAsPathPrepend,omitempty"`
}

type SetCommunity struct {
	Options            string   `json:"options,omitempty"`
	SetCommunityMethod []string `json:"setCommunityMethod,omitempty"`
}

type SetAsPathPrepend struct {
	ASN     string `json:"as,omitempty"`
	RepeatN int    `json:"repeatN,omitempty"`
}

type Conditions struct {
	PrefixSet     MatchPrefixSet   `json:"matchPrefixSet,omitempty"`
	NeighborSet   MatchNeighborSet `json:"matchNeighborSet,omitempty"`
	BGPConditions BGPConditions    `json:"bgpconditions"`
}

type MatchNeighborSet struct {
	MatchSetOption string `json:"matchSetOption,omitempty"`
	NeighborSet    string `json:"NeighborSet,omitempty"`
}

type MatchPrefixSet struct {
	MatchSetOption string `json:"matchSetOption,omitempty"`
	PrefixSet      string `json:"prefixSet,omitempty"`
}

type BGPConditions struct {
	AfiSafiIn         []string        `json:"afiSafiIn,omitempty"`
	AsPathSet         BGPAsPathSet    `json:"matchAsPathSet,omitempty"`
	AsPathLength      BGPAsPathLength `json:"asPathLength,omitempty"`
	CommunitySet      BGPCommunitySet `json:"matchCommunitySet,omitempty"`
	ExtCommunitySet   BGPCommunitySet `json:"matchExtCommunitySet,omitempty"`
	LargeCommunitySet BGPCommunitySet `json:"largeCommunitySet,omitempty"`
	RouteType         string          `json:"routeType,omitempty"`
	NextHopInList     []string        `json:"nextHopInList,omitempty"`
	Rpki              string          `json:"rpki,omitempty"`
}

type BGPAsPathLength struct {
	Operator string `json:"Operator,omitempty"`
	Value    int    `json:"Value,omitempty"`
}
type BGPAsPathSet struct {
	AsPathSet       string `json:"asPathSet,omitempty"`
	MatchSetOptions string `json:"matchSetOptions,omitempty"`
}
type BGPCommunitySet struct {
	CommunitySet    string `json:"communitySet,omitempty"`
	MatchSetOptions string `json:"matchSetOptions,omitempty"`
}

type GoBGPPolicyApply struct {
	NeighIPAddress string   `json:"ipAddress,omitempty"`
	PolicyType     string   `json:"policyType,omitempty"`
	Polices        []string `json:"polices,omitempty"`
	RouteAction    string   `json:"routeAction,omitempty"`
}

// Equal - check if two session tunnel entries are equal
func (ut *SessTun) Equal(ut1 *SessTun) bool {
	if ut.TeID == ut1.TeID && ut.Addr.Equal(ut1.Addr) {
		return true
	}
	return false
}

// SessionMod - information related to a user-session
type SessionMod struct {
	// Ident - unique identifier for this session
	Ident string `json:"ident"`
	// IP - ip address of the end-user of this session
	IP net.IP `json:"sessionIP"`
	// AnTun - access tunnel network information
	AnTun SessTun `json:"accessNetworkTunnel"`
	// CnTun - core tunnel network information
	CnTun SessTun `json:"coreNetworkTunnel"`
}

// SessionUlClMod - information related to a ulcl filter
type SessionUlClMod struct {
	// Ident - identifier of the session for this filter
	Ident string `json:"ulclIdent"`
	// Args - ulcl filter information
	Args UlClArg `json:"ulclArgument"`
}

// HASMod - information related to a cluster HA instance
type HASMod struct {
	// Instance - Cluster Instance
	Instance string `json:"instance"`
	// State - current HA state
	State string `json:"haState"`
	// Vip - Instance virtual IP address
	Vip net.IP `json:"Addr"`
}

// BFDMod - information related to a BFD session
type BFDMod struct {
	// Instance - Cluster Instance
	Instance string `json:"instance"`
	// RemoteIP - Remote IP for BFD session
	RemoteIP net.IP `json:"remoteIp"`
	// Interval - Tx Interval between BFD packets
	SourceIP net.IP `json:"sourceIp"`
	// Port - BFD session port
	Port uint16 `json:"port"`
	// Interval - Tx Interval between BFD packets
	Interval uint64 `json:"interval"`
	// RetryCount - Retry Count for detecting failure
	RetryCount uint8 `json:"retryCount"`
	// State - BFD session state
	State string `json:"state"`
}

// ClusterNodeMod - information related to a cluster node instance
type ClusterNodeMod struct {
	// Instance - Cluster Instance
	Addr   net.IP `json:"Addr"`
	Egress bool   `json:"egress"`
}

const (
	// PolTypeTrtcm - Policer type trtcm
	PolTypeTrtcm = 0 // Default
	// PolTypeSrtcm - Policer type srtcm
	PolTypeSrtcm = 1
)

// PolInfo - information related to a policer
type PolInfo struct {
	// PolType - one of PolTypeTrtcm or PolTypeSrtcm
	PolType int
	// ColorAware - color aware or not
	ColorAware bool
	// CommittedInfoRate - CIR in Mbps
	CommittedInfoRate uint64
	// PeakInfoRate - PIR in Mbps
	PeakInfoRate uint64
	// CommittedBlkSize -  CBS in bytes
	// 0 for default selection
	CommittedBlkSize uint64
	// ExcessBlkSize - EBS in bytes
	// 0 for default selection
	ExcessBlkSize uint64
}

// PolObjType - type  of a policer attachment object
type PolObjType uint

const (
	// PolAttachPort - attach policer to port
	PolAttachPort PolObjType = 1 << iota
	// PolAttachLbRule - attach policer to a rule
	PolAttachLbRule
	// PolAttachPortEgress - attach policer to a port's egress direction
	// (needs the eBPF egress hook, --egr-hooks)
	PolAttachPortEgress
)

// PolObj - Information related to policer attachment point
type PolObj struct {
	// PolObjName - name of the object
	PolObjName string
	// AttachMent - attach point type of the object
	AttachMent PolObjType
}

// PolMod - Information related to policer entry
type PolMod struct {
	// Ident - identifier
	Ident string
	// Info - policer info of type PolInfo
	Info PolInfo
	// Target - target object information
	Target PolObj
	// Attached - read-only on GET: true only when the policer and every one
	// of its attachment points are programmed in the datapath. False means
	// the attachment is pending re-drive (e.g. its rule does not exist yet)
	// and the policer currently shapes nothing. Ignored on create, and
	// excluded from persistence: datapath state must not round-trip through
	// a snapshot, and the canonical snapshot encoding stays unchanged.
	Attached bool `json:"-"`
}

const (
	// MirrTypeSpan - simple SPAN
	MirrTypeSpan = 0 // Default
	// MirrTypeRspan - type RSPAN
	MirrTypeRspan = 1
	// MirrTypeErspan - type ERSPAN
	MirrTypeErspan = 2
)

// MirrInfo - information related to a mirror entry
type MirrInfo struct {
	// MirrType - one of MirrTypeSpan, MirrTypeRspan or MirrTypeErspan
	MirrType int
	// MirrPort - port where mirrored traffic needs to be sent
	MirrPort string
	// MirrVlan - for RSPAN we may need to send tagged mirror traffic
	MirrVlan int
	// MirrRip - RemoteIP. For ERSPAN we may need to send tunnelled mirror traffic
	MirrRip net.IP
	// MirrRip - SourceIP. For ERSPAN we may need to send tunnelled mirror traffic
	MirrSip net.IP
	// MirrTid - mirror tunnel-id. For ERSPAN we may need to send tunnelled mirror traffic
	MirrTid uint32
}

// MirrObjType - type of mirror attachment
type MirrObjType uint

const (
	// MirrAttachPort - mirror attachment to a port
	MirrAttachPort MirrObjType = 1 << iota
	// MirrAttachRule - mirror attachment to a lb rule
	MirrAttachRule
)

// MirrObj - information of object attached to mirror
type MirrObj struct {
	// MirrObjName - object name to be attached to mirror
	MirrObjName string
	// AttachMent - one of MirrAttachPort or MirrAttachRule
	AttachMent MirrObjType
}

// MirrMod - information related to a  mirror entry
type MirrMod struct {
	// Ident - unique identifier for the mirror
	Ident string
	// Info - information about the mirror
	Info MirrInfo
	// Target - information about object to which mirror needs to be attached
	Target MirrObj
}

// MirrGetMod - information related to Get a mirror entry
type MirrGetMod struct {
	// Ident - unique identifier for the mirror
	Ident string
	// Info - information about the mirror
	Info MirrInfo
	// Target - information about object to which mirror needs to be attached
	Target MirrObj
	// Sync - sync state
	Sync DpStatusT
}

// User - information related to a user
type User struct {
	// Username - username of the user
	Username string `json:"username"`
	// Password - password of the user
	Password string `json:"password"`
	// createdAt - time of creation
	CreatedAt time.Time `json:"created_at"`
	//ID - unique identifier for the user
	ID int `json:"id"`
	// Role - role of the user
	Role string `json:"role"`
	// DelegationAllowed - whether a request this account authenticates
	// may name another originator. Nil on an update keeps the stored
	// value; a listing always carries it.
	DelegationAllowed *bool `json:"delegation_allowed,omitempty"`
}

// L4TraceStatus - L4 connection tracing status and statistics
type L4TraceStatus struct {
	Enabled       bool         `json:"enabled"`
	SamplingRate  uint32       `json:"sampling_rate"`
	ConfigVersion uint32       `json:"config_version"`
	Stats         L4TraceStats `json:"stats"`
}

// L4TraceStats - L4 tracing statistics counters
type L4TraceStats struct {
	TotalEvents     uint64 `json:"total_events"`
	SampledEvents   uint64 `json:"sampled_events"`
	DroppedEvents   uint64 `json:"dropped_events"`
	TCPEvents       uint64 `json:"tcp_events"`
	SCTPEvents      uint64 `json:"sctp_events"`
	UDPEvents       uint64 `json:"udp_events"`
	ConnNew         uint64 `json:"conn_new"`
	ConnEstablished uint64 `json:"conn_established"`
	ConnClosed      uint64 `json:"conn_closed"`
	ConnTimeout     uint64 `json:"conn_timeout"`
	ConnReset       uint64 `json:"conn_reset"`
	ConnError       uint64 `json:"conn_error"`
}

// NetTraceParserMeta represents trace parser metadata for API responses
type NetTraceParserMeta struct {
	Name           string
	Version        string
	Protocol       string
	SupportedPaths []string
}

// Data-plane X-Api-Key enforcement policies for LbServiceArg.ApiKeyAuth.
//
// The set is closed and the default is refusal to enforce, not refusal to
// serve: an operator who has never heard of this field gets the behaviour
// they have today. Enforcement is opt-in per service and says nothing about
// how that service streams — that is the whole point of the field existing
// separately from sse_mode and pd_disagg_mode.
const (
	// ApiKeyAuthDisabled admits requests without an X-Api-Key header. It is
	// what an unset field resolves to.
	ApiKeyAuthDisabled = "disabled"
	// ApiKeyAuthRequired enforces API-key validation in the data plane: the
	// key is an X-Api-Key value the gateway keeps, non-empty and under 256
	// bytes, otherwise the Authorization Bearer value.
	ApiKeyAuthRequired = "required"
	// ApiKeyAuthJWT enforces Authorization: Bearer JWT validation against
	// the service's jwt_auth_profile. X-Api-Key is not consulted.
	ApiKeyAuthJWT = "jwt"
	// ApiKeyAuthApiKeyOrJWT accepts either credential, with a fixed
	// precedence: a present X-Api-Key decides alone (its 401 is final — no
	// JWT fallback after a failed key, which would turn the gate into a
	// credential-probing oracle); otherwise a Bearer token decides; neither
	// present is a 401. Identities are never merged across arms.
	ApiKeyAuthApiKeyOrJWT = "apikey-or-jwt"
)

// ApiKeyAuthEnforcing reports whether a service's declared policy makes the
// data plane validate a credential at admission. Every mode except the two
// declared non-enforcing shapes (unset and "disabled") enforces.
func ApiKeyAuthEnforcing(policy string) bool {
	return ResolveApiKeyAuth(policy) != ApiKeyAuthDisabled
}

// ApiKeyAuthUsesJWT reports whether a service's declared policy can decide a
// request on the JWT arm, which is what makes a jwt_auth_profile reference
// meaningful.
func ApiKeyAuthUsesJWT(policy string) bool {
	r := ResolveApiKeyAuth(policy)
	return r == ApiKeyAuthJWT || r == ApiKeyAuthApiKeyOrJWT
}

// ResolveApiKeyAuth maps a service's configured policy onto the closed set,
// resolving the unset value to ApiKeyAuthDisabled.
//
// It exists so that the default lives in exactly one place. The datapath, the
// REST read path and the rule installer each need the resolved value, and a
// default spelled out at three call sites is a default that will eventually
// disagree with itself.
func ResolveApiKeyAuth(policy string) string {
	if policy == "" {
		return ApiKeyAuthDisabled
	}
	return policy
}

// IsValidApiKeyAuth reports whether a configured policy is one this build
// implements. The empty string is valid and means "unset".
func IsValidApiKeyAuth(policy string) bool {
	switch policy {
	case "", ApiKeyAuthDisabled, ApiKeyAuthRequired, ApiKeyAuthJWT, ApiKeyAuthApiKeyOrJWT:
		return true
	}
	return false
}

// ErrInvalidApiKeyAuth is returned when a service names an api_key_auth value
// outside the closed set. It is a distinct sentinel so the REST layer can
// answer 400 rather than installing a rule whose enforcement policy the data
// plane would have to guess at — and guessing here means guessing between
// "admit everything" and "reject everything".
var ErrInvalidApiKeyAuth = errors.New("invalid api_key_auth: must be one of disabled, required, jwt, apikey-or-jwt")

// ErrJwtProfileRequired is returned when a service declares a JWT-capable
// api_key_auth mode without naming a jwt_auth_profile, or names one that is
// not configured. Rejected at rule create/update rather than installed: a
// rule pointing at a missing profile would fail closed (503) on every
// request — safe, but silent, and the operator is right here to be told.
var ErrJwtProfileRequired = errors.New("jwt_auth_profile: required by this api_key_auth mode and must name a configured profile")

// ErrJwtProfileNotApplicable is returned when a service names a
// jwt_auth_profile while its api_key_auth mode can never consult the JWT
// arm. Storing the dangling reference would block that profile's deletion
// for a rule that cannot use it.
var ErrJwtProfileNotApplicable = errors.New("jwt_auth_profile: only valid with api_key_auth jwt or apikey-or-jwt")

// ErrKvExactKeyUnservable marks a kvexactstatus read whose composite key can
// never hold a rule (e.g. an unsupported protocol). It is a read answer, not
// a fault: the REST layer serves it as the same coalesced 404 as a key with
// nothing on it.
var ErrKvExactKeyUnservable = errors.New("kv-exact status: unservable key")

// ErrAiModelProfileNotFound marks a model-profile discovery read for a
// profile id absent from the currently published registry generation (or when
// no generation is published at all). It is a read answer, not a fault: the
// REST layer serves it as the detail operation's 404.
var ErrAiModelProfileNotFound = errors.New("model-profile: not found in published registry generation")

// ErrDBUnavailable is returned when the credential store is not initialised or
// its connection has been lost. It is a server-side condition, not a verdict on
// the credential, and maps to HTTP 503.
var ErrDBUnavailable = errors.New("user database unavailable")

// ErrStoreOutcomeUnknown is returned by a store WRITE whose statement was
// handed to the server and then not answered within the operation budget.
// It is deliberately not ErrDBUnavailable: that one means the store was
// never asked, so the caller may retry at once; this one means the server
// may still commit the statement after the caller has given up, so the
// caller must read the row back before deciding whether to retry. It maps to
// HTTP 504 with the code the plane's handlers document.
var ErrStoreOutcomeUnknown = errors.New("store write outcome unknown: the statement was sent and not answered within the budget; read back before retrying")

// ErrKeyStoreUnconfigured is returned by the data-plane API-key hooks when no
// key store has been configured at all. It is distinct from ErrDBUnavailable:
// that one means a store exists and cannot be reached, this one means the
// operator never named one.
//
// Both map to HTTP 503. The key lifecycle routes are registered whether or not
// a store exists, so the honest answer to a call against a gateway without one
// is "this is not configured here" — not 501, which would claim the feature
// does not exist, and not 500, which would claim a fault.
var ErrKeyStoreUnconfigured = errors.New("ai_key_store_unconfigured")

// ErrTokenNotFound is returned when a token is well-formed but unknown to the
// store. It is a verdict on the credential and maps to HTTP 401. It exists as a
// sentinel because the authentication chain has to tell it apart from a store
// failure, and comparing error strings to make that distinction is how the two
// came to be reported with the same status.
var ErrTokenNotFound = errors.New("Token not found")

// ErrInvalidRole is returned when a create or update names a role outside the
// closed set the authorizer implements. It is a distinct sentinel so the REST
// layer can answer 400 — the request is malformed, not unauthorized — rather
// than storing a role that would silently carry no authority.
var ErrInvalidRole = errors.New("invalid role: must be one of admin, viewer")

// ErrBootstrapClosed is returned by NetUserBootstrap when a user already
// exists. Unauthenticated creation is a one-time bootstrap, so this is a
// credential failure rather than a server fault and maps to HTTP 401.
var ErrBootstrapClosed = errors.New("user bootstrap is closed")

// ErrSockMapNoRule reports that a sockmap-reset named a service the data plane
// has no sockproxy rule for. It is a sentinel because the REST layer answers 404
// for it and 500 for every other failure of that call, and matching on message
// text would make the status depend on wording.
var ErrSockMapNoRule = errors.New("sockmap-reset: no sockproxy rule for this service")

// ErrBgpOnlyMode reports that a hook was called on an instance that runs
// goBGP only, with no data plane and so no load-balancer rules. It is a
// sentinel because a caller that asks "which rules refer to X" can answer
// "none" for it, and must not for any other failure of the same call.
var ErrBgpOnlyMode = errors.New("running in bgp only mode")

// NetHookInterface - Go interface which needs to be implemented to talk to loxinet module
type NetHookInterface interface {
	NetMirrorGet() ([]MirrGetMod, error)
	NetMirrorAdd(*MirrMod) (int, error)
	NetMirrorDel(*MirrMod) (int, error)
	NetPortGet() ([]PortDump, error)
	// NetEbpfAttachmentGet reports live per-interface eBPF attachment as
	// verified against the kernel (netlink), not the control plane's
	// intent flags -- an entry with Attached=false on a port whose
	// bpfLoaded intent is true is exactly the divergence signal the
	// readiness surface exists to expose.
	NetEbpfAttachmentGet() ([]EbpfAttachmentDump, error)
	// NetAiInFlightStreamsGet returns the number of AI inference
	// streaming sessions (SSE) currently open through the gateway. It
	// counts streams only: short-lived non-streaming requests have no
	// Go-side in-flight counter and are deliberately not estimated.
	NetAiInFlightStreamsGet() int64
	// NetAiInFlightRequestsGet returns the inference requests the capacity
	// admission gate counts as executing across every gated model pool
	// (streaming and non-streaming alike; 0 when no pool is gated).
	NetAiInFlightRequestsGet() int64
	NetPortAdd(*PortMod) (int, error)
	NetPortDel(*PortMod) (int, error)
	NetVlanGet() ([]VlanGet, error)
	NetVlanAdd(*VlanMod) (int, error)
	NetVlanDel(*VlanMod) (int, error)
	NetVlanPortAdd(*VlanPortMod) (int, error)
	NetVlanPortDel(*VlanPortMod) (int, error)
	NetFdbAdd(*FdbMod) (int, error)
	NetFdbDel(*FdbMod) (int, error)
	NetAddrGet() ([]IPAddrGet, error)
	NetAddrAdd(*IPAddrMod) (int, error)
	NetAddrDel(*IPAddrMod) (int, error)
	NetNeighGet() ([]NeighMod, error)
	NetNeighAdd(*NeighMod) (int, error)
	NetNeighDel(*NeighMod) (int, error)
	NetRouteGet() ([]RouteGet, error)
	NetRouteAdd(*RouteMod) (int, error)
	NetRouteDel(*RouteMod) (int, error)
	NetLbRuleAdd(*LbRuleMod) (int, error)
	NetLbRuleDel(*LbRuleMod) (int, error)
	NetLbRuleGet() ([]LbRuleMod, error)
	NetLbCertRefresh(certID string) (int, []string, error)
	NetKvExactBindingGet() ([]KvExactBindingMod, error)
	NetKvExactBindingAdd(*KvExactBindingMod) (int, error)
	NetKvExactBindingDel(*KvExactBindingMod) (int, error)
	// NetKvExactStatusGet returns the resolved KV-exact composition status of
	// every KV-exact rule on vip:port:proto (modelName "" = all models).
	// Served from a DEDICATED read model: resolved status must never ride the
	// GET/POST-shared LoadbalanceEntry, where a client echoing a GET body back
	// into a POST would replay resolved state as configuration.
	NetKvExactStatusGet(vip string, port uint16, proto string, modelName string) ([]KvExactStatusMod, error)
	// NetAiModelProfileList returns the currently published model-profile
	// registry generation as the read-only discovery envelope (profiles
	// ordered by ProfileID ascending; generation 0 + empty set when no
	// registry is published). Discovery is a cache, never an admission
	// authority: rule admission re-validates against the generation current
	// at POST time.
	NetAiModelProfileList() (AiModelProfileRegistryMod, error)
	// NetAiModelProfileGet returns one published profile by id;
	// ErrAiModelProfileNotFound when the id is absent from the published
	// generation (or none is published).
	NetAiModelProfileGet(profileID string) (AiModelProfileMod, error)
	// NetL7PolicyApply attaches an ordered L7 content-routing route array to the
	// running sockproxy rule fronting the given VIP:port:proto.
	// Driven from the dedicated /config/l7policy REST resource: the route IR
	// reaches the eBPF userspace proxy via DpProxyAttachL7Policy (a SEPARATE CGO
	// call — never inline on the 4096-byte proxy_arg).
	NetL7PolicyApply(vip string, port uint16, proto string, routes []L7RuleArg) (int, error)
	// NetL7PolicyRemove detaches any L7 policy from the VIP:port:proto rule
	// (regfrees every compiled REGEX program on the C side).
	NetL7PolicyRemove(vip string, port uint16, proto string) (int, error)
	// ErrSockMapNoRule below is the one distinguishable failure of this call.
	// NetSockMapResetAccel closes the connections of one rule that the kernel is
	// currently accelerating and returns how many were closed. A configuration
	// change applies to new connections only, because the sockmap verdict decides
	// on its peer_map lookup alone; this is how an operator stops acceleration on
	// connections that are already running. Connections of the same rule that were
	// never paired are left alone.
	NetSockMapResetAccel(vip string, port uint16, proto string) (int, error)
	// NetL7PolicyGet returns every stored L7_POLICY resource (deep copies,
	// sorted by id). The desired-state policy registry lives control-plane
	// side (pkg/loxinet), so REST CRUD and config snapshot/restore share
	// one store.
	NetL7PolicyGet() ([]L7PolicyArg, error)
	// NetL7PolicyAdd validates the policy, resolves its load-balancer by
	// stable opaque id, attaches the route IR to the running sockproxy
	// rule and stores the policy. An empty Id is minted server-side
	// (UUID) and written back to the argument; a caller-supplied Id is
	// honored when unique.
	NetL7PolicyAdd(*L7PolicyArg) (int, error)
	// NetL7PolicyDel detaches the policy's routes from the dataplane (a
	// no-op when the referenced load-balancer is already gone) and removes
	// the stored resource.
	NetL7PolicyDel(id string) (int, error)
	// NetCORSGet returns the explicit CORS desired configuration (origin
	// allowlist + wildcard opt-in), or nil while the gateway is
	// unconfigured (factory default, not persisted).
	NetCORSGet() (*CORSConfig, error)
	// NetCORSSet replaces the whole CORS configuration (overwrite/Set
	// semantics -- the snapshot restore path).
	NetCORSSet(*CORSConfig) (int, error)
	// NetCORSReset discards any explicit CORS configuration, returning to
	// the unconfigured factory default (the snapshot wipe path).
	NetCORSReset() (int, error)
	// NetTracingGet returns the explicit OTLP trace-export configuration
	// (header names only, never values), or nil while only the
	// compiled/environment default is in effect.
	NetTracingGet() (*TracingConfig, error)
	// NetTracingSet replaces the OTLP trace-export configuration
	// (overwrite/Set semantics -- the snapshot restore path). Header
	// values are re-joined from the node-local secret store; unresolvable
	// names are warned about loudly, never silently dropped from the
	// desired state.
	NetTracingSet(*TracingConfig) (int, error)
	// NetTracingReset returns the OTLP configuration to the node's boot
	// default (the snapshot wipe path). Node-local header secrets are
	// deliberately NOT shredded -- they are node material, like
	// certificate keys on disk, and the apply that follows a wipe must
	// still be able to re-join them.
	NetTracingReset() (int, error)
	// NetHalfCloseGet returns the half-close hold settings as set, or nil
	// while the defaults are in force (not configuration, not persisted).
	NetHalfCloseGet() (*HalfCloseConfig, error)
	// NetHalfCloseSet replaces the half-close hold settings (overwrite/Set
	// semantics -- the snapshot restore path).
	NetHalfCloseSet(*HalfCloseConfig) (int, error)
	// NetHalfCloseReset returns them to the defaults (the snapshot wipe
	// path).
	NetHalfCloseReset() (int, error)
	// NetHalfCloseUpdate sets the fields given and keeps the others, and
	// returns the settings in force once applied - the merge, the hand-over
	// and the answer in one step, so concurrent partial updates cannot undo
	// each other (POST /config/halfclose).
	NetHalfCloseUpdate(*HalfCloseUpdate) (HalfCloseConfig, error)
	// NetHalfCloseRelease closes every held half-closed client at the data
	// path's next pass. An action, not configuration: nothing is stored.
	NetHalfCloseRelease() (int, error)
	// NetCertGet returns the registered TLS certificates as desired-state
	// metadata (stable id + content digest of the node-local managed
	// material; PEM and keys never cross this surface).
	NetCertGet() ([]CertMeta, error)
	// NetCertAdd re-registers one certificate from the node-local managed
	// directory after verifying its material matches the given digest --
	// missing or divergent material is a loud error, never a silent
	// different-cert handshake.
	NetCertAdd(*CertMeta) (int, error)
	// NetCertDel unregisters one certificate's hostnames from the SNI
	// store and drops its metadata (the snapshot wipe path). The managed
	// on-disk material is deliberately KEPT -- it is node secret material,
	// and the apply that follows a wipe must be able to re-register it.
	NetCertDel(id string) (int, error)
	// NetAuditSinkGet returns every configured audit sink as desired
	// state, the compliance sink first and the secondary ones by name.
	// Certificate material is named by path and never crosses this surface.
	NetAuditSinkGet() ([]AuditSinkConfig, error)
	// NetAuditSinkAdd configures one audit sink, replacing a sink of the
	// same name (the snapshot restore path). The sink continues from the
	// place and the export sequence kept under its name on this node.
	NetAuditSinkAdd(*AuditSinkConfig) (int, error)
	// NetAuditSinkDel stops one audit sink (the snapshot wipe path). Its
	// place in the trail and its export sequence stay on disk.
	NetAuditSinkDel(name string) (int, error)
	// NetRecoveryDepsGet returns the identity of every external store the
	// running gateway is wired to (recoverydep.go vocabulary): compiled
	// engine-contract registry constants, the published kv-model-profile
	// generation, and the configured management/data-plane databases.
	// Identity only -- generations and digests, never store content. The
	// snapshot capture path turns these into the document's
	// recovery_dependencies manifest (schema 1.4).
	NetRecoveryDepsGet() ([]RecoveryDependency, error)
	// NetRecoveryDepVerify checks one REQUIRED manifest entry against this
	// node's actual stores before a restore mutates anything. A returned
	// error fails the restore closed (nothing planned or wiped); a
	// non-empty warning is surfaced but does not block -- the degraded
	// path is deliberate for stores that heal asynchronously.
	NetRecoveryDepVerify(dep RecoveryDependency) (string, error)
	// NetRecoveryDepReady reports one dependency type's LIVE availability
	// for the readiness surface: nil when the store answers right now, an
	// error naming why not. Deliberately separate from
	// NetRecoveryDepVerify, whose database checks are configured-only so
	// a store outage can never hold a restore hostage -- readiness is
	// where reachability belongs.
	NetRecoveryDepReady(ctx context.Context, depType string) error
	// NetKvExactTokenizerReady reports whether a KV-exact tokenizer for
	// modelName can be loaded right now, with the same fresh probe rule
	// admission uses. The capability surface reads it so a client asking
	// about a model gets the verdict admission would reach.
	NetKvExactTokenizerReady(modelName string) bool
	// NetLbSourceCheckSlotsGet reports the source-check slot budget: the
	// slot count, how many slots existing rules hold, and the slot the
	// next rule would be allocated. The capability surface decides
	// readiness from it with the same predicate admission applies.
	NetLbSourceCheckSlotsGet() (LbSourceCheckSlots, error)
	NetCtInfoGet() ([]CtInfo, error)
	NetSessionGet() ([]SessionMod, error)
	NetSessionUlClGet() ([]SessionUlClMod, error)
	NetSessionAdd(*SessionMod) (int, error)
	NetSessionDel(*SessionMod) (int, error)
	NetSessionUlClAdd(*SessionUlClMod) (int, error)
	NetSessionUlClDel(*SessionUlClMod) (int, error)
	NetPolicerGet() ([]PolMod, error)
	NetPolicerAdd(*PolMod) (int, error)
	NetPolicerDel(*PolMod) (int, error)
	// NetJWTAuthProfileGet returns every configured JWT auth profile
	// (desired configuration, not keyset health).
	NetJWTAuthProfileGet() ([]JWTAuthProfileMod, error)
	// NetJWTAuthProfileAdd creates or replaces a profile by name; replacing
	// restarts its key lifecycle fail-closed.
	NetJWTAuthProfileAdd(*JWTAuthProfileMod) (int, error)
	// NetJWTAuthProfileDel removes a profile; refused while any LB rule
	// references it.
	NetJWTAuthProfileDel(name string) (int, error)
	// NetAINetIdentityGet returns every network-identity binding, in name
	// order, as it was stored.
	NetAINetIdentityGet() ([]NetIdentityMod, error)
	// NetAINetIdentityAdd creates or replaces a binding by name. It is
	// refused when another binding matches the same source on the same
	// service as specifically and names another tenant.
	NetAINetIdentityAdd(*NetIdentityMod) (int, error)
	// NetAINetIdentityDel removes a binding.
	NetAINetIdentityDel(name string) (int, error)
	NetCIStateMod(*HASMod) (int, error)
	NetCIStateGet() ([]HASMod, error)
	NetFwRuleAdd(*FwRuleMod) (int, error)
	NetFwRuleDel(*FwRuleMod) (int, error)
	NetFwRuleGet() ([]FwRuleMod, error)
	NetSecurityRateStatsGet() (SecurityRateStats, error)
	NetCtErrorStatsGet() (CtErrorStats, error)
	NetIPFilterAdd(*IPFilterMod) (int, error)
	NetIPFilterDel(*IPFilterMod) (int, error)
	NetIPFilterGet() ([]IPFilterEntry, error)
	NetSecurityRateSet(*SecurityRateConfig) (int, error)
	NetSecurityRateGet() (*SecurityRateState, error)
	NetSecurityRateResetStats() (int, error)
	NetEpHostAdd(fm *EndPointMod) (int, error)
	NetEpHostDel(fm *EndPointMod) (int, error)
	NetEpHostGet() ([]EndPointMod, error)
	NetEpHostStateSet(fm *EndPointHostMod) (int, error)
	NetParamSet(param ParamMod) (int, error)
	NetParamGet(param *ParamMod) (int, error)
	NetGoBGPNeighGet() ([]GoBGPNeighGetMod, error)
	NetGoBGPNeighAdd(nm *GoBGPNeighMod) (int, error)
	NetGoBGPNeighDel(nm *GoBGPNeighMod) (int, error)

	NetGoBGPPolicyDefinedSetGet(string, string) ([]GoBGPPolicyDefinedSetMod, error)
	NetGoBGPPolicyDefinedSetAdd(nm *GoBGPPolicyDefinedSetMod) (int, error)
	NetGoBGPPolicyDefinedSetDel(nm *GoBGPPolicyDefinedSetMod) (int, error)

	NetGoBGPPolicyDefinitionsGet() ([]GoBGPPolicyDefinitionsMod, error)
	NetGoBGPPolicyDefinitionAdd(nm *GoBGPPolicyDefinitionsMod) (int, error)
	NetGoBGPPolicyDefinitionDel(nm *GoBGPPolicyDefinitionsMod) (int, error)

	NetGoBGPPolicyApplyGet() ([]GoBGPPolicyApply, error)
	NetGoBGPPolicyApplyReset(*GoBGPPolicyApply) (int, error)
	NetGoBGPPolicyApplyAdd(nm *GoBGPPolicyApply) (int, error)

	NetGoBGPPolicyApplyDel(nm *GoBGPPolicyApply) (int, error)
	NetGoBGPGCAdd(gc *GoBGPGlobalConfig) (int, error)
	NetGoBGPGCGet() (GoBGPGlobalConfig, error)
	NetGoBGPGCReplace(*GoBGPGlobalConfig) (int, error)
	NetBFDGet() ([]BFDMod, error)
	NetBFDAdd(bm *BFDMod) (int, error)
	NetBFDDel(bm *BFDMod) (int, error)

	NetUserAdd(ctx context.Context, um *User) (int, error)
	NetUserBootstrap(ctx context.Context, um *User) (int, error)
	NetUserGet(ctx context.Context) ([]User, error)
	// NetUserDelegationAllowed reports whether the named account may
	// delegate: whether an originator a request names on its behalf is to
	// be trusted. An unknown account is not allowed; a store that cannot
	// answer returns its error and the caller treats that as not allowed.
	NetUserDelegationAllowed(ctx context.Context, username string) (bool, error)
	NetUserDel(ctx context.Context, ID int) error
	NetUserUpdate(ctx context.Context, um *User) error
	NetUserLogin(ctx context.Context, um *User) (string, bool, error)
	NetUserLogout(ctx context.Context, token string) error
	NetUserValidate(ctx context.Context, token string) (interface{}, error)

	// OAuth2
	NetOauthUserTokenStore(userEmail, token, refreshToken string, expiry time.Time) (string, bool, error)
	NetOauthUserValidate(token string) (interface{}, error)
	NetOauthValidateAllTokens(token, refreshToken string) (interface{}, error)
	NetOauthDeleteToken(token string) error

	NetPrometheusEnable() error
	NetHandlePanic()

	// GPU-Aware Load Balancing
	NetDpEbpfIsGPUMonitoringEnabled() bool
	NetDpEbpfEnableGPUMonitoring() error
	NetDpEbpfDisableGPUMonitoring() error
	NetDpEbpfGetGPUMonitoringStatus() interface{}
	NetDpEbpfUpdateWorkerMetrics(endpointIP string, req interface{}) error
	NetDpEbpfGetAllWorkerMetrics() []interface{}
	NetDpEbpfCleanupStaleConversations(cutoffTime time.Time) (int, float64, error)

	// Trace Parser Management (for dynamic parser selection)
	NetTraceParserRegistryGet() (interface{}, error)
	NetTraceCatalogInfoGet(catalogID uint16) (catalogName string, parserType string, err error)
	NetTraceParserListGet() ([]NetTraceParserMeta, error)
	NetTraceCatalogParserGet(catalogID uint16) (parserName string, err error)
	NetTraceCatalogParserUpdate(catalogID uint16, parserName string) error
	NetTraceCatalogParserDelete(catalogID uint16) error

	// L4 Connection Tracing (TCP/SCTP)
	NetL4TraceEnable(samplingRate uint32) error
	NetL4TraceDisable() error
	NetL4TraceGetStatus() (*L4TraceStatus, error)
	NetL4TraceUpdateSampling(samplingRate uint32) error
	NetL4TraceResetStats() error

	// IPsec Configuration and Management
	NetIPsecGetConfig() (*IPsecConfig, error)
	NetIPsecConfigSet(cfg *IPsecConfigMod) (int, error)
	NetIPsecTunnelAdd(tunnel *IPsecTunnelMod) (int, error)
	NetIPsecTunnelUpdate(tunnel *IPsecTunnelMod) (int, error)
	NetIPsecTunnelDel(name string) (int, error)
	NetIPsecTunnelAction(name string, action string) (int, error)
	NetIPsecTunnelGet(name string) (*IPsecTunnel, error)
	NetIPsecTunnelGetAll() ([]*IPsecTunnel, error)
	NetIPsecTunnelPeerConfig(name string) (*IPsecPeerConfig, error)
	NetIPsecSAGetAll() ([]*IPsecSA, error)
	NetIPsecStatsGet() (*IPsecStats, error)
	NetIPsecStatsReset() (int, error)

	// IPsec Certificate Management
	NetIPsecCertificateAdd(cm *IPsecCertificateMod) (int, error)
	NetIPsecCertificateGet(name string) (*IPsecCertificate, error)
	NetIPsecCertificateDel(name string) (int, error)
	NetIPsecCertificateGetAll() ([]*IPsecCertificate, error)
	NetIPsecCertificateValidate(certPEM, keyPEM, passphrase string) (*IPsecCertValidation, error)
	NetIPsecCACertificateAdd(cm *IPsecCACertificateMod) (int, error)
	NetIPsecCACertificateGet(name string) (*IPsecCACertificate, error)
	NetIPsecCACertificateDel(name string) (int, error)
	NetIPsecCACertificateGetAll() ([]*IPsecCACertificate, error)
	// Snapshot-only exports: full PEM material (certificate + private key)
	// in the exact Mod shapes the Add hooks accept, so snapshots round-trip.
	// SENSITIVE — served only through the authenticated snapshot/restore
	// surface, never through the regular certificate GET endpoints.
	// A private key uploaded encrypted is exported encrypted as stored; its
	// passphrase is never persisted, so restoring it fails validation loudly.
	NetIPsecCertificateExportAll() ([]IPsecCertificateMod, error)
	NetIPsecCACertificateExportAll() ([]IPsecCACertificateMod, error)

	// AI Gateway - API key lifecycle management.
	//
	// Every hook that reaches a store takes the request's context first:
	// the store call it ends in runs under the operation budget AND under
	// the client's connection, so a client that hangs up cancels its own
	// statement instead of leaving a handler to finish a write nobody will
	// read the result of. (The same holds for the NetUser* hooks above.)
	NetAPIKeyCreate(ctx context.Context, entry ApiKeyEntry) (ApiKeyCreated, error)
	NetAPIKeyList(ctx context.Context, tenantID string) ([]ApiKeySummary, error)
	NetAPIKeyGet(ctx context.Context, keyID string) (*ApiKeySummary, error)
	NetAPIKeyRevoke(ctx context.Context, keyID string) error
	NetAPIKeyDelete(ctx context.Context, keyID string) error
	NetAPIKeyPatch(ctx context.Context, keyID string, patch ApiKeyPatch) error
	NetTenantRateLimitSet(ctx context.Context, tenantID string, rps, tokensPerMin, burstPct int, modelLimits []TenantModelRateLimit) error
	NetTenantRateLimitGet(ctx context.Context, tenantID string) (*TenantRateLimitEntry, error)

	// AI Gateway - objectives (named priorities) and the class fields of
	// tenants and keys. All of it lives in the key store.
	NetAIObjectiveGet(ctx context.Context) (AIObjectiveList, error)
	NetAIObjectiveAdd(ctx context.Context, e *AIObjectiveEntry) (int, error)
	NetAIObjectiveDel(ctx context.Context, name string) (int, error)
	NetTenantClassPatch(ctx context.Context, tenantID string, patch AIClassPatch) error

	// AI Gateway - QoS ladder: per-user limits and configurable defaults.
	NetUserRateLimitSet(ctx context.Context, entry UserRateLimitEntry) error
	NetUserRateLimitGet(ctx context.Context, tenantID, userID string) (*UserRateLimitEntry, error)
	NetUserRateLimitList(ctx context.Context, tenantID string) ([]UserRateLimitEntry, error)
	NetUserRateLimitDelete(ctx context.Context, tenantID, userID string) error
	NetRateLimitDefaultsSet(ctx context.Context, entry RateLimitDefaultsEntry) error
	NetRateLimitDefaultsGet(ctx context.Context, scope, ruleIdent string) (*RateLimitDefaultsEntry, error)
	NetRateLimitDefaultsDelete(ctx context.Context, scope, ruleIdent string) error

	// Bridge-VID allocator indirection.
	// Thin wrappers over pkg/loxinet.{GetOrAllocBridgeVid,LookupBridgeVid,
	// ReleaseBridgeVid} so api/loxinlp can reach the allocator without
	// importing pkg/loxinet (which imports api/loxinlp; breaks import cycle).
	NetGetOrAllocBridgeVid(name string) (int, error)
	NetLookupBridgeVid(name string) (int, bool)
	NetReleaseBridgeVid(name string) error
}

// IPsec Configuration and Data Structures

// IPsecConfig - Global IPsec configuration
type IPsecConfig struct {
	FastPathEnabled       bool     `json:"fastPathEnabled"`
	HwOffloadEnabled      bool     `json:"hwOffloadEnabled"`
	HwOffloadType         string   `json:"hwOffloadType"`
	AntiReplayEnabled     bool     `json:"antiReplayEnabled"`
	SALifetimeWarnSeconds uint32   `json:"saLifetimeWarnSeconds"`
	SeqOverflowAction     string   `json:"seqOverflowAction"`
	MTU                   uint16   `json:"mtu"`
	SupportedAlgorithms   []string `json:"supportedAlgorithms"`
	HwCapabilities        struct {
		QATAvailable   bool `json:"qatAvailable"`
		QATDevices     int  `json:"qatDevices"`
		DPAA2Available bool `json:"dpaa2Available"`
	} `json:"hwCapabilities"`
}

// IPsecConfigMod - Modifiable IPsec configuration
type IPsecConfigMod struct {
	FastPathEnabled       *bool   `json:"fastPathEnabled,omitempty"`
	HwOffloadEnabled      *bool   `json:"hwOffloadEnabled,omitempty"`
	HwOffloadType         *string `json:"hwOffloadType,omitempty"`
	AntiReplayEnabled     *bool   `json:"antiReplayEnabled,omitempty"`
	SALifetimeWarnSeconds *uint32 `json:"saLifetimeWarnSeconds,omitempty"`
	SeqOverflowAction     *string `json:"seqOverflowAction,omitempty"`
	MTU                   *uint16 `json:"mtu,omitempty"`
}

// IPsecSelector - Traffic selector for IPsec tunnel
type IPsecSelector struct {
	SrcCIDR  string `json:"srcCidr"`
	DstCIDR  string `json:"dstCidr"`
	Protocol uint8  `json:"protocol"`
	SrcPort  uint16 `json:"srcPort"`
	DstPort  uint16 `json:"dstPort"`
}

// IPsecTunnelMod - IPsec tunnel configuration for creation/update
type IPsecTunnelMod struct {
	Name           string        `json:"name"`
	LocalIP        string        `json:"localIp"`
	RemoteIP       string        `json:"remoteIp"`
	AuthMode       string        `json:"authMode"`             // "psk" or "cert"
	PSK            string        `json:"psk,omitempty"`        // Pre-shared key (for PSK mode)
	LocalID        string        `json:"localId"`              // IKE local identifier
	RemoteID       string        `json:"remoteId"`             // IKE remote identifier
	CertName       string        `json:"certName,omitempty"`   // Certificate name (for cert mode)
	CACertName     string        `json:"caCertName,omitempty"` // CA certificate name (for cert mode)
	IKEVersion     string        `json:"ikeVersion"`           // "ikev1" or "ikev2"
	IKEEncryption  string        `json:"ikeEncryption"`        // IKE encryption algorithm
	IKEIntegrity   string        `json:"ikeIntegrity"`         // IKE integrity algorithm
	IKEDHGroup     string        `json:"ikeDhGroup"`           // IKE DH group
	IKELifetime    uint32        `json:"ikeLifetime"`          // IKE lifetime in seconds
	ESPEncryption  string        `json:"espEncryption"`        // ESP encryption algorithm
	ESPIntegrity   string        `json:"espIntegrity"`         // ESP integrity algorithm
	ESPDHGroup     string        `json:"espDhGroup"`           // ESP PFS DH group
	ESPLifetime    uint32        `json:"espLifetime"`          // ESP lifetime in seconds
	Mark           uint32        `json:"mark"`                 // Netfilter mark for VTI routing (0 = no mark)
	TunnelMode     string        `json:"tunnelMode"`           // "tunnel" or "transport"
	InstallPolicy  bool          `json:"installPolicy"`        // Automatically install XFRM policies
	Compress       bool          `json:"compress"`             // Enable IP compression
	Mobike         bool          `json:"mobike"`               // Enable MOBIKE (IKEv2 mobility)
	Rekey          bool          `json:"rekey"`                // Enable automatic rekeying
	Reauth         bool          `json:"reauth"`               // Re-authenticate on rekey (vs just rekey)
	Auto           string        `json:"auto"`                 // "start" (initiator/client), "add" (responder/server), or "route"
	CompatFallback bool          `json:"compatFallback"`       // Append weak legacy proposal (aes128-sha1[-modp1024]) for old peers
	Selector       IPsecSelector `json:"selector"`
	DPD            IPsecDPD      `json:"dpd"` // Dead Peer Detection
}

// IPsecDPD - Dead Peer Detection configuration
type IPsecDPD struct {
	Action  string `json:"action"`  // "restart", "clear", "hold"
	Delay   uint32 `json:"delay"`   // Seconds between DPD checks
	Timeout uint32 `json:"timeout"` // Timeout for DPD response
}

// IPsecTunnel - IPsec tunnel state (for GET operations)
type IPsecTunnel struct {
	IPsecTunnelMod
	State        string    `json:"state"` // "down", "connecting", "up"
	InstalledAt  time.Time `json:"installedAt"`
	BytesIn      uint64    `json:"bytesIn"`
	BytesOut     uint64    `json:"bytesOut"`
	PacketsIn    uint64    `json:"packetsIn"`
	PacketsOut   uint64    `json:"packetsOut"`
	LastRekeyAt  time.Time `json:"lastRekeyAt"`
	SAsInstalled int       `json:"sasInstalled"`
}

// IPsecPeerConfig - Generated strongSwan configuration for the remote peer
// of a tunnel (mirrored conn block + secrets entry)
type IPsecPeerConfig struct {
	TunnelName   string `json:"tunnelName"`
	IPsecConf    string `json:"ipsecConf"`
	IPsecSecrets string `json:"ipsecSecrets"`
	Notes        string `json:"notes"`
}

// IPsecSA - Security Association state
type IPsecSA struct {
	SPI            string    `json:"spi"`
	TunnelName     string    `json:"tunnelName"`
	Direction      string    `json:"direction"` // "in" or "out"
	LocalIP        string    `json:"localIp"`
	RemoteIP       string    `json:"remoteIp"`
	Encryption     string    `json:"encryption"`
	Integrity      string    `json:"integrity"`
	State          string    `json:"state"` // "active", "expired", "rekeying"
	BytesIn        uint64    `json:"bytesIn"`
	BytesOut       uint64    `json:"bytesOut"`
	PacketsIn      uint64    `json:"packetsIn"`
	PacketsOut     uint64    `json:"packetsOut"`
	CreatedAt      time.Time `json:"createdAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
	SequenceNumber uint64    `json:"sequenceNumber"`
	ReplayWindow   uint32    `json:"replayWindow"`
}

// IPsecStats - Aggregated IPsec statistics
type IPsecStats struct {
	TotalTunnels    int       `json:"totalTunnels"`
	TunnelsUp       int       `json:"tunnelsUp"`
	TunnelsDown     int       `json:"tunnelsDown"`
	TotalSAs        int       `json:"totalSas"`
	TotalBytesIn    uint64    `json:"totalBytesIn"`
	TotalBytesOut   uint64    `json:"totalBytesOut"`
	TotalPacketsIn  uint64    `json:"totalPacketsIn"`
	TotalPacketsOut uint64    `json:"totalPacketsOut"`
	EncryptErrors   uint64    `json:"encryptErrors"`
	DecryptErrors   uint64    `json:"decryptErrors"`
	AuthErrors      uint64    `json:"authErrors"`
	ReplayErrors    uint64    `json:"replayErrors"`
	SeqOverflows    uint64    `json:"seqOverflows"`
	LastUpdated     time.Time `json:"lastUpdated"`
}

// IPsec Certificate Management

// IPsecCertificateMod - Certificate upload request
type IPsecCertificateMod struct {
	Name           string `json:"name"`
	CertificatePEM string `json:"certificate"`
	PrivateKeyPEM  string `json:"privateKey"`
	Passphrase     string `json:"passphrase,omitempty"`
	Description    string `json:"description,omitempty"`
}

// IPsecCertificate - Certificate information (no private key in responses)
type IPsecCertificate struct {
	Name        string    `json:"name"`
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	Serial      string    `json:"serial"`
	NotBefore   time.Time `json:"notBefore"`
	NotAfter    time.Time `json:"notAfter"`
	SAN         []string  `json:"san"`
	KeyUsage    []string  `json:"keyUsage"`
	InstalledAt time.Time `json:"installedAt"`
	Description string    `json:"description,omitempty"`
}

// IPsecCertValidation - Certificate validation result
type IPsecCertValidation struct {
	Valid        bool      `json:"valid"`
	Errors       []string  `json:"errors,omitempty"`
	Warnings     []string  `json:"warnings,omitempty"`
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	NotBefore    time.Time `json:"notBefore"`
	NotAfter     time.Time `json:"notAfter"`
	KeyAlgorithm string    `json:"keyAlgorithm"`
	KeySize      int       `json:"keySize"`
}

// IPsecCACertificateMod - CA certificate upload request
type IPsecCACertificateMod struct {
	Name           string `json:"name"`
	CertificatePEM string `json:"certificate"`
	Description    string `json:"description,omitempty"`
}

// IPsecCACertificate - CA certificate information
type IPsecCACertificate struct {
	Name        string    `json:"name"`
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	Serial      string    `json:"serial"`
	NotBefore   time.Time `json:"notBefore"`
	NotAfter    time.Time `json:"notAfter"`
	InstalledAt time.Time `json:"installedAt"`
	Description string    `json:"description,omitempty"`
}

// ApiKeyEntry - API key entry with all fields including the secret hash
type ApiKeyEntry struct {
	KeyID   string `json:"key_id"`
	KeyHash string `json:"-"`
	// ApiKey carries caller-supplied key material on create, for importing a
	// tenant whose key was minted elsewhere. Empty on the primary path, where
	// the gateway mints the key itself.
	//
	// Write-only, and `json:"-"` rather than a write-only convention: the REST
	// layer copies it in from the request body explicitly, so no marshalling
	// path can return it in a response, a listing or a log line by accident.
	ApiKey        string     `json:"-"`
	TenantID      string     `json:"tenant_id"`
	Name          string     `json:"name"`
	AllowedModels []string   `json:"allowed_models"`
	RateLimitRPS  int        `json:"rate_limit_rps"`
	BurstSize     int        `json:"burst_size"`
	TokensPerMin  int        `json:"tokens_per_min"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	Enabled       bool       `json:"enabled"`
	// ClientOpID is the caller's operation id for an idempotent create: a
	// retry carrying the same id converges on the same row. Empty when the
	// caller sent none.
	ClientOpID string `json:"client_op_id,omitempty"`
	// The key's class fields; they can only narrow its tenant's.
	AIClassPolicy
}

// ApiKeyCreated is what a create answers: the one delivery of the secret
// (empty for an imported key), the key's id, and whether the row was made
// by an earlier request with the same client_op_id, in which case the
// secret was minted again and the earlier one no longer authenticates.
type ApiKeyCreated struct {
	RawKey string
	KeyID  string
	Reused bool
}

// ApiKeyPatch names the fields of a key a PATCH changes. A nil field is
// left as it is; the fields named are applied in one transaction.
type ApiKeyPatch struct {
	AllowedModels []string
	Enabled       *bool
	RateLimitRPS  *int
	BurstSize     *int
	TokensPerMin  *int
	Class         AIClassPatch
}

// IsZero reports whether the patch names no field.
func (p ApiKeyPatch) IsZero() bool {
	return p.AllowedModels == nil && p.Enabled == nil &&
		p.RateLimitRPS == nil && p.BurstSize == nil && p.TokensPerMin == nil &&
		p.Class.IsZero()
}

// ApiKeySummary - API key summary without the secret hash
type ApiKeySummary struct {
	KeyID         string     `json:"key_id"`
	TenantID      string     `json:"tenant_id"`
	Name          string     `json:"name"`
	AllowedModels []string   `json:"allowed_models"`
	RateLimitRPS  int        `json:"rate_limit_rps"`
	BurstSize     int        `json:"burst_size"`
	TokensPerMin  int        `json:"tokens_per_min"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	Enabled       bool       `json:"enabled"`
	// ClientOpID as on ApiKeyEntry: lets an operator find the row a create
	// whose answer was lost left behind.
	ClientOpID string `json:"client_op_id,omitempty"`
	// The key's class fields; they can only narrow its tenant's.
	AIClassPolicy
}

// TenantModelRateLimit - one model's token quota inside a tenant's rate
// limit configuration
type TenantModelRateLimit struct {
	Model        string `json:"model"`
	TokensPerMin int    `json:"tokens_per_min"`
}

// TenantRateLimitEntry - per-tenant rate limit configuration with metadata
type TenantRateLimitEntry struct {
	TenantID     string `json:"tenant_id"`
	RPS          int    `json:"rps"`
	TokensPerMin int    `json:"tokens_per_min"`
	// BurstPct is the tenant's token-bucket capacity as a percentage of
	// TokensPerMin: how much of a minute's quota a fully idle tenant may
	// spend at once. Zero means the tenant has no override and the
	// process-wide default (LLB_AI_QUOTA_BURST_PCT, itself defaulting to
	// 100) applies.
	BurstPct    int                    `json:"burst_pct"`
	ModelLimits []TenantModelRateLimit `json:"model_limits,omitempty"`
	UpdatedAt   time.Time              `json:"updated_at"`
	// The tenant's class fields.
	AIClassPolicy
}

// UserModelRateLimit - one model's token quota inside a user's rate limit
// configuration (ladder level 1, per-model dimension)
type UserModelRateLimit struct {
	Model        string `json:"model"`
	TokensPerMin int    `json:"tokens_per_min"`
}

// UserRateLimitEntry - explicit per-user rate limit configuration inside a
// tenant (QoS ladder level 1). A zero field constrains nothing and falls
// through the ladder; an entry whose limit fields are all zero is rejected
// at validation, so a stored row always decides something.
type UserRateLimitEntry struct {
	TenantID     string               `json:"tenant_id"`
	UserID       string               `json:"user_id"`
	RPS          int                  `json:"rps"`
	BurstSize    int                  `json:"burst_size"`
	TokensPerMin int                  `json:"tokens_per_min"`
	ModelLimits  []UserModelRateLimit `json:"model_limits,omitempty"`
	UpdatedAt    time.Time            `json:"updated_at"`
}

// Rate-limit defaults scopes (RateLimitDefaultsEntry.Scope). A 'rule' row
// overrides the 'global' row for traffic on that service; both sit below
// every explicit per-user / per-tenant row in the ladder.
const (
	RateLimitScopeGlobal = "global"
	RateLimitScopeRule   = "rule"
)

// RateLimitDefaultsEntry - QoS ladder level 3: the limits an identity gets
// when no explicit row names it. DefaultUserRPS/TPM bound each user that has
// no user_rate_limits row; DefaultTenantRPS/TPM bound each tenant without a
// tenant_rate_limits row. VipSharedRPS/TPM arm the opt-in per-service shared
// bucket: the request side (RPS) bounds keyless traffic on none-mode
// services; the token side (TPM) is charged by every token-metered response
// sharing the service — credentialed and keyless alike, exact usage at
// settle. Keyless requests carry no pre-admission reservation: the bucket's
// debt denies the NEXT keyless admission once spend crosses the bound.
// Zero = that dimension has no default (fall through to unlimited).
type RateLimitDefaultsEntry struct {
	Scope            string    `json:"scope"`                // "global" or "rule"
	RuleIdent        string    `json:"rule_ident,omitempty"` // service identity for scope "rule"; "" for global
	DefaultUserRPS   int       `json:"default_user_rps"`
	DefaultUserTPM   int       `json:"default_user_tpm"`
	DefaultTenantRPS int       `json:"default_tenant_rps"`
	DefaultTenantTPM int       `json:"default_tenant_tpm"`
	VipSharedRPS     int       `json:"vip_shared_rps"`
	VipSharedTPM     int       `json:"vip_shared_tpm"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// KvExactBindingMod - persisted form of one rule's KV-exact binding: the
// composed model-profile + engine-contract identity, its rule-scoped
// binding generation, the full binding digest, and the highest generation
// ever allocated for the rule (so a restarted allocator never reuses a
// generation that may still be in flight).
type KvExactBindingMod struct {
	// RuleIdent identifies the bound load-balancer rule (its stable id).
	RuleIdent string `json:"ruleIdent"`
	// ModelProfileID/ModelProfileGen reference exactly one ModelPromptProfile
	// at exactly one registry generation (scalars by schema).
	ModelProfileID  string `json:"modelProfileId"`
	ModelProfileGen uint64 `json:"modelProfileGen"`
	// EngineContractID/EngineContractGen reference exactly one engine
	// contract at exactly one generation (scalars by schema).
	EngineContractID  string `json:"engineContractId"`
	EngineContractGen uint64 `json:"engineContractGen"`
	// AttestationPolicyGen versions the attestation policy the binding was
	// admitted under.
	AttestationPolicyGen uint32 `json:"attestationPolicyGen"`
	// RequiredEvidenceLevel is the support-catalog evidence level this
	// binding requires of its engine tuple.
	RequiredEvidenceLevel string `json:"requiredEvidenceLevel"`
	// ConsensusPolicy names the endpoint-consensus policy.
	ConsensusPolicy string `json:"consensusPolicy"`
	// BindingGen is the rule-scoped monotonic data-plane generation (0 is
	// reserved and never a valid generation).
	BindingGen uint32 `json:"bindingGen"`
	// BindingDigest is the full digest over the composed binding identity.
	// It, not BindingGen, is the identity proof.
	BindingDigest string `json:"bindingDigest"`
	// MaxAllocatedGen is the highest BindingGen the rule's allocator has
	// handed out; restore resumes allocation above it.
	MaxAllocatedGen uint32 `json:"maxAllocatedGen"`
}

// KvExactStatusMod - resolved KV-exact composition status of one rule. A
// DEDICATED read model, deliberately not the LoadbalanceEntry: status echoed
// from a GET must never be replayable into a POST as configuration. Every
// identity field is a scalar — one rule composes exactly one model profile
// with exactly one engine contract at exactly one generation each.
type KvExactStatusMod struct {
	// RuleIdentity is the rule's stable opaque id.
	RuleIdentity string `json:"ruleIdentity"`
	// ModelName/EngineFamily identify what the rule serves and through which
	// KV-event engine family (effective value; "" resolves to vllm).
	ModelName    string `json:"modelName"`
	EngineFamily string `json:"engineFamily"`
	// ApiMode is the rule's effective KV-exact API surface declaration.
	ApiMode string `json:"apiMode"`
	// ModelProfileID/ModelProfileGen reference the bound ModelPromptProfile
	// (empty/0 on a legacy profile-less rule).
	ModelProfileID  string `json:"modelProfileId,omitempty"`
	ModelProfileGen uint64 `json:"modelProfileGen,omitempty"`
	// EngineContractID/EngineContractGen reference the bound engine contract
	// (empty/0 on a legacy profile-less rule).
	EngineContractID  string `json:"engineContractId,omitempty"`
	EngineContractGen uint64 `json:"engineContractGen,omitempty"`
	// BindingGen/BindingDigest are the rule's current composed-binding
	// data-plane generation and its identity-proving digest (0/"" legacy).
	BindingGen    uint32 `json:"bindingGen,omitempty"`
	BindingDigest string `json:"bindingDigest,omitempty"`
	// HashContractID names the block-hash contract the rule's data plane
	// computes with (the effective kvHashAlgo).
	HashContractID string `json:"hashContractId"`
	// WireSchemaID/PdDialectID are engine-contract identities; empty until an
	// engine-contract registry serves them.
	WireSchemaID string `json:"wireSchemaId,omitempty"`
	PdDialectID  string `json:"pdDialectId,omitempty"`
	// RequiredEvidenceLevel is the support-catalog evidence level the
	// binding requires of its engine tuple ("" on legacy rules).
	RequiredEvidenceLevel string `json:"requiredEvidenceLevel,omitempty"`
	// DesiredState/EnforcedState report the rule's position on the
	// attestation ladder. A legacy profile-less rule reports
	// LEGACY_ACTIVE_UNATTESTED on both; a strict rule reports its validated
	// desired state and the honestly-pending enforced state until the
	// data-plane contract word and the attestation controller enforce it.
	DesiredState  string `json:"desiredState"`
	EnforcedState string `json:"enforcedState"`
	// ReasonCodes are bounded typed reasons explaining EnforcedState.
	ReasonCodes []string `json:"reasonCodes,omitempty"`
	// Enforcement is the data-plane enforcement position of a strict rule
	// (absent on legacy rules): the Go deny-set fence, the last recorded
	// enforcement fault, and the last full contract-word ACK.
	Enforcement *KvExactEnforcement `json:"enforcement,omitempty"`
}

// KvExactEnforcement - the enforcement half of a strict rule's status: what
// the control plane wants vs what the data plane provably enforces.
type KvExactEnforcement struct {
	Desired  string `json:"desired"`
	Enforced string `json:"enforced"`
	// LastAckAt is the RFC3339 time of the last full contract-word ACK
	// (readback + binding-digest halves both verified); empty before the
	// first ACK after registration or restart.
	LastAckAt string `json:"lastAckAt,omitempty"`
	// Fault is the last enforcement fault reason ("" = none).
	Fault string `json:"fault,omitempty"`
	// GoFenced reports the authoritative tokenize-bridge deny-set fence.
	GoFenced bool `json:"goFenced"`
}

// AiModelProfileMod - one published model-prompt profile as the discovery
// read model. A DEDICATED read-only projection of the registry entry:
// artifact locator paths, the registry root, and every other host-filesystem
// detail are deliberately absent — the sha256 digests are the only artifact
// identities a client gets. Presence conveys validity by construction
// (publication is all-or-nothing), so the model carries no availability
// state.
type AiModelProfileMod struct {
	// ProfileID is the registry key (a single path-safe segment).
	ProfileID string `json:"profileId"`
	// Gen is the registry generation this entry was published at.
	Gen uint64 `json:"gen"`
	// BaseModel is the served base-model identity.
	BaseModel string `json:"baseModel"`
	// AliasPolicy is base_model_only or list; AllowedAliases lists the
	// additionally served model names (only with AliasPolicy list).
	AliasPolicy    string   `json:"aliasPolicy"`
	AllowedAliases []string `json:"allowedAliases,omitempty"`
	// SupportedApis declares the request surfaces (completions/chat).
	SupportedApis []string `json:"supportedApis"`
	// SupportedFeatures/ExcludedFeatures form the request-feature matrix.
	SupportedFeatures []string `json:"supportedFeatures,omitempty"`
	ExcludedFeatures  []string `json:"excludedFeatures,omitempty"`
	// TokenizerRevision is informational provenance ("" = not recorded).
	TokenizerRevision string `json:"tokenizerRevision,omitempty"`
	// TokenizerSha256 pins the tokenizer artifact bytes (always present —
	// the registry refuses to publish without a verified tokenizer).
	TokenizerSha256 string `json:"tokenizerSha256"`
	// TemplateSha256/TemplateContentFormat describe the bound chat template
	// (empty when none is bound).
	TemplateSha256        string `json:"templateSha256,omitempty"`
	TemplateContentFormat string `json:"templateContentFormat,omitempty"`
	// Renderer/Oracle identify the serving-path renderer and the parity
	// oracle the rendered bytes are attested against (empty = undeclared).
	RendererEngine  string `json:"rendererEngine,omitempty"`
	RendererVersion string `json:"rendererVersion,omitempty"`
	OracleEngine    string `json:"oracleEngine,omitempty"`
	OracleVersion   string `json:"oracleVersion,omitempty"`
}

// AiModelProfileRegistryMod - the published registry generation as the
// discovery envelope. Generation 0 with an empty Profiles slice is the
// documented no-registry-published (legacy-mode) answer, not an error.
type AiModelProfileRegistryMod struct {
	// RegistryGeneration is the monotonic generation number (0 = none).
	RegistryGeneration uint64 `json:"registryGeneration"`
	// SetDigest is the digest over the generation's profile documents and
	// verified artifact bytes ("" at generation 0).
	SetDigest string `json:"setDigest,omitempty"`
	// Profiles is every published profile ordered by ProfileID ascending.
	Profiles []AiModelProfileMod `json:"profiles"`
}
