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
package loxinlp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	cmn "github.com/loxilb-io/loxilb/common"
	tk "github.com/loxilb-io/loxilb/internal/tk"
	opt "github.com/loxilb-io/loxilb/options"
	"github.com/loxilb-io/loxilb/pkg/snapshot"
	"github.com/loxilb-io/loxilb/pkg/utils"
	nlp "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	IfOperUnknown uint8 = iota
	IfOperNotPresent
	IfOperDown
	IfOperLowerLayerDown
	IfOperTesting
	IfOperDormant
	IfOperUp
)

type AddrUpdateCh struct {
	FromAUCh   chan nlp.AddrUpdate
	FromAUDone chan struct{}
}
type LinkUpdateCh struct {
	FromLUCh   chan nlp.LinkUpdate
	FromLUDone chan struct{}
}
type NeighUpdateCh struct {
	FromNUCh   chan nlp.NeighUpdate
	FromNUDone chan struct{}
}
type RouteUpdateCh struct {
	FromRUCh   chan nlp.RouteUpdate
	FromRUDone chan struct{}
}

const (
	IfTypeReal uint8 = iota
	IfTypeSubIntf
	IfTypeBond
	IfTypeBridge
	IfTypeVxlan
)

type Intf struct {
	dev            string
	state          bool
	configApplied  bool
	needRouteApply bool
}

type NlH struct {
	AddrUpdateCh
	LinkUpdateCh
	NeighUpdateCh
	RouteUpdateCh
	IMap      map[string]Intf
	BlackList string
	BLRgx     *regexp.Regexp
	WhiteList string
	WLRgx     *regexp.Regexp
}

var (
	skipIfRoute bool
	hooks       cmn.NetHookInterface
)

func NlpRegister(hook cmn.NetHookInterface) {
	hooks = hook
}

// The --blacklist / --whitelist interface filter lives apart from the netlink
// handle: with --nonlp there is no handle, yet the periodic L3 reconciliation
// still asks which interfaces it may sync.
var (
	intfBlackList = regexp.MustCompile("none")
	intfWhiteList *regexp.Regexp // nil when the whitelist is "none"
)

// NlpSetIntfFilter installs the interface filter. Call it once at start-up,
// before anything reads it.
func NlpSetIntfFilter(blackList, whitelist string) {
	intfBlackList = regexp.MustCompile(blackList)
	intfWhiteList = nil
	if whitelist != "none" {
		intfWhiteList = regexp.MustCompile(whitelist)
	}
}

func NlpIsBlackListedIntf(name string, masterIdx int) bool {
	if intfWhiteList != nil {
		return !intfWhiteList.MatchString(name)
	}
	return name == "lo" || intfBlackList.MatchString(name)
}

func applyAllConfig(name string) bool {

	command := "loxicmd apply --per-intf " + name + " -c " + opt.Opts.ConfigPath + "/ipconfig/"
	cmd := exec.Command("bash", "-c", command)
	output, err := cmd.Output()
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to apply Route Config for %s: %v\n", name, err)
		return false
	}
	fmt.Printf("%v\n", string(output))
	return true
}

func applyLoadBalancerConfig() bool {
	var resp struct {
		Attr []cmn.LbRuleMod `json:"lbAttr"`
	}
	dpath := opt.Opts.ConfigPath + "/lbconfig.txt"
	byteBuf, err := os.ReadFile(dpath)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to read LB Config file: %v\n", err)
		return false
	}

	// Unmarshal to Json
	if err := json.Unmarshal(byteBuf, &resp); err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to Unmarshal File: %v\n", err)
		return false
	}
	for _, lb := range resp.Attr {
		replaySavedLbRule(dropRetiredLbKeys(&lb))
	}
	return true
}

func applySessionConfig() bool {
	var resp struct {
		Attr []cmn.SessionMod `json:"sessionAttr"`
	}
	dpath := opt.Opts.ConfigPath + "/sessionconfig.txt"
	byteBuf, err := os.ReadFile(dpath)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to read Session Config file: %v\n", err)
		return false
	}

	// Unmarshal to Json
	if err := json.Unmarshal(byteBuf, &resp); err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to Unmarshal File: %v\n", err)
		return false
	}
	for _, session := range resp.Attr {
		hooks.NetSessionAdd(&session)
	}
	return true
}

func applyUlClConfig() bool {
	var resp struct {
		Attr []cmn.SessionUlClMod `json:"ulclAttr"`
	}
	dpath := opt.Opts.ConfigPath + "/sessionulclconfig.txt"
	byteBuf, err := os.ReadFile(dpath)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to read UlCl Config file: %v\n", err)
		return false
	}

	// Unmarshal to Json
	if err := json.Unmarshal(byteBuf, &resp); err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to Unmarshal File: %s\n", err)
		return false
	}
	for _, ulcl := range resp.Attr {
		hooks.NetSessionUlClAdd(&ulcl)
	}
	return true
}

func applyFWConfig() bool {
	var resp struct {
		Attr []cmn.FwRuleMod `json:"fwAttr"`
	}
	dpath := opt.Opts.ConfigPath + "/FWconfig.txt"
	byteBuf, err := os.ReadFile(dpath)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to read FW Config file: %v\n", err)
		return false
	}

	// Unmarshal to Json
	if err := json.Unmarshal(byteBuf, &resp); err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to Unmarshal File: %v\n", err)
		return false
	}
	for _, fw := range resp.Attr {
		hooks.NetFwRuleAdd(&fw)
	}
	return true
}

// applyIPFilterConfig restores ipfilter whitelist/blacklist rules at boot.
// Without this, ipfilter state is memory+map only and silently lost across a
// daemon restart (reported empty AND unenforced).
func applyIPFilterConfig() bool {
	var resp struct {
		Attr []cmn.IPFilterMod `json:"ipFilterAttr"`
	}
	dpath := opt.Opts.ConfigPath + "/IPFilterconfig.txt"
	byteBuf, err := os.ReadFile(dpath)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to read IPFilter Config file: %v\n", err)
		return false
	}

	if err := json.Unmarshal(byteBuf, &resp); err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to Unmarshal File: %v\n", err)
		return false
	}
	for i := range resp.Attr {
		if _, err := hooks.NetIPFilterAdd(&resp.Attr[i]); err != nil {
			tk.LogIt(tk.LogError, "nlp: Failed to restore ipfilter rule %s %s: %v\n",
				resp.Attr[i].FilterType, resp.Attr[i].CIDR, err)
		}
	}
	return true
}

// applySecurityRateConfig restores the unified security-rate (SYN/conn/UDP
// flood) configuration at boot. The kernel defaults to protection OFF until
// configured, so without this a restart silently disables tuned protection.
func applySecurityRateConfig() bool {
	var resp struct {
		Attr cmn.SecurityRateConfig `json:"securityrateAttr"`
	}
	dpath := opt.Opts.ConfigPath + "/SecurityRateconfig.txt"
	byteBuf, err := os.ReadFile(dpath)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to read SecurityRate Config file: %v\n", err)
		return false
	}

	if err := json.Unmarshal(byteBuf, &resp); err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to Unmarshal File: %v\n", err)
		return false
	}
	if _, err := hooks.NetSecurityRateSet(&resp.Attr); err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to restore securityrate config: %v\n", err)
		return false
	}
	return true
}

func applyEPConfig() bool {
	var resp struct {
		Attr []cmn.EndPointMod `json:"Attr"`
	}
	dpath := opt.Opts.ConfigPath + "/EPconfig.txt"
	byteBuf, err := os.ReadFile(dpath)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to read EP Config File: %v\n", err)
		return false
	}

	// Unmarshal to Json
	if err := json.Unmarshal(byteBuf, &resp); err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to Unmarshal File: %v\n", err)
		return false
	}
	for _, ep := range resp.Attr {
		hooks.NetEpHostAdd(&ep)
	}
	return true
}

func ApplyBFDConfig() bool {
	var resp struct {
		Attr []cmn.BFDMod `json:"Attr"`
	}
	dpath := opt.Opts.ConfigPath + "/BFDconfig.txt"
	byteBuf, err := os.ReadFile(dpath)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to read BFD Config File: %v\n", err)
		return false
	}

	// Unmarshal to Json
	if err := json.Unmarshal(byteBuf, &resp); err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to Unmarshal File: %v\n", err)
		return false
	}
	ok := true
	for _, bfd := range resp.Attr {
		if _, err := hooks.NetBFDAdd(&bfd); err != nil {
			tk.LogIt(tk.LogError, "nlp: legacy BFD apply failed: %v\n", err)
			ok = false
		}
	}
	return ok
}

// Only the explicit compat fallback may replay BFD after snapshot failure.
// CISpawn initializes its store concurrently with NLP, so wait for that store
// while the boot write gate is still held rather than race a late replay with
// operator writes. Partial/complete snapshot paths never call this function.
func applyFallbackBFDConfig() {
	if _, err := os.Stat(opt.Opts.ConfigPath + "/BFDconfig.txt"); err != nil {
		return
	}
	for attempt := 0; attempt < bootRetries; attempt++ {
		_, err := hooks.NetBFDGet()
		if err == nil {
			ApplyBFDConfig()
			return
		}
		if !errors.Is(err, cmn.ErrBFDUnavailable) {
			tk.LogIt(tk.LogError, "nlp: legacy BFD not available: %v\n", err)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	tk.LogIt(tk.LogError, "nlp: legacy BFD store did not initialize during compat fallback\n")
}

func applyRoutes(name string) {
	tk.LogIt(tk.LogDebug, "nlp: Applying Route Config for %s \n", name)
	command := "loxicmd apply --per-intf " + name + " -r -c " + opt.Opts.ConfigPath + "/ipconfig/"
	cmd := exec.Command("bash", "-c", command)
	output, err := cmd.Output()
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to apply Route Config for %s: %v\n", name, err)
		return
	}
	fmt.Printf("%v\n", string(output))
}

func applyConfigMap(name string, state bool, add bool) {
	var configApplied bool
	var needRouteApply bool
	dpath := opt.Opts.ConfigPath + "/ipconfig/"

	if _, err := os.Stat(dpath); errors.Is(err, os.ErrNotExist) {
		return
	}
	if add {
		if _, ok := nNl.IMap[name]; ok {
			configApplied = nNl.IMap[name].configApplied
			if !nNl.IMap[name].configApplied {
				tk.LogIt(tk.LogDebug, "nlp: Applying Config for %s \n", name)
				if applyAllConfig(name) {
					configApplied = true
					tk.LogIt(tk.LogDebug, "nlp: Applied Config for %s \n", name)
				} else {
					configApplied = false
					tk.LogIt(tk.LogError, "nlp: Applied Config for %s - FAILED\n", name)
				}
				nNl.IMap[name] = Intf{dev: name, state: state, configApplied: configApplied, needRouteApply: false}
			} else if nNl.IMap[name].state != state {
				needRouteApply = nNl.IMap[name].needRouteApply
				if state && nNl.IMap[name].needRouteApply {
					applyRoutes(name)
					needRouteApply = false
				} else if !state {
					needRouteApply = true
					tk.LogIt(tk.LogDebug, "nlp: Route Config for %s will be tried\n", name)
				}
				nNl.IMap[name] = Intf{dev: name, state: state, configApplied: configApplied, needRouteApply: needRouteApply}
			}
			tk.LogIt(tk.LogDebug, "nlp: ConfigMap for %s : %v \n", name, nNl.IMap[name])
		} else {
			tk.LogIt(tk.LogDebug, "nlp: Applying Config for %s \n", name)
			if applyAllConfig(name) {
				configApplied = true
				tk.LogIt(tk.LogDebug, "nlp: Applied Config for %s \n", name)
			} else {
				configApplied = false
				tk.LogIt(tk.LogError, "nlp: Applied Config for %s - FAILED\n", name)
			}
			nNl.IMap[name] = Intf{dev: name, state: state, configApplied: configApplied}
		}
	} else {
		delete(nNl.IMap, name)
	}
}

func AddFDBNoHook(macAddress, ifName string) error {
	MacAddress, err := net.ParseMAC(macAddress)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: MacAddress Parse %s Fail\n", macAddress)
		return err
	}
	IfName, err := nlp.LinkByName(ifName)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Port %s find Fail\n", ifName)
		return err
	}

	// Make Neigh
	neigh := nlp.Neigh{
		Family:       syscall.AF_BRIDGE,
		HardwareAddr: MacAddress,
		LinkIndex:    IfName.Attrs().Index,
		State:        unix.NUD_PERMANENT,
		Flags:        unix.NTF_SELF,
	}
	err = nlp.NeighAppend(&neigh)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: FDB added Fail: %v\n", err)
		return err
	}
	return nil
}

func DelFDBNoHook(macAddress, ifName string) error {
	MacAddress, err := net.ParseMAC(macAddress)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: MacAddress Parse %s Fail\n", macAddress)
		return err
	}
	IfName, err := nlp.LinkByName(ifName)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Port %s find Fail\n", ifName)
		return err
	}

	// Make Neigh
	neigh := nlp.Neigh{
		Family:       syscall.AF_BRIDGE,
		HardwareAddr: MacAddress,
		LinkIndex:    IfName.Attrs().Index,
		State:        unix.NUD_PERMANENT,
		Flags:        unix.NTF_SELF,
	}
	err = nlp.NeighDel(&neigh)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: FDB delete Fail\n")
		return err
	}
	return nil
}

func AddNeighNoHook(address, ifName, macAddress string) error {
	Address := net.ParseIP(address)

	IfName, err := nlp.LinkByName(ifName)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Port %s find Fail\n", ifName)
		return err
	}
	MacAddress, err := net.ParseMAC(macAddress)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: MacAddress Parse %s Fail\n", macAddress)
		return err
	}
	// Make Neigh
	neigh := nlp.Neigh{
		IP:           Address,
		HardwareAddr: MacAddress,
		LinkIndex:    IfName.Attrs().Index,
		State:        unix.NUD_PERMANENT,
	}

	err = nlp.NeighAdd(&neigh)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Neighbor added Fail\n")
		return err
	}
	return nil
}

func DelNeighNoHook(address, ifName string) error {
	Address := net.ParseIP(address)
	IfName, err := nlp.LinkByName(ifName)
	if err != nil {
		nList, err1 := nlp.NeighList(0, 0)
		if err1 != nil {
			tk.LogIt(tk.LogWarning, "nlp: Neighbor List get Failed\n")
			return err1
		}
		for _, n := range nList {
			if n.IP.String() == address {
				nlp.NeighDel(&n)
			}
		}
		return nil
	}

	// Make Neigh
	neigh := nlp.Neigh{
		IP:        Address,
		LinkIndex: IfName.Attrs().Index,
	}
	err = nlp.NeighDel(&neigh)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Neighbor delete Fail\n")
		return err
	}
	return nil
}

func AddVLANNoHook(vlanid int) error {
	// Check Vlan interface has been added.
	// Vlan Name : vlan$vlanid (vlan10, vlan100...)
	VlanName := fmt.Sprintf("vlan%d", vlanid)
	vlan, err := nlp.LinkByName(VlanName)
	if vlan != nil {
		tk.LogIt(tk.LogWarning, "nlp: Vlan Bridge already added\n")
		return errors.New("Vlan Bridge already added")
	}
	if err != nil {
		newBr := &nlp.Bridge{
			LinkAttrs: nlp.LinkAttrs{
				Name: VlanName,
				MTU:  9000, // Static value for VxLAN
			},
		}
		if err := nlp.LinkAdd(newBr); err != nil {
			tk.LogIt(tk.LogWarning, "nlp: Vlan Bridge added Fail\n")
			return err
		}
		nlp.LinkSetUp(newBr)
	}
	return nil
}

func DelVLANNoHook(vlanid int) error {
	VlanName := fmt.Sprintf("vlan%d", vlanid)
	vlanLink, err := nlp.LinkByName(VlanName)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Vlan Bridge get Fail: %s\n", err.Error())
		return err
	}

	if err = nlp.LinkSetDown(vlanLink); err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Vlan Bridge Link Down Fail: %s\n", err.Error())
		return err
	}

	if err = nlp.LinkDel(vlanLink); err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Vlan Bridge delete Fail: %s\n", err.Error())
		return err
	}
	return nil
}

func AddVLANMemberNoHook(vlanid int, intfName string, tagged bool) error {
	var VlanDevName string
	// Check Vlan interface has been added.
	VlanBridgeName := fmt.Sprintf("vlan%d", vlanid)
	VlanLink, err := vlanMemberLinkByName(VlanBridgeName)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Vlan Bridge finding Fail\n")
		return err
	}
	ParentInterface, err := vlanMemberLinkByName(intfName)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Parent interface finding Fail\n")
		return err
	}
	if tagged {
		VlanDevName = fmt.Sprintf("%s.%d", intfName, vlanid)
		VlanDev := &nlp.Vlan{
			LinkAttrs: nlp.LinkAttrs{
				Name:        VlanDevName,
				ParentIndex: ParentInterface.Attrs().Index,
			},
			VlanId: vlanid,
		}
		if err := vlanMemberLinkAdd(VlanDev); err != nil {
			tk.LogIt(tk.LogWarning, "nlp: failed to create VlanDev: [ %v ] with the error: %s\n", VlanDev, err)
			return err
		}
	} else {
		VlanDevName = intfName
	}

	VlanDevNonPointer, _ := vlanMemberLinkByName(VlanDevName)
	parentWasUp := ParentInterface.Attrs().Flags&net.FlagUp != 0
	vlanMemberLinkSetUp(VlanDevNonPointer)
	err = vlanMemberLinkSetMaster(VlanDevNonPointer, VlanLink)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: failed to master: [ %v ] with the error: %s\n", VlanDevNonPointer, err)
		// A failed attach leaves nothing of itself: the sub-interface it
		// created is deleted, and a parent it set up is set down again.
		// A parent that was up before is left up. The attach's error is
		// the one returned; a clean-up that fails is logged.
		if tagged {
			if derr := vlanMemberLinkDel(VlanDevNonPointer); derr != nil {
				tk.LogIt(tk.LogError, "nlp: %s is left behind after the failed attach: %s\n", VlanDevName, derr)
			}
		} else if !parentWasUp {
			if derr := vlanMemberLinkSetDown(VlanDevNonPointer); derr != nil {
				tk.LogIt(tk.LogError, "nlp: %s is left up after the failed attach: %s\n", VlanDevName, derr)
			}
		}
		return err
	}

	return nil
}

func DelVLANMemberNoHook(vlanid int, intfName string, tagged bool) error {
	var VlanDevName string
	VlanName := fmt.Sprintf("vlan%d", vlanid)
	_, err := nlp.LinkByName(VlanName)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Vlan Bridge finding Fail\n")
		return err
	}
	_, err = nlp.LinkByName(intfName)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Parent interface finding Fail\n")
		return err
	}
	if tagged {
		VlanDevName = fmt.Sprintf("%s.%d", intfName, vlanid)
	} else {
		VlanDevName = intfName
	}
	VlanDevNonPointer, err := nlp.LinkByName(VlanDevName)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Vlan interface finding Fail\n")
		return err
	}
	err = nlp.LinkSetNoMaster(VlanDevNonPointer)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: No master fail \n")
		return err
	}
	if tagged {
		err = nlp.LinkDel(VlanDevNonPointer)
		if err != nil {
			tk.LogIt(tk.LogWarning, "nlp: Vlan interface delete Fail\n")
			return err
		}
	}
	return nil
}

// ErrVxLANNoLocalIPv4 marks a VxLAN bridge add refused because the endpoint
// interface has no IPv4 address to source the tunnel from.
var ErrVxLANNoLocalIPv4 = errors.New("endpoint interface has no local IPv4 address")

// AddVxLANBridge creates the VxLAN bridge vxlan<id> on an endpoint interface,
// as AddVxLANBridgeNoHook does, and returns why it could not: an error that
// matches syscall.EEXIST when the bridge exists, syscall.ENODEV when the
// endpoint interface does not, ErrVxLANNoLocalIPv4 when that interface has
// no IPv4 address, and otherwise the error itself. A failed link add returns
// at once.
func AddVxLANBridge(vxlanid int, epIntfName string) error {
	VxlanBridgeName := fmt.Sprintf("vxlan%d", vxlanid)
	if _, err := nlp.LinkByName(VxlanBridgeName); err == nil {
		tk.LogIt(tk.LogWarning, "nlp: Vxlan Bridge Already exists\n")
		return fmt.Errorf("%s already exists: %w", VxlanBridgeName, syscall.EEXIST)
	}
	hwAddr, err := utils.GenerateRandomMAC()
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Error generating hwAddr\n")
		return fmt.Errorf("%s: MAC address generation: %w", VxlanBridgeName, err)
	}
	EndpointInterface, err := nlp.LinkByName(epIntfName)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Endpoint interface finding Fail\n")
		return fmt.Errorf("endpoint interface %s: %w (%w)", epIntfName, syscall.ENODEV, err)
	}
	LocalIPs, err := nlp.AddrList(EndpointInterface, nlp.FAMILY_V4)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Endpoint interface doesn't have Local IP address\n")
		return fmt.Errorf("endpoint interface %s: %w: %w", epIntfName, ErrVxLANNoLocalIPv4, err)
	}
	if len(LocalIPs) == 0 {
		tk.LogIt(tk.LogWarning, "nlp: Endpoint interface doesn't have Local IP address\n")
		return fmt.Errorf("endpoint interface %s: %w", epIntfName, ErrVxLANNoLocalIPv4)
	}
	VxlanDev := &nlp.Vxlan{
		LinkAttrs: nlp.LinkAttrs{
			Name:         VxlanBridgeName,
			MTU:          9000, // Static Value for Vxlan in loxiLB
			HardwareAddr: hwAddr,
		},
		SrcAddr:      LocalIPs[0].IP,
		VtepDevIndex: EndpointInterface.Attrs().Index,
		VxlanId:      vxlanid,
		Port:         8472, // VxLAN default port
		Learning:     true,
	}
	if err := nlp.LinkAdd(VxlanDev); err != nil {
		tk.LogIt(tk.LogWarning, "nlp: failed to create VxlanDev: [ %v ] with the error: %s\n", VxlanDev, err)
		return fmt.Errorf("create %s: %w", VxlanBridgeName, err)
	}
	time.Sleep(1 * time.Second)
	VxlanDevNonPointer, err := nlp.LinkByName(VxlanBridgeName)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: Vxlan Interface create fail: %s\n", err.Error())
		return fmt.Errorf("find %s after create: %w", VxlanBridgeName, err)
	}
	nlp.LinkSetUp(VxlanDevNonPointer)
	return nil
}

func AddVxLANBridgeNoHook(vxlanid int, epIntfName string) int {
	var ret int
	// Check Vlan interface has been added.
	VxlanBridgeName := fmt.Sprintf("vxlan%d", vxlanid)
	_, err := nlp.LinkByName(VxlanBridgeName)
	if err != nil {

		hwAddr, err := utils.GenerateRandomMAC()
		if err != nil {
			tk.LogIt(tk.LogError, "nlp: Error generating hwAddr\n")
			return 403
		}
		EndpointInterface, err := nlp.LinkByName(epIntfName)
		if err != nil {
			tk.LogIt(tk.LogWarning, "nlp: Endpoint interface finding Fail\n")
			return 404
		}
		LocalIPs, err := nlp.AddrList(EndpointInterface, nlp.FAMILY_V4)
		if err != nil || len(LocalIPs) == 0 {
			tk.LogIt(tk.LogWarning, "nlp: Endpoint interface doesn't have Local IP address\n")
			return 403
		}
		VxlanDev := &nlp.Vxlan{
			LinkAttrs: nlp.LinkAttrs{
				Name:         VxlanBridgeName,
				MTU:          9000, // Static Value for Vxlan in loxiLB
				HardwareAddr: hwAddr,
			},
			SrcAddr:      LocalIPs[0].IP,
			VtepDevIndex: EndpointInterface.Attrs().Index,
			VxlanId:      vxlanid,
			Port:         8472, // VxLAN default port
			Learning:     true,
		}
		if err := nlp.LinkAdd(VxlanDev); err != nil {
			tk.LogIt(tk.LogWarning, "nlp: failed to create VxlanDev: [ %v ] with the error: %s\n", VxlanDev, err)
			ret = -1
		}
		time.Sleep(1 * time.Second)
		VxlanDevNonPointer, err := nlp.LinkByName(VxlanBridgeName)
		if err != nil {
			tk.LogIt(tk.LogWarning, "nlp: Vxlan Interface create fail: %s\n", err.Error())
			return -1
		}
		nlp.LinkSetUp(VxlanDevNonPointer)

	} else {
		tk.LogIt(tk.LogWarning, "nlp: Vxlan Bridge Already exists\n")
		return 409
	}

	return ret
}

func DelVxLANNoHook(vxlanid int) int {
	var ret int
	VxlanName := fmt.Sprintf("vxlan%d", vxlanid)
	vxlanLink, err := nlp.LinkByName(VxlanName)
	if err != nil {
		ret = -1
		tk.LogIt(tk.LogWarning, "nlp: Vxlan Bridge get Fail:%s\n", err.Error())
	}
	err = nlp.LinkSetDown(vxlanLink)
	if err != nil {
		ret = -1
		tk.LogIt(tk.LogWarning, "nlp: Vxlan Bridge Link Down Fail:%s\n", err.Error())
	}
	err = nlp.LinkDel(vxlanLink)
	if err != nil {
		ret = -1
		tk.LogIt(tk.LogWarning, "nlp: Vxlan Bridge delete Fail:%s\n", err.Error())
	}

	return ret
}

func GetVxLANPeerNoHook() (map[int][]string, error) {
	ret := map[int][]string{}
	links, err := nlp.LinkList()
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Error in getting device info(%v)\n", err)
		return nil, err
	}

	for _, link := range links {
		if link.Type() == "vxlan" {
			neighs, err := nlp.NeighList(link.Attrs().Index, unix.AF_BRIDGE)
			if err != nil {
				tk.LogIt(tk.LogError, "nlp: Error getting neighbors list %v for intf %s\n",
					err, link.Attrs().Name)
				return nil, err
			}
			for _, neigh := range neighs {
				if neigh.IP != nil {
					ret[link.Attrs().Index] = append(ret[link.Attrs().Index], neigh.IP.String())
				}
			}
		}
	}
	return ret, nil
}

func GetFDBNoHook() ([]map[string]string, error) {
	ret := []map[string]string{}
	links, err := nlp.LinkList()
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Error in getting device info(%v)\n", err)
		return nil, err
	}

	for _, link := range links {
		if link.Attrs().MasterIndex > 0 {
			fdbs, err := nlp.NeighList(link.Attrs().Index, unix.AF_BRIDGE)
			if err != nil {
				tk.LogIt(tk.LogError, "nlp: Error getting fdb list %v for intf %s\n",
					err, link.Attrs().Name)
				return nil, err
			}
			for _, fdb := range fdbs {
				tmpRet := map[string]string{}
				tmpRet["macAddress"] = fdb.HardwareAddr.String()
				tmpRet["dev"] = link.Attrs().Name
				ret = append(ret, tmpRet)
			}
		}
	}
	return ret, nil
}

func AddVxLANPeerNoHook(vxlanid int, PeerIP string) int {
	var ret int
	MacAddress, _ := net.ParseMAC("00:00:00:00:00:00")
	ifName := fmt.Sprintf("vxlan%d", vxlanid)
	IfName, err := nlp.LinkByName(ifName)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: VxLAN %s find Fail\n", ifName)
		return -1
	}
	peerIP := net.ParseIP(PeerIP)
	// Make Peer
	Peer := nlp.Neigh{
		IP:           peerIP,
		Family:       syscall.AF_BRIDGE,
		HardwareAddr: MacAddress,
		LinkIndex:    IfName.Attrs().Index,
		State:        unix.NUD_PERMANENT,
		Flags:        unix.NTF_SELF,
	}
	err = nlp.NeighAppend(&Peer)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: VxLAN Peer added Fail: %v\n", err)
		return -1
	}
	return ret
}

func DelVxLANPeerNoHook(vxlanid int, PeerIP string) int {
	var ret int
	MacAddress, _ := net.ParseMAC("00:00:00:00:00:00")
	ifName := fmt.Sprintf("vxlan%d", vxlanid)
	IfName, err := nlp.LinkByName(ifName)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: VxLAN %s find Fail\n", ifName)
		return -1
	}
	peerIP := net.ParseIP(PeerIP)
	// Make Peer
	Peer := nlp.Neigh{
		IP:           peerIP,
		Family:       syscall.AF_BRIDGE,
		HardwareAddr: MacAddress,
		LinkIndex:    IfName.Attrs().Index,
		State:        unix.NUD_PERMANENT,
		Flags:        unix.NTF_SELF,
	}

	err = nlp.NeighDel(&Peer)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: VxLAN Peer delete Fail\n")
		return -1
	}
	return ret
}

func ModLink(link nlp.Link, add bool) int {
	var ifMac [6]byte
	var ret int
	var err error
	var mod string
	var vid int
	var brLink nlp.Link

	attrs := link.Attrs()
	name := attrs.Name
	idx := attrs.Index

	if len(attrs.HardwareAddr) > 0 {
		copy(ifMac[:], attrs.HardwareAddr[:6])
	}

	mtu := attrs.MTU
	linkState := attrs.Flags&net.FlagUp == 1
	state := uint8(attrs.OperState) != nlp.OperDown
	if add {
		mod = "ADD"
	} else {
		mod = "DELETE"
	}
	tk.LogIt(tk.LogDebug, "nlp: %s dev %v mac(%v) attrs(%v) - info recvd\n", mod, name, ifMac, attrs)

	if _, ok := link.(*nlp.Bridge); ok {

		// centralized bridge-name -> VID resolution
		// via cmn.NetHookInterface (indirects through pkg/loxinet allocator to
		// avoid the pkg/loxinet <-> api/loxinlp import cycle; see 47-02-SUMMARY).
		// ADD paths allocate (or reuse cached); DEL paths lookup-only and
		// silently no-op on never-seen bridges.
		if add {
			var vErr error
			vid, vErr = hooks.NetGetOrAllocBridgeVid(name)
			if vErr != nil {
				tk.LogIt(tk.LogError, "nlp: bridge %s: VID alloc failed: %v\n", name, vErr)
				return -1
			}
		} else {
			var haveVid bool
			vid, haveVid = hooks.NetLookupBridgeVid(name)
			if !haveVid {
				tk.LogIt(tk.LogDebug, "nlp: bridge %s: del for unknown bridge, ignoring\n", name)
				return 0
			}
		}
		if add {
			ret, err = hooks.NetVlanAdd(&cmn.VlanMod{Vid: vid, Dev: name, LinkIndex: idx,
				MacAddr: ifMac, Link: linkState, State: state, Mtu: mtu, TunID: 0})
		} else {
			ret, err = hooks.NetVlanDel(&cmn.VlanMod{Vid: vid})
			if ret == 0 && err == nil {
				// Rename-leak prevention : return the
				// pool slot only after the VlanDel succeeds, so a failing
				// teardown does not orphan the BD mapping.
				if relErr := hooks.NetReleaseBridgeVid(name); relErr != nil {
					tk.LogIt(tk.LogWarning, "nlp: bridge %s: VID release: %v\n", name, relErr)
				}
			}
		}

		if err != nil {
			if !strings.Contains(err.Error(), "exists") {
				tk.LogIt(tk.LogWarning, "nlp: Bridge %v, %d, %v, %v, %v %s failed (%s)\n", name, vid, ifMac, state, mtu, mod, err)
			}
		} else {
			tk.LogIt(tk.LogInfo, "nlp: Bridge %v, %d, %v, %v, %v %s [OK]\n", name, vid, ifMac, state, mtu, mod)
		}

		if (add && (err != nil)) || !add {
			applyConfigMap(name, state, add)
		}
	}

	/* Get bridge detail */
	if attrs.MasterIndex > 0 {
		brLink, err = nlp.LinkByIndex(attrs.MasterIndex)
		if err != nil {
			tk.LogIt(tk.LogError, "nlp: Failed to find bridge link by master: %v\n", err)
			return -1
		}
		// this site may run
		// BEFORE site 1 in netlink replay order (ports dumped before bridges).
		// Helper is idempotent, so first call here + later call at site 1
		// converge on the same VID. DEL path uses lookup-only -- a port leaving
		// an unknown master (bridge never registered) is a no-op.
		mName := brLink.Attrs().Name
		if add {
			var vErr error
			vid, vErr = hooks.NetGetOrAllocBridgeVid(mName)
			if vErr != nil {
				tk.LogIt(tk.LogError, "nlp: port %s master %s: VID alloc failed: %v\n", name, mName, vErr)
				return -1
			}
		} else {
			var haveVid bool
			vid, haveVid = hooks.NetLookupBridgeVid(mName)
			if !haveVid {
				tk.LogIt(tk.LogDebug, "nlp: port %s master %s: del for unknown bridge, ignoring\n", name, mName)
				return 0
			}
		}
	}

	master := ""

	if attrs.MasterIndex > 0 {
		/* Tagged Vlan port */
		if strings.Contains(name, ".") {
			/* Currently, Sub-interfaces can only be part of bridges */
			pname := strings.Split(name, ".")
			if add {
				ret, err = hooks.NetVlanPortAdd(&cmn.VlanPortMod{Vid: vid, Dev: pname[0], Tagged: true})
			} else {
				ret, err = hooks.NetVlanPortDel(&cmn.VlanPortMod{Vid: vid, Dev: pname[0], Tagged: true})
			}
			if err != nil {
				tk.LogIt(tk.LogError, "nlp: TVlan Port %v, v(%v), %v, %v, %v %s failed: %v\n", name, vid, ifMac, state, mtu, mod, err)
			} else {
				tk.LogIt(tk.LogInfo, "nlp: TVlan Port %v, v(%v), %v, %v, %v %s OK\n", name, vid, ifMac, state, mtu, mod)
			}
			applyConfigMap(name, state, add)
			return ret
		} else {
			mif, err := nlp.LinkByIndex(attrs.MasterIndex)
			if err != nil {
				tk.LogIt(tk.LogError, "nlp: Failed to find link by master: %v\n", err)
				return -1
			} else {
				if _, ok := mif.(*nlp.Bond); ok {
					master = mif.Attrs().Name
				}
			}
		}
	}

	/* Physical port/ Bond/ VxLAN */

	real := ""
	pType := cmn.PortReal
	tunId := 0
	tunSrc := net.IPv4zero
	tunDst := net.IPv4zero

	if strings.Contains(name, "ipsec") || strings.Contains(name, "vti") {
		pType = cmn.PortVti
	} else if strings.Contains(name, "wg") {
		pType = cmn.PortWg
	}

	if vxlan, ok := link.(*nlp.Vxlan); ok {
		pType = cmn.PortVxlanBr
		tunId = vxlan.VxlanId
		uif, err := nlp.LinkByIndex(vxlan.VtepDevIndex)
		if err != nil {
			tk.LogIt(tk.LogError, "nlp: Failed to find VxLAN link: %v\n", err)
			return -1
		}
		real = uif.Attrs().Name
		tk.LogIt(tk.LogInfo, "nlp: Port %v, uif %v %s\n", name, real, mod)
	} else if _, ok := link.(*nlp.Bond); ok {
		pType = cmn.PortBond
		tk.LogIt(tk.LogInfo, "nlp: Bond %v, %s\n", name, mod)
	} else if iptun, ok := link.(*nlp.Iptun); ok {
		pType = cmn.PortIPTun
		if iptun.Remote == nil || iptun.Local == nil {
			return -1
		}

		if iptun.Remote.IsUnspecified() || iptun.Local.IsUnspecified() {
			return -1
		}
		tunId = 1 // Just needed internally
		tunDst = iptun.Remote
		tunSrc = iptun.Local
		tk.LogIt(tk.LogInfo, "nlp: IPTun %v (%s:%s), %s\n", name, tunSrc.String(), tunDst.String(), mod)
	} else if vtiTun, ok := link.(*nlp.Vti); ok {
		pType = cmn.PortVti
		if vtiTun.Remote == nil || vtiTun.Local == nil {
			return -1
		}

		if vtiTun.Remote.IsUnspecified() || vtiTun.Local.IsUnspecified() {
			return -1
		}
		tunId = int(vtiTun.OKey)
		tunDst = vtiTun.Remote
		tunSrc = vtiTun.Local
		tk.LogIt(tk.LogInfo, "nlp: VTITun %v (%s:%s), %s\n", name, tunSrc.String(), tunDst.String(), mod)
	} else if master != "" {
		pType = cmn.PortBondSif
	}

	if add {
		ret, err = hooks.NetPortAdd(&cmn.PortMod{Dev: name, LinkIndex: idx, Ptype: pType, MacAddr: ifMac,
			Link: linkState, State: state, Mtu: mtu, Master: master, Real: real,
			TunID: tunId, TunDst: tunDst, TunSrc: tunSrc})
		if err != nil {
			if !strings.Contains(err.Error(), "port exists") {
				tk.LogIt(tk.LogError, "nlp: Port %v, %v, %v, %v add failed (%s)\n", name, ifMac, state, mtu, err)
			}
		} else {
			tk.LogIt(tk.LogInfo, "nlp: Port %v, %v, %v, %v add [OK]\n", name, ifMac, state, mtu)
		}
		applyConfigMap(name, state, add)
	} else if attrs.MasterIndex == 0 {
		ret, err = hooks.NetPortDel(&cmn.PortMod{Dev: name, Ptype: pType, LinkIndex: idx})
		if err != nil {
			tk.LogIt(tk.LogError, "nlp: Port %v, %v, %v, %v delete failed (%s)\n", name, ifMac, state, mtu, err)
		} else {
			tk.LogIt(tk.LogInfo, "nlp: Port %v, %v, %v, %v delete [OK]\n", name, ifMac, state, mtu)
		}

		applyConfigMap(name, state, add)
		return ret
	}

	/* Untagged vlan ports */
	if attrs.MasterIndex > 0 && master == "" {
		if add {
			ret, err = hooks.NetVlanPortAdd(&cmn.VlanPortMod{Vid: vid, Dev: name, Tagged: false})
		} else {
			ret, err = hooks.NetVlanPortDel(&cmn.VlanPortMod{Vid: vid, Dev: name, Tagged: false})
		}
		if err != nil {
			tk.LogIt(tk.LogError, "nlp: Vlan(%v) Port %v, %v, %v, %v %s failed: %v\n", vid, name, ifMac, state, mtu, mod, err)
		} else {
			tk.LogIt(tk.LogInfo, "nlp: Vlan(%v) Port %v, %v, %v, %v %s [OK]\n", vid, name, ifMac, state, mtu, mod)
		}
		if (add && (err != nil)) || !add {
			applyConfigMap(name, state, add)
		}
	}
	return ret
}

func AddAddr(addr nlp.Addr, link nlp.Link) int {
	var ret int

	attrs := link.Attrs()
	name := attrs.Name
	ipStr := (addr.IPNet).String()

	ret, err := hooks.NetAddrAdd(&cmn.IPAddrMod{Dev: name, IP: ipStr})
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: IPv4 Address %v Port %v failed %v\n", ipStr, name, err)
		ret = -1
	} else {
		tk.LogIt(tk.LogInfo, "nlp: IPv4 Address %v Port %v added\n", ipStr, name)
	}
	return ret
}

// AddIfaceAddr adds an address to an interface, as AddAddrNoHook does, and
// returns the error itself: a netlink error keeps its errno
// (syscall.EEXIST when the interface already holds the address), an address
// that does not parse is a cmn.ValidationError, and an interface the kernel
// does not know goes to the datapath hook, whose error is returned as it is.
func AddIfaceAddr(address, ifName string) error {
	IfName, err := nlp.LinkByName(ifName)
	if err != nil {
		if _, err := hooks.NetAddrAdd(&cmn.IPAddrMod{Dev: ifName, IP: address}); err != nil {
			tk.LogIt(tk.LogWarning, "nlp: Hook IPv4 Address %v Port %v Add Fail\n", address, ifName)
			return fmt.Errorf("add %s to %s in the datapath: %w", address, ifName, err)
		}
		return nil
	}
	Address, err := nlp.ParseAddr(address)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: IPv4 Address %s Parse Fail\n", address)
		return cmn.NewValidationError("ipAddress", "invalid address %q: %v", address, err)
	}
	if err := nlp.AddrAdd(IfName, Address); err != nil {
		tk.LogIt(tk.LogWarning, "nlp: IPv4 Address %v Port %v added Fail\n", address, ifName)
		return fmt.Errorf("add %s to %s: %w", address, ifName, err)
	}
	// Check if link is down. If link is down, bring it up
	if IfName.Attrs().OperState == nlp.OperDown {
		if err := nlp.LinkSetUp(IfName); err != nil {
			tk.LogIt(tk.LogWarning, "nlp: IPv4 Address %v Port %v Link Up Fail\n", address, ifName)
			return fmt.Errorf("set %s up: %w", ifName, err)
		}
	}
	return nil
}

func AddAddrNoHook(address, ifName string) int {
	var ret int
	IfName, err := nlp.LinkByName(ifName)
	if err != nil {
		_, err := hooks.NetAddrAdd(&cmn.IPAddrMod{Dev: ifName, IP: address})
		if err != nil {
			tk.LogIt(tk.LogWarning, "nlp: Hook IPv4 Address %v Port %v Add Fail\n", address, ifName)
			return -1
		}
		return 0
	}
	Address, err := nlp.ParseAddr(address)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: IPv4 Address %s Parse Fail\n", address)
		return -1
	}
	err = nlp.AddrAdd(IfName, Address)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: IPv4 Address %v Port %v added Fail\n", address, ifName)
		return -1
	}
	// Check if link is down. If link is down, bring it up
	if IfName.Attrs().OperState == nlp.OperDown {
		// Bring link up
		err = nlp.LinkSetUp(IfName)
		if err != nil {
			tk.LogIt(tk.LogWarning, "nlp: IPv4 Address %v Port %v Link Up Fail\n", address, ifName)
			return -1
		}
	}

	return ret
}

func DelAddrNoHook(address, ifName string) int {
	var ret int
	IfName, err := nlp.LinkByName(ifName)
	if err != nil {
		_, err := hooks.NetAddrDel(&cmn.IPAddrMod{Dev: ifName, IP: address})
		if err != nil {
			tk.LogIt(tk.LogWarning, "nlp: Hook IPv4 Address %v Port %v delete Fail\n", address, ifName)
			return -1
		}
		return 0
	}
	Address, err := nlp.ParseAddr(address)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: IPv4 Address %s Parse Fail\n", address)
		return -1
	}
	err = nlp.AddrDel(IfName, Address)
	if err != nil {
		tk.LogIt(tk.LogWarning, "nlp: IPv4 Address %v Port %v delete Fail\n", address, ifName)
		return -1
	}
	return ret
}

func GetLinkNameByIndex(index int) (string, error) {
	brLink, err := nlp.LinkByIndex(index)
	if err != nil {
		return "", err
	}
	return brLink.Attrs().Name, nil
}

func AddNeigh(neigh nlp.Neigh, link nlp.Link) int {
	var ret int
	var brId int
	var mac [6]byte
	var brMac [6]byte
	var err error
	var dst net.IP
	var ftype int

	attrs := link.Attrs()
	name := attrs.Name

	if len(neigh.HardwareAddr) == 0 {
		return -1
	}
	copy(mac[:], neigh.HardwareAddr[:6])

	if neigh.Family == unix.AF_INET ||
		neigh.Family == unix.AF_INET6 {
		ret, err = hooks.NetNeighAdd(&cmn.NeighMod{IP: neigh.IP, LinkIndex: neigh.LinkIndex,
			State:        neigh.State,
			HardwareAddr: neigh.HardwareAddr})
		if err != nil {
			tk.LogIt(tk.LogError, "nlp: NH %v mac %v dev %v add failed %v\n", neigh.IP.String(), mac,
				name, err)

		} /*else {
		 tk.LogIt(tk.LogInfo, "nlp: NH %v mac %v dev %v added\n", neigh.IP.String, mac, name)
				} */
	} else if neigh.Family == unix.AF_BRIDGE {
		if neigh.Vlan == 1 {
			/*FDB comes with vlan 1 also */
			return 0
		}

		if mac[0]&0x01 == 1 || mac[0] == 0 {
			/* Multicast MAC or ZERO address --- IGNORED */
			return 0
		}

		if neigh.MasterIndex > 0 {
			brLink, err := nlp.LinkByIndex(neigh.MasterIndex)
			if err != nil {
				tk.LogIt(tk.LogError, "nlp: Failed to find link by master: %v\n", err)
				return -1
			}

			copy(brMac[:], brLink.Attrs().HardwareAddr[:6])
			if mac == brMac {
				/*Same as bridge mac --- IGNORED */
				return 0
			}
			// AF_BRIDGE neigh ADD routes through the
			// allocator via cmn.NetHookInterface. AF_BRIDGE is by definition an
			// ADD path for the FDB, so GetOrAlloc is correct here; helper is
			// idempotent so replay/ordering races are safe.
			brName := brLink.Attrs().Name
			var vErr error
			brId, vErr = hooks.NetGetOrAllocBridgeVid(brName)
			if vErr != nil {
				tk.LogIt(tk.LogError, "nlp: neigh AF_BRIDGE %s: VID alloc failed: %v\n", brName, vErr)
				return -1
			}
		}

		if vxlan, ok := link.(*nlp.Vxlan); ok {
			/* Interested in only VxLAN FDB */
			if len(neigh.IP) > 0 && (neigh.MasterIndex == 0) {
				dst = neigh.IP
				brId = vxlan.VxlanId
				ftype = cmn.FdbTun
			} else {
				tk.LogIt(tk.LogInfo, "nlp: L2fdb %v brId %v dst %v dev %v IGNORED\n", mac[:], brId, dst, name)
				return 0
			}
		} else {
			dst = net.ParseIP("0.0.0.0")
			ftype = cmn.FdbVlan
		}

		ret, err = hooks.NetFdbAdd(&cmn.FdbMod{MacAddr: mac, BridgeID: brId, Dev: name, Dst: dst,
			Type: ftype})
		if err != nil {
			tk.LogIt(tk.LogError, "nlp: L2fdb %v brId %v dst %v dev %v add failed\n", mac[:], brId, dst, name)
		} else {
			tk.LogIt(tk.LogInfo, "nlp: L2fdb %v brId %v dst %v dev %v added\n", mac[:], brId, dst, name)
		}
	}

	return ret

}

func DelNeigh(neigh nlp.Neigh, link nlp.Link) int {
	var ret int
	var mac [6]byte
	var brMac [6]byte
	var brId int
	var err error
	var dst net.IP

	attrs := link.Attrs()
	name := attrs.Name

	if neigh.Family == unix.AF_INET ||
		neigh.Family == unix.AF_INET6 {

		ret, err = hooks.NetNeighDel(&cmn.NeighMod{IP: neigh.IP, LinkIndex: neigh.LinkIndex})
		if err != nil {
			tk.LogIt(tk.LogError, "nlp: NH  %v %v del failed\n", neigh.IP.String(), name)
			ret = -1
		} else {
			tk.LogIt(tk.LogInfo, "nlp: NH %v %v deleted\n", neigh.IP.String(), name)
		}

	} else {

		if neigh.Vlan == 1 {
			/*FDB comes with vlan 1 also */
			return 0
		}
		if len(neigh.HardwareAddr) == 0 {
			return -1
		}

		copy(mac[:], neigh.HardwareAddr[:6])
		if mac[0]&0x01 == 1 || mac[0] == 0 {
			/* Multicast MAC or ZERO address --- IGNORED */
			return 0
		}

		if neigh.MasterIndex > 0 {
			brLink, err := nlp.LinkByIndex(neigh.MasterIndex)
			if err != nil {
				tk.LogIt(tk.LogError, "nlp: Failed to find link by master: %v\n", err)
				return -1
			}

			if len(brLink.Attrs().HardwareAddr) != 6 {
				brMac = [6]byte{0, 0, 0, 0, 0, 0}
			} else {
				copy(brMac[:], brLink.Attrs().HardwareAddr[:6])
			}

			if mac == brMac {
				/*Same as bridge mac --- IGNORED */
				return 0
			}
			// DEL path MUST NOT allocate. If the
			// bridge was never registered with the allocator, silently drop
			// the FDB del -- no-op.
			brName := brLink.Attrs().Name
			var haveVid bool
			brId, haveVid = hooks.NetLookupBridgeVid(brName)
			if !haveVid {
				tk.LogIt(tk.LogDebug, "nlp: del neigh AF_BRIDGE: unknown bridge %s, ignoring\n", brName)
				return 0
			}
		}

		if vxlan, ok := link.(*nlp.Vxlan); ok {
			/* Interested in only VxLAN FDB */
			if len(neigh.IP) > 0 && (neigh.MasterIndex == 0) {
				dst = neigh.IP
				brId = vxlan.VxlanId
			} else {
				return 0
			}
		} else {
			dst = net.ParseIP("0.0.0.0")
		}

		ret, err = hooks.NetFdbDel(&cmn.FdbMod{MacAddr: mac, BridgeID: brId})
		if err != nil {
			tk.LogIt(tk.LogError, "nlp: L2fdb %v brId %v dst %s dev %v delete failed %v\n", mac[:], brId, dst, name, err)
			ret = -1
		} else {
			tk.LogIt(tk.LogInfo, "nlp: L2fdb %v brId %v dst %s dev %v deleted\n", mac[:], brId, dst, name)
		}
	}
	return ret
}

func AddRoute(route nlp.Route) int {
	var ipNet net.IPNet

	if route.Table < 254 {
		return -1
	}

	if route.Dst == nil {
		if route.Family == 2 {
			r := net.IPv4(0, 0, 0, 0)
			m := net.CIDRMask(0, 32)
			r = r.Mask(m)
			ipNet = net.IPNet{IP: r, Mask: m}
		} else if route.Family == 10 {
			r := net.ParseIP("::")
			m := net.CIDRMask(0, 128)
			r = r.Mask(m)
			ipNet = net.IPNet{IP: r, Mask: m}
		} else {
			return -1
		}
	} else {
		ipNet = *route.Dst
	}

	var gws []cmn.GWInfo

	if len(route.MultiPath) <= 0 {
		gw := cmn.GWInfo{Gw: route.Gw, LinkIndex: route.LinkIndex}
		gws = append(gws, gw)
	} else {
		for i := range route.MultiPath {
			gws = append(gws, cmn.GWInfo{Gw: route.MultiPath[i].Gw, LinkIndex: route.MultiPath[i].LinkIndex})
		}
	}

	ret, err := hooks.NetRouteAdd(&cmn.RouteMod{Protocol: int(route.Protocol), Flags: route.Flags, Dst: ipNet, GWs: gws})
	if err != nil {
		if route.Gw != nil {
			tk.LogIt(tk.LogError, "nlp: RT  %s via %s proto %d add failed-%s\n", ipNet.String(),
				route.Gw.String(), route.Protocol, err)
		} else {
			tk.LogIt(tk.LogError, "nlp: RT  %s add failed-%s\n", ipNet.String(), err)
		}
	} else {
		if route.Gw != nil {
			tk.LogIt(tk.LogInfo, "nlp: RT  %s via %s added\n", ipNet.String(),
				route.Gw.String())
		} else {
			tk.LogIt(tk.LogInfo, "nlp: RT  %s added\n", ipNet.String())
		}
	}

	return ret
}

func AddRouteNoHook(DestinationIPNet, gateway, proto string) error {
	var route nlp.Route
	_, Ipnet, err := net.ParseCIDR(DestinationIPNet)
	if err != nil {
		return err
	}
	Gw := net.ParseIP(gateway)
	route.Dst = Ipnet
	route.Gw = Gw

	if proto == "static" {
		route.Protocol = unix.RTPROT_STATIC
	}
	err = nlp.RouteAdd(&route)
	if err != nil {
		return err
	}
	return nil
}

func GetRouteNoHook(destination string) ([]string, string, error) {
	var gws []string
	var src string

	dst := net.ParseIP(destination)
	if dst == nil {
		return []string{}, "", errors.New("invalid destination")
	}

	rts, err := nlp.RouteGet(dst)
	if err != nil {
		return []string{}, "", errors.New("invalid rt destination")
	}

	for _, rt := range rts {
		if rt.Table < 254 {
			continue
		}
		if src == "" {
			src = rt.Src.String()
		}
		gws = append(gws, rt.Gw.String())
	}

	return gws, src, nil
}

func DelRouteNoHook(DestinationIPNet string) error {
	var route nlp.Route
	_, Ipnet, err := net.ParseCIDR(DestinationIPNet)
	if err != nil {
		return err
	}
	route.Dst = Ipnet
	err = nlp.RouteDel(&route)
	if err != nil {
		return err
	}
	return nil
}

func DelRoute(route nlp.Route) int {
	var ret int
	var ipNet net.IPNet

	if route.Table < 254 {
		return -1
	}

	if route.Dst == nil {
		r := net.IPv4(0, 0, 0, 0)
		m := net.CIDRMask(0, 32)
		r = r.Mask(m)
		ipNet = net.IPNet{IP: r, Mask: m}
	} else {
		ipNet = *route.Dst
	}
	ret, err := hooks.NetRouteDel(&cmn.RouteMod{Dst: ipNet})
	if err != nil {
		if route.Gw != nil {
			tk.LogIt(tk.LogError, "nlp: RT  %s via %s delete failed-%s\n", ipNet.String(),
				route.Gw.String(), err)
		} else {
			tk.LogIt(tk.LogError, "nlp: RT  %s delete failed-%s\n", ipNet.String(), err)
		}
	} else {
		if route.Gw != nil {
			tk.LogIt(tk.LogInfo, "nlp: RT  %s via %s deleted\n", ipNet.String(),
				route.Gw.String())
		} else {
			tk.LogIt(tk.LogInfo, "nlp: RT  %s deleted\n", ipNet.String())
		}
	}
	return ret
}

func LUWorkSingle(m nlp.LinkUpdate) int {
	var ret int

	if NlpIsBlackListedIntf(m.Link.Attrs().Name, m.Link.Attrs().MasterIndex) {
		return -1
	}

	ret = ModLink(m.Link, m.Header.Type == syscall.RTM_NEWLINK)
	return ret
}

func AUWorkSingle(m nlp.AddrUpdate) int {
	var ret int
	link, err := nlp.LinkByIndex(m.LinkIndex)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: AUWorkSingle: link find error: %v\n", err)
		return -1
	}

	//if iSBlackListedIntf(link.Attrs.Name, link.Attrs.MasterIndex) {
	//	return -1
	//}

	attrs := link.Attrs()
	name := attrs.Name
	if m.NewAddr {
		_, err := hooks.NetAddrAdd(&cmn.IPAddrMod{Dev: name, IP: m.LinkAddress.String()})
		if err != nil {
			tk.LogIt(tk.LogWarning, "nlp: Address %v Port %v add failed: %v\n", m.LinkAddress.String(), name, err)
		} else {
			tk.LogIt(tk.LogInfo, "nlp: Address %v Port %v added\n", m.LinkAddress.String(), name)
		}

	} else {
		_, err := hooks.NetAddrDel(&cmn.IPAddrMod{Dev: name, IP: m.LinkAddress.String()})
		if err != nil {
			tk.LogIt(tk.LogWarning, "nlp: Address %v Port %v delete failed: %v\n", m.LinkAddress.String(), name, err)
		} else {
			tk.LogIt(tk.LogInfo, "nlp: Address %v Port %v deleted\n", m.LinkAddress.String(), name)
		}
	}

	return ret
}

func NUWorkSingle(m nlp.NeighUpdate) int {
	var ret int

	link, err := nlp.LinkByIndex(m.LinkIndex)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: NUWorkSingle: link find error: %v\n", err)
		return -1
	}

	if NlpIsBlackListedIntf(link.Attrs().Name, link.Attrs().MasterIndex) {
		return -1
	}

	add := m.Type == syscall.RTM_NEWNEIGH

	if add {
		ret = AddNeigh(m.Neigh, link)
	} else {
		ret = DelNeigh(m.Neigh, link)
	}

	return ret
}

func RUWorkSingle(m nlp.RouteUpdate) int {
	var ret int

	if len(m.MultiPath) <= 0 {
		link, err := nlp.LinkByIndex(m.LinkIndex)
		if err != nil {
			tk.LogIt(tk.LogError, "nlp: RUWorkSingle: link find error %v\n", err)
			return -1
		}

		if NlpIsBlackListedIntf(link.Attrs().Name, link.Attrs().MasterIndex) {
			return -1
		}
	} else {
		for _, path := range m.MultiPath {
			link, err := nlp.LinkByIndex(path.LinkIndex)
			if err != nil {
				tk.LogIt(tk.LogError, "nlp: RUWorkSingle: link find error %v\n", err)
				return -1
			}

			if NlpIsBlackListedIntf(link.Attrs().Name, link.Attrs().MasterIndex) {
				return -1
			}
		}
	}

	if skipIfRoute {
		if m.Route.Scope.String() == "link" && tk.IsNetIPv4(m.Dst.IP.String()) {
			return -1
		}
	}

	if m.Type == syscall.RTM_NEWROUTE {
		ret = AddRoute(m.Route)
	} else {
		ret = DelRoute(m.Route)
	}

	return ret
}

func LUWorker(ch chan nlp.LinkUpdate, f chan struct{}) {

	for n := 0; n < 32; n++ {
		select {
		case m := <-ch:
			LUWorkSingle(m)
		default:
			continue
		}
	}
}

func AUWorker(ch chan nlp.AddrUpdate, f chan struct{}) {

	for n := 0; n < 64; n++ {
		select {
		case m := <-ch:
			AUWorkSingle(m)
		default:
			continue
		}
	}

}

func NUWorker(ch chan nlp.NeighUpdate, f chan struct{}) {

	for n := 0; n < 128; n++ {
		select {
		case m := <-ch:
			NUWorkSingle(m)
		default:
			continue
		}
	}
}

func RUWorker(ch chan nlp.RouteUpdate, f chan struct{}) {

	for n := 0; n < 128; n++ {
		select {
		case m := <-ch:
			RUWorkSingle(m)
		default:
			continue
		}
	}
}

func NLWorker(nNl *NlH, bgpPeerMode bool, ch chan bool, wch chan bool) {
	ch <- true
	<-wch

	defer func() {
		if e := recover(); e != nil {
			tk.LogIt(tk.LogCritical, "nlp: %s: %s\n", e, debug.Stack())
		}
		hooks.NetHandlePanic()
		os.Exit(1)
	}()

	if bgpPeerMode {
		for { /* Single thread for reading route NL msgs in below order */
			RUWorker(nNl.FromRUCh, nNl.FromRUDone)
			time.Sleep(1000 * time.Millisecond)
		}
	} else {
		for { /* Single thread for reading all NL msgs in below order */
			LUWorker(nNl.FromLUCh, nNl.FromLUDone)
			AUWorker(nNl.FromAUCh, nNl.FromAUDone)
			NUWorker(nNl.FromNUCh, nNl.FromNUDone)
			RUWorker(nNl.FromRUCh, nNl.FromRUDone)
			time.Sleep(500 * time.Millisecond)
		}
	}
}

func GetBridges() {
	links, err := nlp.LinkList()
	if err != nil {
		return
	}
	for _, link := range links {
		if NlpIsBlackListedIntf(link.Attrs().Name, link.Attrs().MasterIndex) {
			continue
		}
		switch link.(type) {
		case *nlp.Bridge:
			{
				ModLink(link, true)
			}
		}
	}
}

func NlpGet(ch chan bool) int {
	var ret int
	tk.LogIt(tk.LogInfo, "nlp: Getting device info\n")

	GetBridges()

	links, err := nlp.LinkList()
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Error in getting device info(%v)\n", err)
		ret = -1
	}

	for _, link := range links {

		if NlpIsBlackListedIntf(link.Attrs().Name, link.Attrs().MasterIndex) {
			continue
		}

		ret = ModLink(link, true)
		if ret == -1 {
			continue
		}
	}

	for _, link := range links {

		if NlpIsBlackListedIntf(link.Attrs().Name, link.Attrs().MasterIndex) {
			// Need addresss to work with
			addrs, err := nlp.AddrList(link, nlp.FAMILY_ALL)
			if err != nil {
				tk.LogIt(tk.LogError, "nlp: Error getting address list %v for intf %s\n",
					err, link.Attrs().Name)
			}

			if len(addrs) == 0 {
				tk.LogIt(tk.LogDebug, "nlp: No addresses found for intf %s\n", link.Attrs().Name)
			} else {
				for _, addr := range addrs {
					AddAddr(addr, link)
				}
			}
			continue
		}

		/* Get FDBs */
		_, ok := link.(*nlp.Vxlan)
		if link.Attrs().MasterIndex > 0 || ok {
			neighs, err := nlp.NeighList(link.Attrs().Index, unix.AF_BRIDGE)
			if err != nil {
				tk.LogIt(tk.LogError, "nlp: Error getting neighbors list %v for intf %s\n",
					err, link.Attrs().Name)
			}

			if len(neighs) == 0 {
				tk.LogIt(tk.LogDebug, "nlp: No FDBs found for intf %s\n", link.Attrs().Name)
			} else {
				for _, neigh := range neighs {
					AddNeigh(neigh, link)
				}
			}
		}

		addrs, err := nlp.AddrList(link, nlp.FAMILY_ALL)
		if err != nil {
			tk.LogIt(tk.LogError, "nlp: Error getting address list %v for intf %s\n",
				err, link.Attrs().Name)
		}

		if len(addrs) == 0 {
			tk.LogIt(tk.LogDebug, "nlp: No addresses found for intf %s\n", link.Attrs().Name)
		} else {
			for _, addr := range addrs {
				AddAddr(addr, link)
			}
		}

		neighs, err := nlp.NeighList(link.Attrs().Index, nlp.FAMILY_ALL)
		if err != nil {
			tk.LogIt(tk.LogError, "nlp: Error getting neighbors list %v for intf %s\n",
				err, link.Attrs().Name)
		}

		if len(neighs) == 0 {
			tk.LogIt(tk.LogDebug, "nlp: No neighbors found for intf %s\n", link.Attrs().Name)
		} else {
			for _, neigh := range neighs {
				AddNeigh(neigh, link)
			}
		}
	}

	/* Get Routes */
	routes, err := nlp.RouteList(nil, nlp.FAMILY_ALL)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Error getting route list %v\n", err)
	}

	if len(routes) == 0 {
		tk.LogIt(tk.LogDebug, "nlp: No STATIC routes found\n")
	} else {
		for _, route := range routes {
			var m nlp.RouteUpdate
			if skipIfRoute {
				if route.Scope.String() == "link" && tk.IsNetIPv4(route.Dst.IP.String()) {
					continue
				}
			}
			m.Type = syscall.RTM_NEWROUTE
			m.Route = route

			RUWorkSingle(m)
		}
	}
	tk.LogIt(tk.LogInfo, "nlp: nlp get done\n")
	ch <- true
	return ret
}

var nNl *NlH

// applySnapshotBoot loads {ConfigPath}/snapshot.json (the §6 write-through
// snapshot) and applies it via the restore engine's Boot variant (no
// preserve, no wipe -- the datapath is empty at boot). Returns true when a
// snapshot was found and fully applied, in which case the legacy *.txt
// replay is skipped (task G-5 plain boot load; §6.2 newest-wins arbitration
// between snapshot.json and *.txt is G-9). On any failure it logs loudly
// and returns false so boot falls back to the legacy replay path.
//
// Retry rationale: LbSessionGet runs as a goroutine spawned from NlpInit
// (loxinet.go loxiNetInit), which starts BEFORE the optional subsystems it
// may need finish initializing -- notably mh.ipsec (NewIPsecH runs after
// NlpInit returns) and BGP. A snapshot carrying ipsec/bgp items can
// therefore fail its first boot apply with "IPsec not initialized"/"loxilb
// BGP mode is disabled" purely due to startup ordering. A failed boot
// restore rolls back to the empty boot state, so retrying is safe; retries
// stop as soon as the failure is not a subsystem-startup error (e.g. a
// genuinely incompatible document fails once, immediately).
type snapshotBootOutcome uint8

const (
	bootUnhandled snapshotBootOutcome = iota
	bootComplete
	bootPartial
)

func (o snapshotBootOutcome) handled() bool { return o == bootComplete || o == bootPartial }

// handled partial boot never enters per-domain legacy replay, in either profile.
func applySnapshotBoot() snapshotBootOutcome {
	raw, err := snapshot.LoadPersisted(opt.Opts.ConfigPath)
	if err != nil {
		// A snapshot.json exists (arbitration chose it) but cannot be
		// read. Quarantine like every other boot failure: leaving the
		// unreadable file in place would boot empty AND let the next
		// persist overwrite the only forensic copy.
		tk.LogIt(tk.LogError, "nlp: boot snapshot: read %s/%s: %v\n", opt.Opts.ConfigPath, snapshot.PersistFileName, err)
		recordBootFailure(quarantineBootSnapshot(), "read persisted snapshot: "+err.Error())
		return bootUnhandled
	}
	if raw == nil {
		// Vanished between the arbitration stat and the read; nothing to
		// quarantine, the legacy replay proceeds as if it never existed.
		return bootUnhandled
	}
	hostname, herr := os.Hostname()
	if herr != nil {
		hostname = "unknown"
	}
	engine := snapshot.NewEngine(hooks, cmn.Version, hostname, opt.Opts.ConfigPath)
	independent, bgp, preflight, perr := engine.BootDomainGroups(raw)
	if perr != nil || preflight.Result != snapshot.ResultOK {
		reasons := preflight.Errors
		if perr != nil {
			reasons = append(reasons, perr.Error())
		}
		tk.LogIt(tk.LogError, "nlp: boot snapshot: preflight failed (errors=%v)\n", reasons)
		recordBootFailure(quarantineBootSnapshot(), reasons...)
		return bootUnhandled
	}

	var startBGP func()
	if len(bgp) != 0 {
		startBGP, err = engine.PreparePendingBGP(raw, bgp)
		if err != nil {
			recordBootFailure("", "prepare BGP recovery: "+err.Error())
			return bootUnhandled
		}
		released := false
		defer func() {
			if !released {
				defer snapshot.LockBGPRecovery()()
				snapshot.ResolvePendingBGP()
			}
		}()
		// startBGP owns the release flag so failed independent apply cancels it.
		begin := startBGP
		startBGP = func() { released = true; begin() }
	}

	start := time.Now()
	for attempt := 1; ; attempt++ {
		result := preflight
		var err error
		if len(independent) != 0 {
			result, err = engine.Restore(raw, snapshot.RestoreOptions{Boot: true, Components: independent})
		}
		if err != nil {
			// Engine-level precondition failure: same durable-wipe risk
			// as a pipeline failure, so quarantine here too.
			tk.LogIt(tk.LogError, "nlp: boot snapshot: engine: %v\n", err)
			recordBootFailure(quarantineBootSnapshot(), "restore engine: "+err.Error())
			return bootUnhandled
		}
		if result.Result == snapshot.ResultOK {
			// Tolerated anomalies (e.g. duplicate document entries skipped
			// as already-existing) still deserve a loud trace: the snapshot
			// should not normally contain duplicates.
			for _, w := range result.Warnings {
				tk.LogIt(tk.LogWarning, "nlp: boot snapshot: %s\n", w)
			}
			if len(bgp) != 0 {
				snapshot.RecordBootRestoreState(snapshot.BootRestoreState{
					Profile: opt.Opts.ConfigBootProfile, SnapshotFound: true, Degraded: true,
					Generation: result.SnapshotGeneration,
					Reasons:    []string{"bgp_domain_pending: independent domains restored; retrying the BGP group"},
				})
				startBGP()
				tk.LogIt(tk.LogWarning, "nlp: boot snapshot: independent domains restored; BGP pending, original snapshot retained\n")
				return bootPartial
			}

			tk.LogIt(tk.LogInfo, "nlp: boot snapshot: %s applied (%d domains planned, attempt %d, generation %d)\n",
				snapshot.PersistFileName, len(result.Plan), attempt, result.SnapshotGeneration)
			snapshot.RecordBootRestoreState(snapshot.BootRestoreState{
				Profile:       opt.Opts.ConfigBootProfile,
				SnapshotFound: true,
				Succeeded:     true,
				Generation:    result.SnapshotGeneration,
			})
			return bootComplete
		}
		if bootRetryAllowed(attempt, time.Since(start), result.Errors) {
			tk.LogIt(tk.LogWarning, "nlp: boot snapshot: attempt %d hit subsystem startup ordering (%v); retrying\n",
				attempt, result.Errors)
			time.Sleep(2 * time.Second)
			continue
		}
		tk.LogIt(tk.LogError, "nlp: boot snapshot: restore failed (result=%q errors=%v)\n",
			result.Result, result.Errors)
		recordBootFailure(quarantineBootSnapshot(), result.Errors...)
		return bootUnhandled
	}
}

// recordBootFailure records a degraded boot restore outcome for the
// status/readiness surface: whatever profile the boot runs under, a failed
// boot snapshot restore must never look READY silently.
func recordBootFailure(quarantinePath string, reasons ...string) {
	snapshot.RecordBootRestoreState(snapshot.BootRestoreState{
		Profile:        opt.Opts.ConfigBootProfile,
		SnapshotFound:  true,
		Degraded:       true,
		QuarantinePath: quarantinePath,
		Reasons:        reasons,
	})
}

// quarantineBootSnapshot renames a snapshot.json whose boot restore failed
// to snapshot.json.failed-<ts>. Leaving it in place is how a failed boot
// becomes a durable config wipe: the boot restore rolls back to empty, and
// the next successful persist (auto-persist after any client write, or an
// explicit save) then overwrites the snapshot with that empty state --
// destroying both the config and the only forensic copy of the document
// that failed. Renaming preserves the evidence, and the next boot goes
// straight to the legacy replay instead of re-failing on a document
// already known not to apply. The operator can inspect the quarantined
// file and re-apply it via POST /config/restore once the cause is fixed.
func quarantineBootSnapshot() string {
	path, err := snapshot.QuarantinePersisted(opt.Opts.ConfigPath, time.Now())
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: boot snapshot: quarantine failed: %v (a later persist may overwrite the failing snapshot)\n", err)
		return ""
	}
	tk.LogIt(tk.LogCritical, "nlp: boot snapshot: restore failed; snapshot preserved at %s (will not be retried or overwritten)\n", path)
	return path
}

// legacyConfigFiles are the boot-replay *.txt artifacts that §6.2 newest-wins
// arbitration weighs against snapshot.json (BFDconfig.txt is replayed from
// pkg/loxinet/cluster.go but is part of the same legacy artifact set). The
// ipconfig/ directory (interface addresses/routes) is deliberately outside
// arbitration -- interface config is excluded from v1 snapshots (§4.1).
var legacyConfigFiles = []string{
	"EPconfig.txt", "lbconfig.txt", "sessionconfig.txt", "sessionulclconfig.txt",
	"FWconfig.txt", "IPFilterconfig.txt", "SecurityRateconfig.txt", "BFDconfig.txt",
}

// BootReplayExpected reports whether this process will run a boot config
// replay at all: a persisted snapshot.json or any legacy *.txt artifact
// exists. Called by loxinet init BEFORE the REST API starts serving, to
// decide whether the boot-config gate needs to hold mutating calls -- a
// fresh node with nothing to replay must accept writes immediately (the
// gate would otherwise 503 deployment tooling for the several seconds the
// netlink dump takes before LbSessionGet even starts).
func BootReplayExpected() bool {
	if _, err := os.Stat(opt.Opts.ConfigPath + "/" + snapshot.PersistFileName); err == nil {
		return true
	}
	_, txtExists := newestLegacyConfigMtime()
	return txtExists
}

// newestLegacyConfigMtime returns the newest mtime across the legacy *.txt
// set and whether any of them exist.
func newestLegacyConfigMtime() (time.Time, bool) {
	var newest time.Time
	found := false
	for _, f := range legacyConfigFiles {
		if info, err := os.Stat(opt.Opts.ConfigPath + "/" + f); err == nil {
			found = true
			if info.ModTime().After(newest) {
				newest = info.ModTime()
			}
		}
	}
	return newest, found
}

// SnapshotBootSelected gives early legacy loaders the SAME authority decision
// as LbSessionGet. In particular, BFDconfig.txt must not run before a persisted
// snapshot and leave foreign BFD state that makes independent VERIFY fail.
func SnapshotBootSelected() bool {
	info, err := os.Stat(opt.Opts.ConfigPath + "/" + snapshot.PersistFileName)
	if err != nil {
		return false
	}
	newest, legacy := newestLegacyConfigMtime()
	return snapshotBootSelected(info, newest, legacy, snapshot.LineageGeneration(opt.Opts.ConfigPath))
}

func snapshotBootSelected(info os.FileInfo, newest time.Time, legacy bool, generation uint64) bool {
	return info != nil && (!legacy || generation > 0 || !info.ModTime().Before(newest))
}

// bootWriteThrough persists the just-replayed legacy config as
// snapshot.json (§6.2: makes *.txt → snapshot migration automatic; the next
// boot loads snapshot.json and the arbitration branch goes quiet).
func bootWriteThrough() {
	hostname, herr := os.Hostname()
	if herr != nil {
		hostname = "unknown"
	}
	path, _, err := snapshot.WriteThrough(hooks, cmn.Version, hostname, opt.Opts.ConfigPath)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: boot: post-legacy write-through failed: %v\n", err)
		return
	}
	tk.LogIt(tk.LogInfo, "nlp: boot: legacy config persisted to %s; the *.txt files are now redundant and can be removed\n", path)
}

// subsystemStartupErrors defers to the shared rule in pkg/snapshot so the
// boot replay and the REST commit restore retry on exactly the same set of
// startup-window messages; a rule that drifts between them means one path
// gives up on a window the other rides out.
func subsystemStartupErrors(errs []string) bool {
	return snapshot.SubsystemStartupErrors(errs)
}

func LbSessionGet(done bool) int {

	// The REST API server is already serving when this boot config replay
	// runs; the freeze middleware rejects mutating config calls until the
	// gate opens (a write racing the boot restore can make the restore
	// fail on state it did not create and roll back everything). Open the
	// gate on every exit path -- including replay failures -- or the API
	// would stay read-only forever.
	defer snapshot.MarkBootConfigSettled()

	if done {

		// Sweep stale snapshot artifacts (orphaned atomic-write temp files,
		// surplus pre-restore safety copies) left by a previous run.
		snapshot.PruneArtifacts(opt.Opts.ConfigPath, snapshot.PreRestoreKeep, time.Now())

		// §6.2 boot arbitration: when BOTH snapshot.json and legacy *.txt
		// artifacts exist, load the NEWER of the two (never silently discard
		// the more recent operator intent), warn loudly, and count the
		// conflict so lingering dual-artifact hosts are visible.
		snapInfo, serr := os.Stat(opt.Opts.ConfigPath + "/" + snapshot.PersistFileName)
		snapExists := serr == nil
		txtNewest, txtExists := newestLegacyConfigMtime()
		generation := snapshot.LineageGeneration(opt.Opts.ConfigPath)
		useSnapshot := snapshotBootSelected(snapInfo, txtNewest, txtExists, generation)
		switch {
		case snapExists && txtExists:
			snapshot.BootConfigConflictInc()
			if gen := generation; gen > 0 {
				// The snapshot carries a lineage generation: it was
				// written by a gateway's persisted lineage, not
				// hand-dropped. That authority outranks mtime -- a cp
				// without -p or clock skew must not flip the boot source.
				// The operator override is explicit: remove snapshot.json
				// to boot from the *.txt set.
				tk.LogIt(tk.LogWarning, "nlp: boot: BOTH %s (lineage generation %d) and legacy *.txt files exist; the persisted lineage wins regardless of mtimes. Remove %s to boot from the *.txt set, or remove the *.txt files to silence this warning.\n",
					snapshot.PersistFileName, gen, snapshot.PersistFileName)
			} else {
				// Pre-generation or unreadable snapshot: newest-mtime
				// arbitration, as before generations existed.
				chosen, ts := snapshot.PersistFileName, snapInfo.ModTime()
				if !useSnapshot {
					chosen, ts = "legacy *.txt files", txtNewest
				}
				tk.LogIt(tk.LogWarning, "nlp: boot: BOTH %s (mtime %s) and legacy *.txt files (newest mtime %s) exist; loading the newer: %s (mtime %s). Remove the stale artifact to silence this warning.\n",
					snapshot.PersistFileName, snapInfo.ModTime().Format(time.RFC3339), txtNewest.Format(time.RFC3339), chosen, ts.Format(time.RFC3339))
			}
		}

		// Baseline boot record (profile + what arbitration chose); a
		// snapshot restore outcome below overwrites it with the result.
		snapshot.RecordBootRestoreState(snapshot.BootRestoreState{
			Profile:       opt.Opts.ConfigBootProfile,
			SnapshotFound: useSnapshot,
		})

		if useSnapshot {
			if outcome := applySnapshotBoot(); outcome.handled() {
				if outcome == bootComplete {
					pruneBootFrontendClientCAs()
				}
				tk.LogIt(tk.LogInfo, "nlp: boot snapshot handled (complete or BGP pending); legacy *.txt replay skipped\n")
				return 0
			}
			// The snapshot boot failed (quarantined + recorded loudly
			// above). Under the strict profile there is NO legacy
			// fallback: replaying stale *.txt artifacts would run the
			// gateway on older configuration while looking alive, so
			// strict boots EMPTY and waits for operator recovery (the
			// write gate still opens -- POST /config/restore of the
			// quarantined document is the recovery path; readiness stays
			// degraded via the recorded boot state).
			if strings.EqualFold(opt.Opts.ConfigBootProfile, "strict") {
				tk.LogIt(tk.LogCritical, "nlp: boot: strict profile: snapshot restore failed; legacy fallback disabled -- gateway boots EMPTY pending operator recovery (restore the quarantined snapshot via POST /config/restore)\n")
				return 0
			}
			// Compat: fall through to the legacy replay, recorded as a
			// degraded fallback so the status surface can expose that the
			// gateway may be running older (*.txt-era) configuration.
			if _, txtAny := newestLegacyConfigMtime(); txtAny {
				snapshot.RecordBootLegacyFallback()
				applyFallbackBFDConfig()
				tk.LogIt(tk.LogWarning, "nlp: boot: compat profile: falling back to the legacy *.txt replay after the failed snapshot restore (degraded: replayed config may be older than the quarantined snapshot)\n")
			}
		}

		// Legacy *.txt replay: either no snapshot.json, arbitration chose
		// the newer *.txt set, or the snapshot boot failed (loudly) above.
		if _, err := os.Stat(opt.Opts.ConfigPath + "/EPconfig.txt"); errors.Is(err, os.ErrNotExist) {
			if err != nil {
				tk.LogIt(tk.LogInfo, "nlp: Continuing without EP config file: %s\n", err.Error())
			}
		} else {
			applyEPConfig()
		}
		tk.LogIt(tk.LogInfo, "nlp: EndPoint config process done\n")

		lbReplayOK := true
		if _, err := os.Stat(opt.Opts.ConfigPath + "/lbconfig.txt"); errors.Is(err, os.ErrNotExist) {
			if err != nil {
				tk.LogIt(tk.LogInfo, "nlp: Continuing without LB config file : %s \n", err.Error())
			}
		} else {
			lbReplayOK = applyLoadBalancerConfig()
		}
		tk.LogIt(tk.LogInfo, "nlp: LoadBalancer config done\n")

		if _, err := os.Stat(opt.Opts.ConfigPath + "/sessionconfig.txt"); errors.Is(err, os.ErrNotExist) {
			if err != nil {
				tk.LogIt(tk.LogInfo, "nlp: Continuing without Session config file : %s \n", err.Error())
			}
		} else {
			applySessionConfig()
		}
		tk.LogIt(tk.LogInfo, "nlp: Session config done\n")

		if _, err := os.Stat(opt.Opts.ConfigPath + "/sessionulclconfig.txt"); errors.Is(err, os.ErrNotExist) {
			if err != nil {
				tk.LogIt(tk.LogInfo, "nlp: Continuing without UlCl config file : %s \n", err.Error())
			}
		} else {
			applyUlClConfig()
		}
		tk.LogIt(tk.LogInfo, "nlp: Session UlCl config done\n")

		if _, err := os.Stat(opt.Opts.ConfigPath + "/FWconfig.txt"); errors.Is(err, os.ErrNotExist) {
			if err != nil {
				tk.LogIt(tk.LogInfo, "nlp: Continuing without Firewall config file : %s \n", err.Error())
			}
		} else {
			applyFWConfig()
		}
		tk.LogIt(tk.LogInfo, "nlp: Firewall config done\n")

		if _, err := os.Stat(opt.Opts.ConfigPath + "/IPFilterconfig.txt"); errors.Is(err, os.ErrNotExist) {
			if err != nil {
				tk.LogIt(tk.LogInfo, "nlp: Continuing without IPFilter config file : %s \n", err.Error())
			}
		} else {
			applyIPFilterConfig()
		}
		tk.LogIt(tk.LogInfo, "nlp: IPFilter config done\n")

		if _, err := os.Stat(opt.Opts.ConfigPath + "/SecurityRateconfig.txt"); errors.Is(err, os.ErrNotExist) {
			if err != nil {
				tk.LogIt(tk.LogInfo, "nlp: Continuing without SecurityRate config file : %s \n", err.Error())
			}
		} else {
			applySecurityRateConfig()
		}
		tk.LogIt(tk.LogInfo, "nlp: SecurityRate config done\n")

		// §6.2 migration: a boot that DECIDED to run the legacy replay
		// (no snapshot.json, or the *.txt set was newer) persists the
		// replayed state as snapshot.json so the next boot needs no
		// arbitration. Deliberately skipped when a chosen snapshot.json
		// failed to apply and we merely fell back -- overwriting it here
		// would destroy the operator's snapshot instead of surfacing the
		// failure again next boot.
		if !useSnapshot && txtExists {
			if lbReplayOK {
				pruneBootFrontendClientCAs()
			}
			bootWriteThrough()
		}
	}

	return 0
}

func NlpInit(bgpPeerMode bool, blackList, whitelist string, ipvsCompat bool) *NlH {

	nNl = new(NlH)

	nNl.BlackList = blackList
	nNl.BLRgx = regexp.MustCompile(blackList)
	nNl.WhiteList = whitelist
	nNl.WLRgx = regexp.MustCompile(whitelist)
	NlpSetIntfFilter(blackList, whitelist)
	checkInit := make(chan bool)
	waitInit := make(chan bool)

	if bgpPeerMode {
		nNl.FromRUCh = make(chan nlp.RouteUpdate, cmn.RuWorkQLen)
		err := nlp.RouteSubscribe(nNl.FromRUCh, nNl.FromRUDone)
		if err != nil {
			tk.LogIt(tk.LogError, "nlp: Failed to subscribe to Route msgs: %v\n", err)
		} else {
			tk.LogIt(tk.LogInfo, "nlp: Route msgs subscribed\n")
		}

		go NLWorker(nNl, bgpPeerMode, checkInit, waitInit)
		<-checkInit
		return nNl
	}

	nNl.FromAUCh = make(chan nlp.AddrUpdate, cmn.AuWorkqLen)
	nNl.FromLUCh = make(chan nlp.LinkUpdate, cmn.LuWorkQLen)
	nNl.FromNUCh = make(chan nlp.NeighUpdate, cmn.NuWorkQLen)
	nNl.FromRUCh = make(chan nlp.RouteUpdate, cmn.RuWorkQLen)
	nNl.FromAUDone = make(chan struct{})
	nNl.FromLUDone = make(chan struct{})
	nNl.FromNUDone = make(chan struct{})
	nNl.FromRUCh = make(chan nlp.RouteUpdate, cmn.RuWorkQLen)
	nNl.IMap = make(map[string]Intf)

	go NLWorker(nNl, bgpPeerMode, checkInit, waitInit)
	<-checkInit

	err := nlp.LinkSubscribe(nNl.FromLUCh, nNl.FromLUDone)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to subscribe to Link msgs: %v\n", err)
	} else {
		tk.LogIt(tk.LogInfo, "nlp: Link msgs subscribed\n")
	}
	err = nlp.AddrSubscribe(nNl.FromAUCh, nNl.FromAUDone)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to subscribe to Address msgs: %v\n", err)
	} else {
		tk.LogIt(tk.LogInfo, "nlp: Addr msgs subscribed\n")
	}
	err = nlp.NeighSubscribe(nNl.FromNUCh, nNl.FromNUDone)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to subscribe to Neighbor msgs: %v\n", err)
	} else {
		tk.LogIt(tk.LogInfo, "nlp: Neigh msgs subscribed\n")
	}
	err = nlp.RouteSubscribe(nNl.FromRUCh, nNl.FromRUDone)
	if err != nil {
		tk.LogIt(tk.LogError, "nlp: Failed to subscribe to Route msgs: %v\n", err)
	} else {
		tk.LogIt(tk.LogInfo, "nlp: Route msgs subscribed\n")
	}

	tk.LogIt(tk.LogInfo, "nlp: NLP Subscription done\n")

	go NlpGet(checkInit)
	done := <-checkInit
	waitInit <- true

	go LbSessionGet(done)

	if ipvsCompat {
		IPVSInit()
	}

	return nNl
}

// The link calls of AddVLANMemberNoHook are variables so that a test can
// stand in for the kernel.
var vlanMemberLinkByName = nlp.LinkByName
var vlanMemberLinkAdd = nlp.LinkAdd
var vlanMemberLinkSetUp = nlp.LinkSetUp
var vlanMemberLinkSetMaster = nlp.LinkSetMaster

// The two calls that take back what a failed attach leaves;
// AddVLANMemberNoHook calls them.
var vlanMemberLinkDel = nlp.LinkDel
var vlanMemberLinkSetDown = nlp.LinkSetDown
