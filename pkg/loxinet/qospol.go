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

package loxinet

import (
	"errors"
	"fmt"
	"sync/atomic"

	tk "github.com/loxilb-io/loxilb/internal/tk"

	prom "github.com/loxilb-io/loxilb/api/prometheus"
	cmn "github.com/loxilb-io/loxilb/common"
)

// error codes
const (
	PolErrBase = iota - 100000
	PolModErr
	PolInfoErr
	PolAttachErr
	PolNoExistErr
	PolExistsErr
	PolAllocErr
)

// constants
const (
	MinPolRate  = 8
	MaxPols     = 8 * 1024
	DflPolBlkSz = 6 * 5000 * 1000
)

// PolKey - key for a policer entry
type PolKey struct {
	PolName string
}

// PolStats - stats related to policer
type PolStats struct {
	PacketsOk  uint64
	PacketsNok uint64
	Bytes      uint64
}

// PolAttachObjT - empty interface to hold policer attachments
type PolAttachObjT interface {
}

// PolObjInfo - an object which is attached to a policer
type PolObjInfo struct {
	Args      cmn.PolObj
	AttachObj PolAttachObjT
	Parent    *PolEntry
	Sync      DpStatusT
}

// PolEntry - a policer entry
type PolEntry struct {
	Key   PolKey
	Info  cmn.PolInfo
	Zone  *Zone
	HwNum uint64
	Stats PolStats
	Sync  uint32 // asynchronous datapath result; access atomically
	PObjs []PolObjInfo
}

// PolH - context container
type PolH struct {
	PolMap map[PolKey]*PolEntry
	Zone   *Zone
	Mark   *tk.Counter
}

// PolInit - initialize the policer subsystem
func PolInit(zone *Zone) *PolH {
	var nPh = new(PolH)
	nPh.PolMap = make(map[PolKey]*PolEntry)
	nPh.Zone = zone
	nPh.Mark = tk.NewCounter(1, MaxPols)
	return nPh
}

// PolInfoXlateValidate - validates info passed in pInfo and
// translates it to internally used units. A refusal is a typed
// cmn.ValidationError: the floor is the caller's answer, so it must
// reach them as a 400 with the reason, not the internal-error ref.
func PolInfoXlateValidate(pInfo *cmn.PolInfo) error {
	if pInfo.CommittedInfoRate < MinPolRate {
		return cmn.NewValidationError("committedInfoRate",
			"cir %d Mbps is below the minimum policer rate %d Mbps",
			pInfo.CommittedInfoRate, MinPolRate)
	}

	// PeakInfoRate=0 is valid for srTCM (single-rate, RFC2697) where only CIR is used
	if pInfo.PeakInfoRate != 0 && pInfo.PeakInfoRate < MinPolRate {
		return cmn.NewValidationError("peakInfoRate",
			"pir %d Mbps is below the minimum policer rate %d Mbps",
			pInfo.PeakInfoRate, MinPolRate)
	}

	pInfo.CommittedInfoRate = pInfo.CommittedInfoRate * 1000000
	pInfo.PeakInfoRate = pInfo.PeakInfoRate * 1000000

	if pInfo.CommittedBlkSize == 0 {
		pInfo.CommittedBlkSize = DflPolBlkSz
		pInfo.ExcessBlkSize = 2 * DflPolBlkSz
	} else {
		pInfo.ExcessBlkSize = 2 * pInfo.CommittedBlkSize
	}
	return nil
}

// PolObjValidate - validate object to be attached
func PolObjValidate(pObj *cmn.PolObj) bool {
	return validatePolObj(pObj) == nil
}

func validatePolObj(pObj *cmn.PolObj) error {
	if pObj.AttachMent != cmn.PolAttachPort && pObj.AttachMent != cmn.PolAttachLbRule &&
		pObj.AttachMent != cmn.PolAttachPortEgress {
		return errors.New("unsupported policer attachment type")
	}
	if pObj.AttachMent == cmn.PolAttachLbRule {
		parsed, err := parseLBRuleKey(pObj.PolObjName)
		if err != nil {
			return err
		}
		if !parsed.exact {
			return errors.New("lb-rule policer attachment requires VIP:PORT:PROTO or [VIP]:PORT:PROTO")
		}
	}
	return nil
}

// attached reports whether the policer is actually programmed: the policer
// object itself and every one of its attachment points must be in sync with
// the datapath. A policer with no attachment object shapes nothing and is
// therefore not attached.
func (p *PolEntry) attached() bool {
	if atomic.LoadUint32(&p.Sync) != 0 || len(p.PObjs) == 0 {
		return false
	}
	for idx := range p.PObjs {
		if p.PObjs[idx].Sync != 0 {
			return false
		}
	}
	return true
}

// publishAttachment republishes every policer's attachment state to the
// metrics store (loxilb_policer_attached). Wholesale replacement, so a
// deleted policer's series vanishes. Callers hold the routine lock that
// guards PolMap.
func (P *PolH) publishAttachment() {
	samples := make([]prom.PolicerAttachmentSample, 0, len(P.PolMap))
	for _, p := range P.PolMap {
		samples = append(samples, prom.PolicerAttachmentSample{
			Ident:    p.Key.PolName,
			Attached: p.attached(),
		})
	}
	prom.PublishPolicerAttachment(samples)
}

// PolGetAll - Get all of the policer in loxinet
func (P *PolH) PolGetAll() ([]cmn.PolMod, error) {
	var getPols []cmn.PolMod
	for pk, pe := range P.PolMap {
		var pol cmn.PolMod
		// Policy name getting
		pol.Ident = pk.PolName

		// Policy Info getting
		pol.Info.ColorAware = pe.Info.ColorAware
		pol.Info.PeakInfoRate = pe.Info.PeakInfoRate / 1000000
		pol.Info.CommittedInfoRate = pe.Info.CommittedInfoRate / 1000000
		pol.Info.CommittedBlkSize = pe.Info.CommittedBlkSize
		pol.Info.ExcessBlkSize = pe.Info.ExcessBlkSize
		pol.Info.PolType = pe.Info.PolType

		// Policy Target
		for _, target := range pe.PObjs {
			pol.Target = target.Args
		}

		// Attachment state — the datapath truth, not the create-time answer
		pol.Attached = pe.attached()

		// Append Policy
		getPols = append(getPols, pol)
	}
	return getPols, nil
}

// PolAdd - Add a policer in loxinet
func (P *PolH) PolAdd(pName string, pInfo cmn.PolInfo, pObjArgs cmn.PolObj) (int, error) {

	if err := validatePolObj(&pObjArgs); err != nil {
		tk.LogIt(tk.LogError, "policer add - %s: bad attach point: %v\n", pName, err)
		return PolAttachErr, fmt.Errorf("pol-attachpoint error: %w", err)
	}

	// The egress-direction port policer runs on the TC egress image, which is
	// only attached under --egr-hooks. Without the hook the bucket would exist
	// and never be consulted — refuse loudly instead of accepting a no-op.
	// Worded with " requires " so the API layer classifies this as an
	// operator-addressed validation rejection (400 with the reason in the
	// body) instead of the internal-error fall-through's correlation ref.
	if pObjArgs.AttachMent == cmn.PolAttachPortEgress && !mh.eHooks {
		tk.LogIt(tk.LogError, "policer add - %s: egress attach requires --egr-hooks\n", pName)
		return PolAttachErr, errors.New("egress policer attach requires --egr-hooks")
	}

	if err := PolInfoXlateValidate(&pInfo); err != nil {
		tk.LogIt(tk.LogError, "policer add - %s: %v\n", pName, err)
		return PolInfoErr, err
	}

	key := PolKey{pName}
	p, found := P.PolMap[key]

	if found == true {
		if p.Info != pInfo {
			return PolExistsErr, errors.New("pol-exist error: cant modify an existing policer (delete and re-create)")
		} else {
			return PolExistsErr, errors.New("pol-exists error")
		}
	}

	p = new(PolEntry)
	p.Key.PolName = pName
	p.Info = pInfo
	p.Zone = P.Zone
	p.HwNum, _ = P.Mark.GetCounter()
	if p.HwNum < 0 {
		return PolAllocErr, errors.New("pol-alloc error")
	}

	pObjInfo := PolObjInfo{Args: pObjArgs, Parent: p}

	// Append PObjs BEFORE DP call so DP can resolve TargetLBMark from attachments
	p.PObjs = append(p.PObjs, pObjInfo)

	P.PolMap[key] = p

	p.DP(DpCreate)
	if _, err := p.PObjs[len(p.PObjs)-1].PolObj2DP(DpCreate); err != nil {
		p.DP(DpRemove)
		delete(P.PolMap, key)
		P.Mark.PutCounter(p.HwNum)
		return PolAttachErr, fmt.Errorf("policer attachment programming failed: %w", err)
	}

	tk.LogIt(tk.LogInfo, "policer added - %s\n", pName)

	P.publishAttachment()

	return 0, nil
}

// PolAssociateLbRule - : associate a PRE-EXISTING policer ident to a VIP
// LB rule, reusing policer↔LB-rule association mechanism. lbKey is the
// IPv4 "VIP:PORT:PROTO" or IPv6 "[VIP]:PORT:PROTO" key that
// GetLBRuleMarkByKey resolves to the rule mark. loxilb only
// associates an EXISTING ident — an unresolvable ident surfaces PolNoExistErr (no
// silent-drop); the external Octavia driver owns creating the
// policy via /config/policy. The association is idempotent: re-associating the same
// ident→rule is a no-op (the LB-rule attachment is set, not appended twice).
func (P *PolH) PolAssociateLbRule(ident string, lbKey string) (int, error) {
	if ident == "" {
		// Empty ⇒ caller must not associate; treat as a no-op success so an absent
		// vip_qos_policy_id round-trips byte-identical. Defensive — the
		// LB-create caller already guards on a non-empty ident.
		return 0, nil
	}

	key := PolKey{ident}
	p, found := P.PolMap[key]
	if found == false {
		tk.LogIt(tk.LogError, "policer associate - %s: no such policer (vip_qos_policy_id)\n", ident)
		return PolNoExistErr, errors.New("no such policer error")
	}

	// Idempotent: if this LB-rule attachment already exists on the policer,
	// re-drive the DP sync instead of returning early — a rule deleted and
	// re-created keeps the association object but the fresh rule act starts
	// with polid 0.
	for idx := range p.PObjs {
		pObj := &p.PObjs[idx]
		if pObj.Args.AttachMent == cmn.PolAttachLbRule && pObj.Args.PolObjName == lbKey {
			if _, err := pObj.PolObj2DP(DpCreate); err != nil {
				return PolAttachErr, err
			}
			return 0, nil
		}
	}

	pObjArgs := cmn.PolObj{PolObjName: lbKey, AttachMent: cmn.PolAttachLbRule}
	if err := validatePolObj(&pObjArgs); err != nil {
		return PolAttachErr, fmt.Errorf("pol-attachpoint error: %w", err)
	}

	pObjInfo := PolObjInfo{Args: pObjArgs}
	pObjInfo.Parent = p
	// Append BEFORE the DP call so p.DP resolves TargetLBMark via GetLBRuleMarkByKey.
	p.PObjs = append(p.PObjs, pObjInfo)

	p.DP(DpCreate)
	if _, err := p.PObjs[len(p.PObjs)-1].PolObj2DP(DpCreate); err != nil {
		p.PObjs = p.PObjs[:len(p.PObjs)-1]
		p.DP(DpCreate)
		return PolAttachErr, err
	}

	tk.LogIt(tk.LogInfo, "policer %s associated to lb-rule %s (vip_qos_policy_id)\n", ident, lbKey)

	P.publishAttachment()

	return 0, nil
}

// PolDelete - Delete a policer from loxinet
func (P *PolH) PolDelete(pName string) (int, error) {

	key := PolKey{pName}
	p, found := P.PolMap[key]

	if found == false {
		tk.LogIt(tk.LogError, "policer delete - %s: not found error\n", pName)
		return PolNoExistErr, errors.New("no such policer error")
	}

	for idx, pObj := range p.PObjs {
		pP := &p.PObjs[idx]
		_, _ = pObj.PolObj2DP(DpRemove)
		pP.Parent = nil
	}

	p.DP(DpRemove)

	delete(P.PolMap, p.Key)
	defer P.Mark.PutCounter(p.HwNum)

	tk.LogIt(tk.LogInfo, "policer deleted - %s\n", pName)

	P.publishAttachment()

	return 0, nil
}

// PolPortDelete - if port related to any policer is deleted,
// we need to make sure that policer is resynced
func (P *PolH) PolPortDelete(name string) {
	for _, p := range P.PolMap {
		for idx, pObj := range p.PObjs {
			var pP *PolObjInfo
			if (pObj.Args.AttachMent == cmn.PolAttachPort ||
				pObj.Args.AttachMent == cmn.PolAttachPortEgress) &&
				pObj.Args.PolObjName == name {
				pP = &p.PObjs[idx]
				pP.Sync = 1
			}
		}
	}
}

// PolDestructAll - destroy all policers
func (P *PolH) PolDestructAll() {
	for _, p := range P.PolMap {
		P.PolDelete(p.Key.PolName)
	}
}

// PolTicker - a ticker routine for policers
func (P *PolH) PolTicker() {
	for _, p := range P.PolMap {
		if atomic.LoadUint32(&p.Sync) != 0 {
			p.DP(DpCreate)
			for idx := range p.PObjs {
				_, _ = p.PObjs[idx].PolObj2DP(DpCreate)
			}
		} else {
			p.DP(DpStatsGet)
			for idx, pObj := range p.PObjs {
				var pP *PolObjInfo
				pP = &p.PObjs[idx]
				if pP.Sync != 0 {
					_, _ = pP.PolObj2DP(DpCreate)
				} else {
					if pObj.Args.AttachMent == cmn.PolAttachPort ||
						pObj.Args.AttachMent == cmn.PolAttachPortEgress {
						port := pObj.Parent.Zone.Ports.PortFindByName(pObj.Args.PolObjName)
						if port == nil {
							pP.Sync = 1
						}
					} else if pObj.Args.AttachMent == cmn.PolAttachLbRule {
						// Detect a rule that was deleted and re-created: the fresh
						// rule act starts with polid 0 while this attachment
						// believes it is applied. Re-drive on the next tick.
						if !pObj.Parent.Zone.Rules.RuleQosPolInSync(pObj.Args.PolObjName, uint16(pObj.Parent.HwNum)) {
							pP.Sync = 1
						}
					}
				}
			}
		}
	}

	// Republish attachment state every tick so a re-drive that succeeded
	// above (Sync 1 -> 0) or a target that disappeared (0 -> 1) reaches the
	// loxilb_policer_attached gauge without waiting for a config change.
	P.publishAttachment()

	// collect DOCA meter stats when MeterOffload is active
	P.polTickerDocaMeterStats()
}

// polTickerDocaMeterStats queries DOCA shared meter stats for active meters.
// All CGO calls go through DocaBridge.submit (never direct C calls from PolTicker goroutine).
// P49-R2/R3: also drives the per-pipe HW counter collector and the
// kernel-bridge byte sampler — both piggyback the existing 10s PolTicker tick
// rather than spawning new goroutines (same pattern as dpu_metrics.go).
func (P *PolH) polTickerDocaMeterStats() {
	if mh.dpuMgr == nil {
		return
	}
	mh.dpuMgr.CollectMeterStats()
	mh.dpuMgr.CollectHwOffloadStats()
	SampleKernelBridgeBytes()
}

// PolObj2DP - Sync state of policer's attachment point with data-path
func (pObjInfo *PolObjInfo) PolObj2DP(work DpWorkT) (int, error) {

	// LB rule attachment. An L4 rule gets the policer id programmed into its
	// datapath act (dp_proxy_tacts.polid) via a rule re-sync; a fullproxy rule
	// gets the L7 byte shaper configured from the policer's rates instead (no
	// nat_map entry exists to police there). The rule may legitimately not
	// exist yet — policy objects can be created before their rule — so a
	// missing rule flags Sync and PolTicker re-drives until it appears.
	if pObjInfo.Args.AttachMent == cmn.PolAttachLbRule {
		zone := pObjInfo.Parent.Zone
		if zone == nil || zone.Rules == nil {
			pObjInfo.Sync = 1
			return -1, nil
		}
		polid := uint16(pObjInfo.Parent.HwNum)
		if work == DpRemove {
			polid = 0
		}
		code, err := zone.Rules.RuleQosPolAttach(pObjInfo.Args.PolObjName, polid,
			&pObjInfo.Parent.Info)
		if err != nil {
			if work == DpRemove {
				// Detach with the rule already gone needs nothing.
				pObjInfo.Sync = 0
				return 0, nil
			}
			if code == RuleArgsErr {
				// A deterministic dataplane/shaper configuration error cannot
				// heal on retry and must reach the REST/control-plane caller.
				tk.LogIt(tk.LogError, "policer %s -> lb-rule %s: %s\n",
					pObjInfo.Parent.Key.PolName, pObjInfo.Args.PolObjName, err)
				pObjInfo.Sync = 0
				return code, err
			}
			pObjInfo.Sync = 1
			return code, nil
		}
		pObjInfo.Sync = 0
		return 0, nil
	}

	if pObjInfo.Args.AttachMent != cmn.PolAttachPort &&
		pObjInfo.Args.AttachMent != cmn.PolAttachPortEgress {
		return PolAttachErr, errors.New("unsupported policer attachment type")
	}

	portProp := cmn.PortPropPol
	if pObjInfo.Args.AttachMent == cmn.PolAttachPortEgress {
		portProp = cmn.PortPropPolEgress
	}

	port := pObjInfo.Parent.Zone.Ports.PortFindByName(pObjInfo.Args.PolObjName)
	if port == nil {
		pObjInfo.Sync = 1
		return -1, nil
	}

	if work == DpCreate {
		_, err := pObjInfo.Parent.Zone.Ports.PortUpdateProp(port.Name, portProp,
			pObjInfo.Parent.Zone.Name, true, int(pObjInfo.Parent.HwNum))
		if err != nil {
			pObjInfo.Sync = 1
			return PolAttachErr, err
		}
	} else if work == DpRemove {
		pObjInfo.Parent.Zone.Ports.PortUpdateProp(port.Name, portProp,
			pObjInfo.Parent.Zone.Name, false, 0)
	}

	pObjInfo.Sync = 0

	return 0, nil
}

// DP - Sync state of policer with data-path
func (p *PolEntry) DP(work DpWorkT) int {

	if work == DpStatsGet {
		nStat := new(StatDpWorkQ)
		nStat.Work = work
		nStat.Mark = uint32(p.HwNum)
		nStat.Name = MapNameIpol
		nStat.Packets = &p.Stats.PacketsOk
		nStat.DropPackets = &p.Stats.PacketsNok
		nStat.Bytes = &p.Stats.Bytes

		mh.dp.ToDpCh <- nStat
		return 0
	}

	pwq := new(PolDpWorkQ)
	pwq.Work = work
	pwq.Mark = int(p.HwNum)
	pwq.Color = p.Info.ColorAware
	pwq.Cir = p.Info.CommittedInfoRate
	pwq.Pir = p.Info.PeakInfoRate
	pwq.Cbs = p.Info.CommittedBlkSize
	pwq.Ebs = p.Info.ExcessBlkSize
	pwq.Status = &p.Sync
	if work == DpCreate {
		atomic.StoreUint32(&p.Sync, 1)
	}
	pwq.Name = p.Key.PolName

	// resolve LB rule mark + VIP match info for DOCA meter pipe
	for _, pObj := range p.PObjs {
		if pObj.Args.AttachMent == cmn.PolAttachLbRule && pObj.Args.PolObjName != "" {
			if mark := p.Zone.Rules.GetLBRuleMarkByKey(pObj.Args.PolObjName); mark > 0 {
				pwq.TargetLBMark = mark
			}
			// Use the same parser as rule lookup so the DOCA meter match can
			// never interpret a different VIP/port/protocol tuple.
			if parsed, err := parseLBRuleKey(pObj.Args.PolObjName); err == nil && parsed.exact {
				pwq.MeterDstIP = tk.IPtonl(parsed.vip)
				pwq.MeterDstPort = tk.Htons(parsed.port)
				pwq.MeterProto = parsed.proto
			}
			break
		}
	}

	mh.dp.ToDpCh <- pwq

	return 0
}
