/*
 * Copyright (c) 2026 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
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
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/loxilb-io/loxilb/api/models"
	cmn "github.com/loxilb-io/loxilb/common"
)

// rawLoadbalancerBodyKey carries the LB request body past go-swagger's body
// consumer. The generated numeric model cannot distinguish an omitted field,
// an explicit zero, and JSON null, so handlers consult this raw presence map.
type rawLoadbalancerBodyKey struct{}

// WithRawLoadbalancerBody stores a load-balancer POST/PATCH body in the request
// context. setupGlobalMiddleware calls it before generated binding drains Body.
func WithRawLoadbalancerBody(ctx context.Context, raw []byte) context.Context {
	return context.WithValue(ctx, rawLoadbalancerBodyKey{}, raw)
}

// WithRawLoadbalancerBodyBuffer stores a lazy middleware capture. The request
// body is teed while generated binding consumes it, so the generated stack
// retains ownership of body consumption and read-error handling.
func WithRawLoadbalancerBodyBuffer(ctx context.Context, raw *bytes.Buffer) context.Context {
	return context.WithValue(ctx, rawLoadbalancerBodyKey{}, raw)
}

// rawBodyCapture returns the body the middleware captured for this request,
// and whether it captured one at all - an empty body and no capture are told
// apart.
func rawBodyCapture(ctx context.Context) ([]byte, bool) {
	switch v := ctx.Value(rawLoadbalancerBodyKey{}).(type) {
	case []byte:
		return v, true
	case *bytes.Buffer:
		return v.Bytes(), true
	}
	return nil, false
}

func rawLoadbalancerBodyFromContext(ctx context.Context) []byte {
	switch v := ctx.Value(rawLoadbalancerBodyKey{}).(type) {
	case []byte:
		return v
	case *bytes.Buffer:
		return v.Bytes()
	}
	return nil
}

// WithRawPatchBody is retained for callers and tests compiled against the
// original PATCH-only presence helper.
func WithRawPatchBody(ctx context.Context, raw []byte) context.Context {
	return WithRawLoadbalancerBody(ctx, raw)
}

func rawPatchBodyFromContext(ctx context.Context) []byte {
	return rawLoadbalancerBodyFromContext(ctx)
}

// loadbalancerRequestPresence records the exact keys and raw values supplied
// by a caller. Typed models remain the source of validated non-null values.
type loadbalancerRequestPresence struct {
	top     map[string]json.RawMessage
	svc     map[string]json.RawMessage
	tracked bool
}

type patchPresence = loadbalancerRequestPresence

func parseLoadbalancerRequestPresence(raw []byte) (*loadbalancerRequestPresence, error) {
	p := &loadbalancerRequestPresence{
		top:     map[string]json.RawMessage{},
		svc:     map[string]json.RawMessage{},
		tracked: len(raw) > 0,
	}
	if len(raw) == 0 {
		return p, nil
	}
	if err := json.Unmarshal(raw, &p.top); err != nil {
		return nil, err
	}
	if svcRaw, ok := p.top["serviceArguments"]; ok && len(svcRaw) > 0 {
		// serviceArguments:null is handled by generated required-field validation;
		// it intentionally yields no child-field presence here.
		_ = json.Unmarshal(svcRaw, &p.svc)
	}
	return p, nil
}

func parsePatchPresence(raw []byte) (*patchPresence, error) {
	return parseLoadbalancerRequestPresence(raw)
}

func (p *loadbalancerRequestPresence) svcPresent(key string) bool {
	_, ok := p.svc[key]
	return ok
}

func (p *loadbalancerRequestPresence) svcIsNull(key string) bool {
	v, ok := p.svc[key]
	return ok && bytes.Equal(bytes.TrimSpace(v), []byte("null"))
}

func (p *loadbalancerRequestPresence) topPresent(key string) bool {
	_, ok := p.top[key]
	return ok
}

func (p *loadbalancerRequestPresence) validatePDThresholds() error {
	for _, key := range []string{"pd_cache_threshold", "pd_balance_abs_threshold"} {
		if p.svcIsNull(key) {
			return fmt.Errorf("%s must not be null", key)
		}
	}
	return nil
}

// validatePrefixAffinity refuses an explicit null for the three prefix
// affinity fields: go-swagger decodes it to the same zero as an omission.
func (p *loadbalancerRequestPresence) validatePrefixAffinity() error {
	for _, key := range []string{"prefix_affinity_mode", "prefix_affinity_match_pct", "prefix_affinity_balance_abs"} {
		if p.svcIsNull(key) {
			return fmt.Errorf("%s must not be null", key)
		}
	}
	return nil
}

// validateKVNumericArguments performs the semantic and destination-width
// checks before handlers narrow generated signed values into uint32/uint16.
// Zero is an intentional declaration sentinel for these fields. JSON null is
// never a sentinel: go-swagger decodes it to the same scalar zero, so the raw
// presence map must reject it explicitly.
func (p *loadbalancerRequestPresence) validateKVNumericArguments(
	src *models.LoadbalanceEntryServiceArguments,
) error {
	for _, key := range []string{"kvBlockSize", "kvZmqPort", "kvDpRankCount", "pdBootstrapPort", "pd_prefill_timeout_sec"} {
		if p.svcIsNull(key) {
			return fmt.Errorf("%s must not be null", key)
		}
	}
	if src == nil {
		return nil
	}

	if src.KvBlockSize < 0 || src.KvBlockSize > int64(cmn.KVBlockSizeMax) {
		return fmt.Errorf("kvBlockSize must be 0 or within 1..%d", cmn.KVBlockSizeMax)
	}
	if src.KvZmqPort < 0 || src.KvZmqPort > 65535 {
		return fmt.Errorf("kvZmqPort must be 0 or within 1..65535")
	}
	if src.KvDpRankCount < 0 || src.KvDpRankCount > 8 {
		return fmt.Errorf("kvDpRankCount must be 0 or within 1..8")
	}
	if src.PdBootstrapPort < 0 || src.PdBootstrapPort > 65535 {
		return fmt.Errorf("pdBootstrapPort must be within 0..65535")
	}
	if src.PdPrefillTimeoutSec < 0 || src.PdPrefillTimeoutSec > int32(cmn.PDPrefillTimeoutSecMax) {
		return fmt.Errorf("pd_prefill_timeout_sec must be within 0..%d", cmn.PDPrefillTimeoutSecMax)
	}

	// Only exact modes create subscribers. Resolve both zero sentinels before
	// checking the inclusive last rank port, and keep the sum widened until it
	// has been proven to fit uint16.
	if src.KvExactMode == 1 || src.KvExactMode == 3 {
		base := uint64(src.KvZmqPort)
		if base == 0 {
			base = 5557
		}
		ranks := uint64(src.KvDpRankCount)
		if ranks == 0 {
			ranks = 1
		}
		if base+ranks-1 > 65535 {
			return fmt.Errorf("kvZmqPort + kvDpRankCount - 1 must be <= 65535 (base %d, ranks %d)", base, ranks)
		}
	}
	return nil
}

// fcQueueDepthMax is the largest capacity queue depth a rule may declare.
// The data plane bounds the queue ring by it; what actually scales with the
// depth is the parked client connections, about a megabyte each.
const fcQueueDepthMax = 65536

// validateFcQueueFields checks each capacity-queue field on its own: JSON
// null is never a sentinel (the binding decodes it to zero, so the raw
// presence map refuses it), the depth has a ceiling and the wait an hour.
// The rule that spans both fields (cmn.FcQueuePairError) is judged on the
// values that will be stored, after a POST replace or a PATCH is merged with
// the stored rule: the rule layer runs it for POST, the PATCH path on its
// merged rule.
func (p *loadbalancerRequestPresence) validateFcQueueFields(
	src *models.LoadbalanceEntryServiceArguments,
) error {
	for _, key := range []string{"fc_max_queue_depth", "fc_max_queue_wait_ms"} {
		if p.svcIsNull(key) {
			return fmt.Errorf("%s must not be null", key)
		}
	}
	if src == nil {
		return nil
	}
	if src.FcMaxQueueDepth < 0 || src.FcMaxQueueDepth > fcQueueDepthMax {
		return fmt.Errorf("fc_max_queue_depth must be within 0..%d", fcQueueDepthMax)
	}
	if src.FcMaxQueueWaitMs < 0 || src.FcMaxQueueWaitMs > 3600000 {
		return fmt.Errorf("fc_max_queue_wait_ms must be within 0..3600000")
	}
	return nil
}

// applyFcQueue copies the two capacity-queue declarations with their
// presence bits, the way applyPDThresholds does: a nonzero typed value is
// an update for callers without raw context, an explicit zero needs wire
// presence, and for PATCH the destination already holds the stored values.
func (p *loadbalancerRequestPresence) applyFcQueue(
	dst *cmn.LbServiceArg,
	src *models.LoadbalanceEntryServiceArguments,
) {
	if p.svcPresent("fc_max_queue_depth") || src.FcMaxQueueDepth != 0 {
		dst.FcMaxQueueDepth = uint32(src.FcMaxQueueDepth)
		dst.FcMaxQueueDepthPresent = p.svcPresent("fc_max_queue_depth")
	}
	if p.svcPresent("fc_max_queue_wait_ms") || src.FcMaxQueueWaitMs != 0 {
		dst.FcMaxQueueWaitMs = uint32(src.FcMaxQueueWaitMs)
		dst.FcMaxQueueWaitMsPresent = p.svcPresent("fc_max_queue_wait_ms")
	}
}

// fcGateKeys are the admission gate's rule fields beyond the queue pair.
var fcGateKeys = []string{"fc_mode", "fc_max_outstanding", "fc_ep_max_inflight",
	"fc_prefill_max_inflight", "fc_decode_max_inflight", "fc_telemetry_stale_ms",
	"fc_adaptive", "fc_warmup_ms", "fc_ttft_target_ms", "fc_tenant_max_share_pct",
	"fc_expose_headers"}

// validateFcGateFields checks the admission gate's rule fields on their
// own, like validateFcQueueFields: null is refused, each ceiling is bounded
// and fc_mode is one of its words (the generated model checks the enum as
// well; the rule layer checks again for callers without it).
func (p *loadbalancerRequestPresence) validateFcGateFields(
	src *models.LoadbalanceEntryServiceArguments,
) error {
	for _, key := range fcGateKeys {
		if p.svcIsNull(key) {
			return fmt.Errorf("%s must not be null", key)
		}
	}
	if src == nil {
		return nil
	}
	if _, err := cmn.FcModeToRule(src.FcMode); err != nil {
		return err
	}
	if _, err := cmn.FcAdaptiveToRule(src.FcAdaptive); err != nil {
		return err
	}
	if _, err := cmn.FcExposeHeadersToRule(src.FcExposeHeaders); err != nil {
		return err
	}
	for _, c := range []struct {
		name string
		v    int32
	}{
		{"fc_max_outstanding", src.FcMaxOutstanding},
		{"fc_ep_max_inflight", src.FcEpMaxInflight},
		{"fc_prefill_max_inflight", src.FcPrefillMaxInflight},
		{"fc_decode_max_inflight", src.FcDecodeMaxInflight},
	} {
		if c.v < 0 || c.v > cmn.FcCapMax {
			return fmt.Errorf("%s must be within 0..%d", c.name, cmn.FcCapMax)
		}
	}
	if src.FcTelemetryStaleMs < 0 || src.FcTelemetryStaleMs > cmn.FcTelemetryStaleMsMax {
		return fmt.Errorf("fc_telemetry_stale_ms must be within 0..%d", cmn.FcTelemetryStaleMsMax)
	}
	if src.FcWarmupMs < 0 || src.FcWarmupMs > cmn.FcWarmupMsMax {
		return fmt.Errorf("fc_warmup_ms must be within 0..%d", cmn.FcWarmupMsMax)
	}
	if src.FcTtftTargetMs < 0 || src.FcTtftTargetMs > cmn.FcTtftTargetMsMax {
		return fmt.Errorf("fc_ttft_target_ms must be within 0..%d", cmn.FcTtftTargetMsMax)
	}
	if src.FcTenantMaxSharePct < 0 || src.FcTenantMaxSharePct > cmn.FcTenantMaxSharePctMax {
		return fmt.Errorf("fc_tenant_max_share_pct must be within 0..%d", cmn.FcTenantMaxSharePctMax)
	}
	return nil
}

// fcBandKeys are the priority bands' rule fields.
var fcBandKeys = []string{"fc_wake_policy", "fc_band_weights", "fc_band_min_share_pct",
	"fc_critical_reserve_pct", "fc_band_wait_ms", "fc_band_queue_pct", "fc_shed_queue",
	"fc_tenant_wake", "fc_llmd_headers"}

// validateFcBandFields checks the priority bands' rule fields on their own,
// as validateFcGateFields does: null is refused, each switch is one of its
// words and each triple is three whole numbers within its range. The rules
// that span the fields run in the rule layer on the merged declaration.
func (p *loadbalancerRequestPresence) validateFcBandFields(
	src *models.LoadbalanceEntryServiceArguments,
) error {
	for _, key := range fcBandKeys {
		if p.svcIsNull(key) {
			return fmt.Errorf("%s must not be null", key)
		}
	}
	if src == nil {
		return nil
	}
	if _, err := cmn.FcWakePolicyToRule(src.FcWakePolicy); err != nil {
		return err
	}
	if _, err := cmn.FcSwitchToRule("fc_shed_queue", src.FcShedQueue); err != nil {
		return err
	}
	if _, err := cmn.FcTenantWakeToRule(src.FcTenantWake); err != nil {
		return err
	}
	if _, err := cmn.FcSwitchToRule("fc_llmd_headers", src.FcLlmdHeaders); err != nil {
		return err
	}
	for _, t := range []struct {
		name  string
		v     string
		limit uint32
	}{
		{"fc_band_weights", src.FcBandWeights, cmn.FcBandWeightMax},
		{"fc_band_min_share_pct", src.FcBandMinSharePct, cmn.FcBandPctMax},
		{"fc_band_wait_ms", src.FcBandWaitMs, cmn.FcBandWaitMsMax},
		{"fc_band_queue_pct", src.FcBandQueuePct, cmn.FcBandPctMax},
	} {
		if _, err := cmn.FcBandTripleParse(t.name, t.v, t.limit); err != nil {
			return err
		}
	}
	if src.FcCriticalReservePct < 0 || src.FcCriticalReservePct > cmn.FcBandPctMax {
		return fmt.Errorf("fc_critical_reserve_pct must be within 0..%d", cmn.FcBandPctMax)
	}
	return nil
}

// applyFcBand copies the priority bands' rule fields with their presence
// bits, as applyFcGate does for the rest of the gate.
func (p *loadbalancerRequestPresence) applyFcBand(
	dst *cmn.LbServiceArg,
	src *models.LoadbalanceEntryServiceArguments,
) {
	for _, f := range []struct {
		key     string
		v       string
		dst     *string
		present *bool
	}{
		{"fc_wake_policy", src.FcWakePolicy, &dst.FcWakePolicy, &dst.FcWakePolicyPresent},
		{"fc_band_weights", src.FcBandWeights, &dst.FcBandWeights, &dst.FcBandWeightsPresent},
		{"fc_band_min_share_pct", src.FcBandMinSharePct, &dst.FcBandMinSharePct, &dst.FcBandMinSharePctPresent},
		{"fc_band_wait_ms", src.FcBandWaitMs, &dst.FcBandWaitMs, &dst.FcBandWaitMsPresent},
		{"fc_band_queue_pct", src.FcBandQueuePct, &dst.FcBandQueuePct, &dst.FcBandQueuePctPresent},
		{"fc_shed_queue", src.FcShedQueue, &dst.FcShedQueue, &dst.FcShedQueuePresent},
		{"fc_tenant_wake", src.FcTenantWake, &dst.FcTenantWake, &dst.FcTenantWakePresent},
		{"fc_llmd_headers", src.FcLlmdHeaders, &dst.FcLlmdHeaders, &dst.FcLlmdHeadersPresent},
	} {
		if p.svcPresent(f.key) || f.v != "" {
			*f.dst = f.v
			*f.present = p.svcPresent(f.key)
		}
	}
	if p.svcPresent("fc_critical_reserve_pct") || src.FcCriticalReservePct != 0 {
		dst.FcCriticalReservePct = uint32(src.FcCriticalReservePct)
		dst.FcCriticalReservePctPresent = p.svcPresent("fc_critical_reserve_pct")
	}
}

// validateHalfCloseMode checks half_close_mode on its own, as
// validateFcGateFields does for the gate: null is refused and the value is
// one of its words (the rule layer checks again for callers without it).
func (p *loadbalancerRequestPresence) validateHalfCloseMode(
	src *models.LoadbalanceEntryServiceArguments,
) error {
	if p.svcIsNull("half_close_mode") {
		return fmt.Errorf("half_close_mode must not be null")
	}
	if src == nil {
		return nil
	}
	_, err := cmn.HalfCloseModeToRule(src.HalfCloseMode)
	return err
}

// applyHalfCloseMode copies half_close_mode with its presence bit, as
// applyFcGate does for fc_mode.
func (p *loadbalancerRequestPresence) applyHalfCloseMode(
	dst *cmn.LbServiceArg,
	src *models.LoadbalanceEntryServiceArguments,
) {
	if p.svcPresent("half_close_mode") || src.HalfCloseMode != "" {
		dst.HalfCloseMode = src.HalfCloseMode
		dst.HalfCloseModePresent = p.svcPresent("half_close_mode")
	}
}

// validateAIDefaultReservation checks the default reservation's two fields
// on their own, as validateHalfCloseMode does: null is refused, the switch
// is one of its words and the value is bounded (the rule layer checks again
// for callers without the handler).
func (p *loadbalancerRequestPresence) validateAIDefaultReservation(
	src *models.LoadbalanceEntryServiceArguments,
) error {
	for _, key := range []string{"ai_default_reservation", "ai_default_max_tokens", "ai_objective_strict"} {
		if p.svcIsNull(key) {
			return fmt.Errorf("%s must not be null", key)
		}
	}
	if src == nil {
		return nil
	}
	if _, err := cmn.AIDefaultReservationToRule(src.AiDefaultReservation); err != nil {
		return err
	}
	if src.AiDefaultMaxTokens < 0 || int64(src.AiDefaultMaxTokens) > int64(cmn.AIDefaultMaxTokensMax) {
		return fmt.Errorf("ai_default_max_tokens must be within 0..%d", cmn.AIDefaultMaxTokensMax)
	}
	return nil
}

// applyAIDefaultReservation copies the default reservation's two fields
// with their presence bits, as applyHalfCloseMode does.
func (p *loadbalancerRequestPresence) applyAIDefaultReservation(
	dst *cmn.LbServiceArg,
	src *models.LoadbalanceEntryServiceArguments,
) {
	if p.svcPresent("ai_default_reservation") || src.AiDefaultReservation != "" {
		dst.AIDefaultReservation = src.AiDefaultReservation
		dst.AIDefaultReservationPresent = p.svcPresent("ai_default_reservation")
	}
	if p.svcPresent("ai_default_max_tokens") || src.AiDefaultMaxTokens != 0 {
		dst.AIDefaultMaxTokens = uint32(src.AiDefaultMaxTokens)
		dst.AIDefaultMaxTokensPresent = p.svcPresent("ai_default_max_tokens")
	}
}

// applyAIObjectiveStrict copies ai_objective_strict with its presence bit,
// as applyAIDefaultReservation does.
func (p *loadbalancerRequestPresence) applyAIObjectiveStrict(
	dst *cmn.LbServiceArg,
	src *models.LoadbalanceEntryServiceArguments,
) {
	if p.svcPresent("ai_objective_strict") || src.AiObjectiveStrict {
		dst.AIObjectiveStrict = src.AiObjectiveStrict
		dst.AIObjectiveStrictPresent = p.svcPresent("ai_objective_strict")
	}
}

// applyFcGate copies the admission gate's rule fields with their presence
// bits, as applyFcQueue does for the queue pair.
func (p *loadbalancerRequestPresence) applyFcGate(
	dst *cmn.LbServiceArg,
	src *models.LoadbalanceEntryServiceArguments,
) {
	if p.svcPresent("fc_mode") || src.FcMode != "" {
		dst.FcMode = src.FcMode
		dst.FcModePresent = p.svcPresent("fc_mode")
	}
	if p.svcPresent("fc_adaptive") || src.FcAdaptive != "" {
		dst.FcAdaptive = src.FcAdaptive
		dst.FcAdaptivePresent = p.svcPresent("fc_adaptive")
	}
	if p.svcPresent("fc_expose_headers") || src.FcExposeHeaders != "" {
		dst.FcExposeHeaders = src.FcExposeHeaders
		dst.FcExposeHeadersPresent = p.svcPresent("fc_expose_headers")
	}
	for _, f := range []struct {
		key     string
		v       int32
		dst     *uint32
		present *bool
	}{
		{"fc_max_outstanding", src.FcMaxOutstanding, &dst.FcMaxOutstanding, &dst.FcMaxOutstandingPresent},
		{"fc_ep_max_inflight", src.FcEpMaxInflight, &dst.FcEpMaxInflight, &dst.FcEpMaxInflightPresent},
		{"fc_prefill_max_inflight", src.FcPrefillMaxInflight, &dst.FcPrefillMaxInflight, &dst.FcPrefillMaxInflightPresent},
		{"fc_decode_max_inflight", src.FcDecodeMaxInflight, &dst.FcDecodeMaxInflight, &dst.FcDecodeMaxInflightPresent},
		{"fc_telemetry_stale_ms", src.FcTelemetryStaleMs, &dst.FcTelemetryStaleMs, &dst.FcTelemetryStaleMsPresent},
		{"fc_warmup_ms", src.FcWarmupMs, &dst.FcWarmupMs, &dst.FcWarmupMsPresent},
		{"fc_ttft_target_ms", src.FcTtftTargetMs, &dst.FcTtftTargetMs, &dst.FcTtftTargetMsPresent},
		{"fc_tenant_max_share_pct", src.FcTenantMaxSharePct, &dst.FcTenantMaxSharePct, &dst.FcTenantMaxSharePctPresent},
	} {
		if p.svcPresent(f.key) || f.v != 0 {
			*f.dst = uint32(f.v)
			*f.present = p.svcPresent(f.key)
		}
	}
}

// validateConnectionLimit rejects an explicit null. The generated model
// declares connectionLimit as uint32, so a negative or oversized number never
// reaches the handler; null is the one value the binding decodes to the zero
// sentinel, and zero means unlimited, so the raw presence map has to refuse it.
func (p *loadbalancerRequestPresence) validateConnectionLimit() error {
	if p.svcIsNull("connectionLimit") {
		return fmt.Errorf("connectionLimit must not be null")
	}
	return nil
}

var chwblRequestKeys = []string{
	"chwbl_prefix_hash_level",
	"chwbl_prefix_hash_flags",
	"chwbl_mean_load_factor",
	"chwbl_replication",
	"chwbl_enable_cache_salt",
}

func (p *loadbalancerRequestPresence) anyCHWBLPresent() bool {
	for _, key := range chwblRequestKeys {
		if p.svcPresent(key) {
			return true
		}
	}
	return false
}

// validateCHWBLArguments rejects declarations that would otherwise be stored
// but ignored by the userspace selector. Scalar bounds are repeated here so
// direct handler tests and generated-server calls share one semantic gate.
func (p *loadbalancerRequestPresence) validateCHWBLArguments(
	src *models.LoadbalanceEntryServiceArguments,
) error {
	for _, key := range chwblRequestKeys {
		if p.svcIsNull(key) {
			return fmt.Errorf("%s must not be null", key)
		}
	}
	if src == nil {
		return nil
	}

	declared := p.anyCHWBLPresent()
	if !p.tracked {
		declared = src.ChwblPrefixHashLevel != nil || src.ChwblPrefixHashFlags != nil ||
			src.ChwblMeanLoadFactor != 0 || src.ChwblReplication != 0 ||
			(src.ChwblEnableCacheSalt != nil && *src.ChwblEnableCacheSalt)
	}
	if declared && (src.Mode != int32(cmn.LBModeFullProxy) ||
		(src.Sel != int64(cmn.LbSelCHWBL) && src.Sel != int64(cmn.LbSelWRRHash))) {
		return fmt.Errorf("CHWBL fields require mode=4 and sel=8 or sel=10")
	}

	level := int64(cmn.CHWBLPrefixHashLevelDefault)
	if src.ChwblPrefixHashLevel != nil {
		level = *src.ChwblPrefixHashLevel
	}
	if level < 1 || level > 3 {
		return fmt.Errorf("chwbl_prefix_hash_level must be within 1..3")
	}
	flags := int64(0)
	if src.ChwblPrefixHashFlags != nil {
		flags = *src.ChwblPrefixHashFlags
	}
	if flags < 0 || flags > 255 {
		return fmt.Errorf("chwbl_prefix_hash_flags must be within 0..255")
	}
	levelMask := int64(0x1f)
	if level >= 2 {
		levelMask |= 0x20
	}
	if level >= 3 {
		levelMask |= 0xc0
	}
	if flags != 0 && flags&^levelMask != 0 {
		return fmt.Errorf("chwbl_prefix_hash_flags enables inputs above chwbl_prefix_hash_level")
	}
	if src.ChwblMeanLoadFactor != 0 &&
		(src.ChwblMeanLoadFactor < 100 || src.ChwblMeanLoadFactor > 300) {
		return fmt.Errorf("chwbl_mean_load_factor must be within 100..300")
	}
	if src.ChwblReplication != 0 &&
		(src.ChwblReplication < 1 || src.ChwblReplication > 1024) {
		return fmt.Errorf("chwbl_replication must be within 1..1024")
	}
	if src.ChwblEnableCacheSalt != nil && *src.ChwblEnableCacheSalt &&
		flags != 0 && flags&0x08 == 0 {
		return fmt.Errorf("chwbl_enable_cache_salt requires cache_salt flag bit 3 when flags are explicit")
	}
	return nil
}

func (p *loadbalancerRequestPresence) applyCHWBLArguments(
	dst *cmn.LbServiceArg,
	src *models.LoadbalanceEntryServiceArguments,
) {
	dst.CHWBLPresenceTracked = p.tracked
	if src.ChwblPrefixHashLevel != nil {
		dst.CHWBLPrefixHashLevel = int(*src.ChwblPrefixHashLevel)
	}
	dst.CHWBLPrefixHashLevelPresent = p.svcPresent("chwbl_prefix_hash_level")
	if src.ChwblPrefixHashFlags != nil {
		dst.CHWBLPrefixHashFlags = int(*src.ChwblPrefixHashFlags)
	}
	dst.CHWBLPrefixHashFlagsPresent = p.svcPresent("chwbl_prefix_hash_flags")
	if src.ChwblMeanLoadFactor != 0 {
		dst.CHWBLMeanLoadFactor = int(src.ChwblMeanLoadFactor)
	}
	dst.CHWBLMeanLoadFactorPresent = p.svcPresent("chwbl_mean_load_factor")
	if src.ChwblReplication != 0 {
		dst.CHWBLReplication = int(src.ChwblReplication)
	}
	dst.CHWBLReplicationPresent = p.svcPresent("chwbl_replication")
	if src.ChwblEnableCacheSalt != nil {
		dst.CHWBLEnableCacheSalt = *src.ChwblEnableCacheSalt
	}
	dst.CHWBLEnableCacheSaltPresent = p.svcPresent("chwbl_enable_cache_salt")
}

// validateUnsupportedKVNumericPatch makes PATCH ownership explicit. The
// canonical PATCH path supports the two P/D thresholds, but not KV transport
// geometry. Silently ignoring these keys would turn a successful response into
// false configuration evidence.
func (p *loadbalancerRequestPresence) validateUnsupportedKVNumericPatch() error {
	for _, key := range []string{"kvBlockSize", "kvZmqPort", "kvDpRankCount", "pdBootstrapPort", "pd_prefill_timeout_sec"} {
		if p.svcPresent(key) {
			return fmt.Errorf("PATCH does not support field: %s", key)
		}
	}
	return nil
}

func (p *loadbalancerRequestPresence) validateUnsupportedCHWBLPatch() error {
	for _, key := range chwblRequestKeys {
		if p.svcPresent(key) {
			return fmt.Errorf("PATCH does not support field: %s", key)
		}
	}
	return nil
}

// applyPDThresholds copies validated declarations and their presence bits.
// A nonzero typed value remains an update for direct/legacy handler callers
// that do not pass raw context. Explicit zero still requires wire presence.
// For PATCH the destination starts with the current stored declaration.
func (p *loadbalancerRequestPresence) applyPDThresholds(
	dst *cmn.LbServiceArg,
	src *models.LoadbalanceEntryServiceArguments,
) {
	if p.svcPresent("pd_cache_threshold") || src.PdCacheThreshold != 0 {
		dst.PDCacheThreshold = uint8(src.PdCacheThreshold)
		dst.PDCacheThresholdPresent = p.svcPresent("pd_cache_threshold")
	}
	if p.svcPresent("pd_balance_abs_threshold") || src.PdBalanceAbsThreshold != 0 {
		dst.PDBalanceAbsThreshold = uint8(src.PdBalanceAbsThreshold)
		dst.PDBalanceAbsThresholdPresent = p.svcPresent("pd_balance_abs_threshold")
	}
}

// applyPrefixAffinity copies the prefix affinity declaration the way
// applyPDThresholds does; an omitted mode keeps what dst holds (the stored
// mode for PATCH, "" for POST, which the rule layer merges on a replace).
func (p *loadbalancerRequestPresence) applyPrefixAffinity(
	dst *cmn.LbServiceArg,
	src *models.LoadbalanceEntryServiceArguments,
) {
	if p.svcPresent("prefix_affinity_mode") || src.PrefixAffinityMode != "" {
		dst.PrefixAffinityMode = src.PrefixAffinityMode
	}
	if p.svcPresent("prefix_affinity_match_pct") || src.PrefixAffinityMatchPct != 0 {
		dst.PrefixAffinityMatchPct = uint8(src.PrefixAffinityMatchPct)
		dst.PrefixAffinityMatchPctPresent = p.svcPresent("prefix_affinity_match_pct")
	}
	if p.svcPresent("prefix_affinity_balance_abs") || src.PrefixAffinityBalanceAbs != 0 {
		dst.PrefixAffinityBalanceAbs = uint8(src.PrefixAffinityBalanceAbs)
		dst.PrefixAffinityBalanceAbsPresent = p.svcPresent("prefix_affinity_balance_abs")
	}
}
