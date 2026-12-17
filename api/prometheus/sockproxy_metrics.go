package prometheus

/*
#cgo CFLAGS: -I../../loxilb-ebpf/common
#include <stdint.h>

// Forward declaration - actual definition in sockproxy.c
typedef struct proxy_metrics_snapshot {
    // Gauges (point-in-time counts)
    uint64_t active_connections;
    uint64_t active_ssl_connections;
    uint64_t cache_backpressure_active;
    uint64_t conversation_sessions;
    uint64_t h2_sessions;

    // Counters (cumulative atomics)
    uint64_t cache_high_water_events;
    uint64_t conversation_hits;
    uint64_t conversation_misses;
    uint64_t h2_total_streams;
    uint64_t chunked_responses;
    uint64_t cache_drain_partial;
    uint64_t peer_eof_graceful;
    uint64_t conversation_ttl_expired;

    // L7 Metrics: HTTP Response Counters
    uint64_t http_responses_total;
    uint64_t http_status_2xx;
    uint64_t http_status_3xx;
    uint64_t http_status_4xx;
    uint64_t http_status_5xx;

    // L7 Metrics: TTFB Latency Histogram (C-side buckets)
    uint64_t latency_bucket[12];
    uint64_t latency_sum_us;
    uint64_t latency_count;

    // Histograms (samples - future use)
    uint64_t cache_size_samples[100];
    uint32_t cache_size_sample_count;

    // CHWBL (optional)
    float chwbl_load_imbalance_ratio;

    // P/D Buffer: kv_transfer_params overflow counter
    uint64_t pd_kv_params_overflow;

    // P/D Production Hardening gauges
    uint64_t pd_sessions_active;
    uint64_t pd_trie_nodes;
    uint64_t pd_cb_flips;
    uint64_t pd_fallback_to_normal;

    // KV Tier 1.5 routing diagnostics (per-guard miss + fallthrough)
    uint64_t pd_kv_t15_miss_mode_off;
    uint64_t pd_kv_t15_miss_warmup;
    uint64_t pd_kv_t15_miss_text_empty;
    uint64_t pd_kv_t15_miss_model_empty;
    uint64_t pd_kv_t15_miss_tokenize;
    uint64_t pd_kv_t15_miss_hashes;
    uint64_t pd_kv_t15_miss_no_worker;
    uint64_t pd_kv_t15_miss_excluded;
    uint64_t pd_kv_t15_miss_shallow;
    uint64_t pd_kv_t15_miss_not_ready;
    uint64_t pd_kv_t15_miss_api_mode;
    uint64_t pd_kv_t15_miss_unsupported;
    uint64_t pd_kv_t15_miss_runtime_fault;
    uint64_t pd_kv_t15_fallthrough_total;

    // CB proactive heal + per-EP admission layer
    // counters. TAIL-APPEND ONLY — twin-declared in
    // loxilb-ebpf/common/sockproxy_metrics.h; keep BOTH in lockstep, same commit.
    uint64_t pd_cb_proactive_heal;
    uint64_t pd_admission_shed;
    uint64_t pd_admission_queued;

    // Failover observability counters. TAIL-APPEND ONLY — twin-declared in
    // loxilb-ebpf/common/sockproxy_metrics.h and proxy_metrics_stub.c; keep
    // ALL THREE in lockstep, same commit.
    uint64_t pd_prefill_ep_died;
    uint64_t pd_decode_ep_died;
    uint64_t pd_decode_zero_byte_eof;
    uint64_t pd_connect_failover;
    uint64_t lb_select_failure_shutdown;

    // SGLang P/D dual-dispatch counters. TAIL-APPEND ONLY — twin-declared in
    // loxilb-ebpf/common/sockproxy_metrics.h and proxy_metrics_stub.c; keep
    // ALL THREE in lockstep, same commit.
    uint64_t pd_sg_prefill_abort_decode;
    uint64_t pd_sg_decode_close_drain;
    uint64_t pd_sg_room_retry;
    uint64_t pd_sg_prefill_reject_relay;
    uint64_t pd_sg_oversize_reject;

    // TRT-LLM sequential-dialect counters (tail-append, three-way lockstep)
    uint64_t pd_trt_ctx_early_exit;

    // Relay-cache footprint gauges. The backpressure watermark is per
    // connection (PROXY_CACHE_HIGH_WATER), so nothing reports what the
    // process is holding in aggregate; these do. TAIL-APPEND ONLY —
    // twin-declared in loxilb-ebpf/common/sockproxy_metrics.h and
    // proxy_metrics_stub.c; keep ALL THREE in lockstep, same commit.
    uint64_t cache_bytes_total;
    uint64_t cache_bytes_max_conn;
    uint64_t cache_conns_queued;

    // Same-EP reconnect counters (transient backend connect failure on an
    // affinity-bearing service). TAIL-APPEND ONLY — twin-declared in
    // loxilb-ebpf/common/sockproxy_metrics.h and proxy_metrics_stub.c;
    // keep ALL THREE in lockstep, same commit.
    uint64_t pd_connect_retry_same_ep;
    uint64_t pd_connect_retry_same_ep_ok;

    // Bounded-admission overflow shed (parked FIFO full on every eligible
    // EP -> 429). TAIL-APPEND ONLY — twin-declared in
    // loxilb-ebpf/common/sockproxy_metrics.h and proxy_metrics_stub.c;
    // keep ALL THREE in lockstep, same commit.
    uint64_t pd_admission_overflow_shed;

    // Client connections dropped for not completing their request headers
    // within the listener's deadline. TAIL-APPEND ONLY — twin-declared in
    // loxilb-ebpf/common/sockproxy_metrics.h and proxy_metrics_stub.c;
    // keep ALL THREE in lockstep, same commit.
    uint64_t hdr_deadline_drops;
    uint64_t proxy_context_inflight;
    uint64_t proxy_accept_blocked;
    uint64_t proxy_accept_bound;

    // Half-close observation (sockproxy_hc.c): [entry][stream][bound],
    // [entry][outcome], [path][early and owed], [family], [stream][bound].
    // TAIL-APPEND ONLY — twin-declared in loxilb-ebpf/common/sockproxy_metrics.h
    // and proxy_metrics_stub.c; keep ALL THREE in lockstep, same commit
    // (TestProxyMetricsSnapshotLockstep).
    uint64_t hc_fin_gap_bucket[4][3][15];
    uint64_t hc_fin_gap_sum_us[4][3];
    uint64_t hc_fin_gap_count[4][3];
    uint64_t hc_fin_total[7][6];
    uint64_t hc_accel_early_fin;
    uint64_t hc_tls_fin[3][2];
    uint64_t hc_client_reset;
    uint64_t hc_user_agent[13];
    uint64_t hc_first_gap_bucket[3][15];
    uint64_t hc_first_gap_sum_us[3];
    uint64_t hc_first_gap_count[3];
    uint64_t hc_max_gap_bucket[3][15];
    uint64_t hc_max_gap_sum_us[3];
    uint64_t hc_max_gap_count[3];

    // Half-close holds (sockproxy_hold.c): gauges, then counters; hold_ended
    // by enum sp_hold_end, hold_expired by [answer had begun][enum hc_stream].
    // TAIL-APPEND ONLY — same three-way lockstep as the block above.
    uint64_t hold_held;
    uint64_t hold_oldest_ms;
    uint64_t hold_allowed;
    uint64_t hold_cap_sec;
    uint64_t hold_begun;
    uint64_t hold_ended[7];
    uint64_t hold_expired[2][3];
    uint64_t hold_refused_residue;
    uint64_t hold_reentry;
    uint64_t hold_empty_out;
    uint64_t hold_accel_skipped;
    uint64_t hold_default_mode;

    // Tier-1.5 routing cost and match depth. TAIL-APPEND ONLY — twin-declared
    // in loxilb-ebpf/common/sockproxy_metrics.h and proxy_metrics_stub.c;
    // keep ALL THREE in lockstep, same commit.
    uint64_t kv_stage_bucket[4][2][12];
    uint64_t kv_stage_sum_us[4][2];
    uint64_t kv_stage_count[4][2];
    uint64_t kv_blocks_bucket[2][12];
    uint64_t kv_blocks_sum[2];
    uint64_t kv_blocks_count[2];

    // Streams that ended before their terminator. TAIL-APPEND ONLY —
    // twin-declared in loxilb-ebpf/common/sockproxy_metrics.h and
    // proxy_metrics_stub.c; keep ALL THREE in lockstep, same commit.
    uint64_t stream_abandon_total[3];
    uint64_t stream_abandon_age_bucket[3][12];
    uint64_t stream_abandon_age_sum_s[3];
    uint64_t stream_abandon_age_count[3];
    uint64_t stream_stall_abort_sec;

    // Pools allocated and not yet freed, and pools freed (sockproxy_pool.h). TAIL-APPEND ONLY — same three-way lockstep.
    uint64_t pools_live;
    uint64_t pools_freed_total;

    // Terminators the graceful-[DONE] sweep wrote for a silent decode engine (the mechanism behind decode/truncated). TAIL-APPEND ONLY — same three-way lockstep.
    uint64_t pd_terminator_synthesized;

    // Clients a reaper ended from the health thread because their owner worker could not be handed the end (F-13). TAIL-APPEND ONLY — same three-way lockstep.
    uint64_t reap_fallback;

    // Requests that reached dispatch with no usable Host on a listener whose pools name models (ROUTE-01's second defence). TAIL-APPEND ONLY — same three-way lockstep.
    uint64_t route_host_missing;

    // P/D admission units held now, and clients parked on a prefill endpoint's queue. TAIL-APPEND ONLY — same three-way lockstep.
    uint64_t pd_prefill_inflight;
    uint64_t pd_decode_inflight;
    uint64_t pd_parked_connections;

    // Frontend TLS handshakes that did not complete, by why they ended: [0] deadline, [1] error, [2] peer closed. TAIL-APPEND ONLY — same three-way lockstep.
    uint64_t tls_hs_drops[3];

    // Frontend TLS handshakes waiting now, and the ones evicted at LLB_TLS_HS_MAX_PENDING. TAIL-APPEND ONLY — same three-way lockstep.
    uint64_t tls_hs_pending;
    uint64_t tls_hs_evicted;

    // The backend pool: connections taken from it, parked in it now, and taken ones that ended before any answer byte. TAIL-APPEND ONLY — same three-way lockstep.
    uint64_t bepool_reuse;
    uint64_t bepool_idle;
    uint64_t bepool_unanswered;
} proxy_metrics_snapshot_t;
_Static_assert(sizeof(proxy_metrics_snapshot_t) == 6160,
               "proxy_metrics_snapshot_t: keep the C, Go and stub mirrors aligned");

// C function from sockproxy.c
extern proxy_metrics_snapshot_t proxy_get_metrics(void);
*/
import "C"

import (
	"context"
	"strconv"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// ============================================================================
// SOCKPROXY METRICS - Following LoxiLB promauto Pattern
// ============================================================================
// Pattern: datapathMetrics.NewGauge/Counter (auto-registers, no manual registration)
// Collection: Periodic updates via RunSockproxyMetrics goroutine
// Delta Calculation: For cumulative C atomics (same as security metrics)
// ============================================================================

var (
	// ========================================================================
	// TIER 1 METRICS - Critical AI/LLM Metrics (10s collection)
	// ========================================================================

	// Metric #1: Cache Backpressure Ratio
	proxyCacheBackpressureRatio = datapathMetrics.NewGauge(
		prometheus.GaugeOpts{
			Name: "loxilb_proxy_cache_backpressure_ratio",
			Help: "Ratio of connections with active cache backpressure (0.0-1.0). High values indicate sustained cache pressure.",
		},
	)

	// Metric #2: Session Affinity Hits / Misses (Counters)
	// Raw counters instead of a lifetime hit-rate ratio: the windowed rate is
	// derivable in PromQL, e.g.
	// rate(loxilb_proxy_conversation_hits_total[5m]) /
	//   (rate(loxilb_proxy_conversation_hits_total[5m]) + rate(loxilb_proxy_conversation_misses_total[5m]))
	proxyConversationHitsTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_conversation_hits_total",
			Help: "Total conversation mapping lookups that hit an existing session affinity entry.",
		},
	)
	proxyConversationMissesTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_conversation_misses_total",
			Help: "Total conversation mapping lookups that missed (no session affinity entry).",
		},
	)

	// Metric #5: Cache High Water Events (Counter)
	proxyCacheHighWaterEventsTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_cache_high_water_events_total",
			Help: "Total cache backpressure activations. Monotonic counter tracking adaptive backpressure triggers.",
		},
	)

	// Relay-cache footprint. Backpressure is decided per connection against a
	// 12MB watermark (768KB for chunked), so a body well under it never trips
	// anything and the proxy holds it whole while a slow backend drains. What
	// the process holds in AGGREGATE is these three; the high-water counter
	// above only says the per-connection limit fired somewhere.
	proxyCacheBytes = datapathMetrics.NewGauge(
		prometheus.GaugeOpts{
			Name: "loxilb_proxy_cache_bytes",
			Help: "Relay payload currently cached across all proxy connections, in bytes. Scales with concurrent in-flight body volume against slow backends; bounded per connection but not in aggregate.",
		},
	)
	proxyCacheBytesMaxConn = datapathMetrics.NewGauge(
		prometheus.GaugeOpts{
			Name: "loxilb_proxy_cache_bytes_max_conn",
			Help: "Largest relay cache held by any single connection, in bytes. Approaching the 12MB watermark (768KB chunked) means backpressure is about to engage on that connection.",
		},
	)
	proxyCacheConnsQueued = datapathMetrics.NewGauge(
		prometheus.GaugeOpts{
			Name: "loxilb_proxy_cache_conns_queued",
			Help: "Connections currently holding cached relay payload. Denominator for mean bytes per queued connection.",
		},
	)

	// ========================================================================
	// TIER 2 METRICS - Important Observability (30s collection)
	// ========================================================================

	// Metric #6: Active Connections
	proxyActiveConnections = datapathMetrics.NewGauge(
		prometheus.GaugeOpts{
			Name: "loxilb_proxy_active_connections",
			Help: "Current number of active proxy connections (all types).",
		},
	)

	// Metric #7: Active SSL Connections
	proxyActiveSslConnections = datapathMetrics.NewGauge(
		prometheus.GaugeOpts{
			Name: "loxilb_proxy_active_ssl_connections",
			Help: "Current number of active SSL/TLS connections.",
		},
	)

	// Metric #8: Conversation Sessions
	proxyConversationSessions = datapathMetrics.NewGauge(
		prometheus.GaugeOpts{
			Name: "loxilb_proxy_conversation_sessions",
			Help: "Current number of active conversation mappings (session affinity state).",
		},
	)

	// Metric #9: Chunked Responses Total (Counter - cumulative)
	proxyChunkedResponsesTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_chunked_responses_total",
			Help: "Total number of chunked transfer encoding responses detected. Indicates streaming AI workloads.",
		},
	)

	// Metric #10: HTTP/2 Sessions (Counter)
	// The C side (sockproxy_h2.c) only ever increments h2_sessions — sessions
	// are never decremented on teardown — so the value is lifetime sessions
	// created, not currently-active sessions. Declared as a counter until the
	// C side gains teardown accounting (metrics audit D4, deferred).
	proxyHttp2SessionsTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_http2_sessions_total",
			Help: "Total HTTP/2 sessions created.",
		},
	)

	// ========================================================================
	// TIER 3 METRICS - Operational Debugging (2m collection)
	// ========================================================================

	// Metric #11: Cache Drain Partial Events (Counter)
	proxyCacheDrainPartialTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_cache_drain_partial_total",
			Help: "Total partial cache drain events (EAGAIN/EWOULDBLOCK during flush). Indicates socket flow control.",
		},
	)

	// Metric #12: Graceful Close with Cache Drain (Counter)
	proxyGracefulCloseTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_graceful_close_total",
			Help: "Total graceful connection closes with pending cache drain. Tracks proper shutdown preventing data loss.",
		},
	)

	// Metric #13: Conversation TTL Expirations (Counter)
	proxyConversationTtlExpiredTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_conversation_ttl_expired_total",
			Help: "Total conversation mappings expired due to TTL timeout. Helps tune session affinity TTL settings.",
		},
	)

	// ========================================================================
	// L7 METRICS - HTTP RPS, Status Codes, TTFB Latency
	// ========================================================================

	// Metric #14: HTTP Responses Total (Counter - for RPS via rate)
	proxyHttpResponsesTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_http_responses_total",
			Help: "Total HTTP responses clients received, HTTP/1.1 and HTTP/2 alike: backend replies and the gateway's own answers (refusals, outages). Use rate() for RPS calculation.",
		},
	)

	// Metric #15: HTTP Responses by Status Class (CounterVec)
	proxyHttpResponsesByStatus = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_http_responses_by_status_total",
			Help: "Total HTTP responses clients received by status code class (2xx, 3xx, 4xx, 5xx), HTTP/1.1 and HTTP/2 alike: backend replies and the gateway's own answers (refusals, outages).",
		},
		[]string{"status_class"},
	)

	// Metric #16: HTTP TTFB Latency (Histogram - seconds)
	// NOT a promauto histogram: the C side already maintains a cumulative
	// le-bucket histogram (record_latency_sample in sockproxy_metrics.c), so
	// it is exposed verbatim via ttfbCollector (a custom prometheus.Collector
	// emitting a ConstHistogram) instead of replaying per-sample Observe
	// calls. See the TTFB section below the metric declarations.

	// ========================================================================
	// P/D METRICS - Buffer Hardening
	// ========================================================================

	// Metric #17: P/D KV Params Buffer Overflow (Counter)
	proxyPdKvParamsOverflowTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_pd_kv_params_overflow_total",
			Help: "Total kv_transfer_params extraction buffer overflow events. Alert on sustained non-zero rate.",
		},
	)

	// ========================================================================
	// P/D PRODUCTION HARDENING METRICS
	// ========================================================================

	// Metric #18: P/D Sessions Active (Gauge)
	pdSessionsActive = datapathMetrics.NewGauge(
		prometheus.GaugeOpts{
			Name: "loxilb_pd_sessions_active",
			Help: "Number of active P/D disaggregation sessions.",
		},
	)

	// Metric #19: P/D Trie Nodes (Gauge)
	pdTrieNodes = datapathMetrics.NewGauge(
		prometheus.GaugeOpts{
			Name: "loxilb_pd_trie_nodes",
			Help: "Number of prefix trie nodes for P/D routing.",
		},
	)

	// Metric #20: P/D Circuit Breaker Flips (Counter)
	pdCbFlipsTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_cb_flips_total",
			Help: "Total circuit breaker state transitions (CLOSED->OPEN, HALF_OPEN->OPEN, HALF_OPEN->CLOSED, OPEN->HALF_OPEN).",
		},
	)

	// Metric #21: P/D Fallback to Normal (Counter)
	pdFallbackToNormalTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_fallback_to_normal_total",
			Help: "Total requests that fell back from P/D to normal inference mode due to unhealthy prefill/decode EPs.",
		},
	)

	// Metric #22: KV Blocks per Endpoint (Gauge)
	// Populated by ai_kv_subscriber.go when KV routing is active. Joinable to
	// an endpoint address via loxilb_pd_ep_info on (service, ep_idx).
	pdKvBlocks = datapathMetrics.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "loxilb_pd_kv_blocks",
			Help: "KV cache blocks currently stored per endpoint.",
		},
		[]string{"service", "ep_idx"},
	)

	// Metric #23: KV Tier-1.5 Cache Hit Routing (Counter)
	// Incremented by ai_kv_subscriber.go llb_ai_kv_best_worker when a prefill
	// EP with matching KV blocks is selected (Tier 1.5 cache-hit routing fires).
	// This is the primary proof-of-correctness observable for TK17/TK21.
	pdKvTier15HitsTotal = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Name: "loxilb_pd_kv_tier15_hits_total",
			Help: "Total Tier-1.5 KV cache-hit routing decisions (prompt routed to EP with matching KV blocks).",
		},
		[]string{"ep_idx"},
	)

	// Metric #23b: P/D endpoint identity mapping (info metric).
	// The KV per-EP series (tier15_hits/spills, kv_subscriber_connected, kv_blocks)
	// are keyed by the opaque integer ep_idx, which an operator cannot map to a
	// physical endpoint. This info metric records ep_idx -> endpoint IP so those
	// series can be joined to an address:
	//   loxilb_pd_kv_tier15_hits_total * on(ep_idx) group_left(ep) loxilb_pd_ep_info
	// Set at KvSubscriberStart for EVERY prefill EP — so an ep_idx that has not yet
	// emitted a (lazy) tier15_hits series is still discoverable. Value is always 1.
	pdEpInfo = datapathMetrics.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "loxilb_pd_ep_info",
			Help: "P/D endpoint identity: maps ep_idx (the label on the KV per-EP metrics) to the endpoint IP. Value is always 1.",
		},
		[]string{"service", "ep_idx", "ep"},
	)

	// AI engine identity per rule (info metric): which inference engine a
	// typed rule fronts, so per-engine dashboards can slice without parsing
	// rule config. Value is always 1. Set on rule admission for engines with
	// an admission/consistency probe (currently llamacpp).
	aiEngineInfo = datapathMetrics.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "loxilb_ai_engine_info",
			Help: "AI rule engine identity: maps a service to its kvEngineType. Value is always 1.",
		},
		[]string{"service", "engine"},
	)

	// llama.cpp admission-probe advisory findings. The probe never refuses an
	// endpoint (plain-LB fleets have no routing correctness to protect) — a
	// non-zero rate here means a skewed fleet: mixed models/builds/slot
	// counts behind one rule, or a sleeping endpoint behind the VIP.
	llamacppProbeWarnTotal = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Name: "loxilb_ai_llamacpp_probe_warnings_total",
			Help: "Total llama.cpp /props admission-probe advisory warnings by kind (model_mismatch, build_mismatch, slots_mismatch, sleeping, unanswered).",
		},
		[]string{"service", "kind"},
	)

	// ========================================================================
	// KV Tier 1.5 routing diagnostics
	// ========================================================================
	// These counters surface *why* Tier 1.5 routing is (or is not) firing so
	// operators can pinpoint the specific guard in pd_kv_exact_select that
	// short-circuits routing in production. Populated from snapshot deltas in
	// plan 42-02 (storage allocated here in plan 42-01).

	// Metric #24: Tier 1.5 per-guard miss reasons (CounterVec)
	pdKvT15MissReasonTotal = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "loxilb",
			Subsystem: "pd_kv",
			Name:      "tier15_miss_reason_total",
			Help:      "Total Tier-1.5 KV-exact routing misses by guard reason (mode_off,warmup,text_empty,model_empty,tokenize,hashes,no_worker,excluded,shallow).",
		},
		[]string{"reason"},
	)

	// Metric #25: Tier 1.5 fallthrough (Counter)
	pdKvT15FallthroughTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Namespace: "loxilb",
			Subsystem: "pd_kv",
			Name:      "tier15_fallthrough_total",
			Help:      "Total requests that skipped Tier 1.5 KV-exact routing entirely and fell through to Tier 2 (round-robin / next-tier).",
		},
	)

	// ========================================================================
	// KV subscriber liveness (observability for vLLM EP restart recovery)
	// ========================================================================
	// Surfaces the ZMQ SUB socket state per (service, ep) so operators can
	// detect silent subscriber disconnects. Populated from ai_kv_subscriber.go.

	// KV subscriber connection gauge (1 = connected, 0 = disconnected/rebuilding).
	kvSubscriberConnected = datapathMetrics.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "loxilb_kv_subscriber_connected",
			Help: "ZMQ KV subscriber connection state per endpoint (1=connected, 0=disconnected/rebuilding).",
		},
		[]string{"service", "ep"},
	)

	// Reconnect counter — increments each time the subscriber rebuilds its SUB
	// socket after detecting a dead connection. A non-zero rate indicates EP
	// churn (vLLM restarts) and is the primary signal that recovery is working.
	kvSubscriberReconnectTotal = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Name: "loxilb_kv_subscriber_reconnect_total",
			Help: "Total ZMQ KV subscriber socket rebuilds (increments on every successful reconnect after a dead-socket detection).",
		},
		[]string{"service", "ep"},
	)

	// Last-event freshness gauge — unix time of the most recent event batch
	// the subscriber ACCEPTED (decoded by the wire binding and past the rank
	// identity check; rejected payloads do not count — they cannot prove
	// healthy event flow). Absence means no batch has been accepted since
	// the subscriber started. time() - this value is the event-staleness a
	// connected=1 socket cannot expose on its own: a publisher that stays
	// connected but silently stops publishing reads as up everywhere else.
	kvSubscriberLastEventTs = datapathMetrics.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "loxilb_kv_subscriber_last_event_timestamp_seconds",
			Help: "Unix time of the last KV event batch accepted from this endpoint's publisher (decoded and rank-verified; rejected payloads excluded).",
		},
		[]string{"service", "ep"},
	)

	// Inventory-freshness gauge — 1 while the shared per-EP KV inventory
	// holds content attributable to the CURRENT publisher incarnation: set
	// on every applied BlockStored, cleared to 0 by every inventory CLEAR
	// (publisher-restart resync, unreplayable seq gap, live-stream seq
	// regression, AllBlocksCleared) and at subscriber start until the first
	// stored block arrives. 0 with connected=1 means Tier-1.5 routing is
	// running cold/unproven for this EP even though the socket looks fine.
	kvInventoryFresh = datapathMetrics.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "loxilb_kv_inventory_fresh",
			Help: "1 while the per-endpoint KV inventory holds blocks from the current publisher incarnation; 0 after any inventory clear (publisher restart, lossy gap, AllBlocksCleared) until the next stored block.",
		},
		[]string{"service", "ep"},
	)

	// Recv-error counter — increments on every RecvMultipart error before the
	// subscriber decides whether to rebuild. Useful for detecting flaky links
	// vs. outright EP crashes.
	kvSubscriberRecvErrorTotal = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Name: "loxilb_kv_subscriber_recv_error_total",
			Help: "Total ZMQ KV subscriber recv errors (includes transient errors before rebuild threshold is crossed).",
		},
		[]string{"service", "ep"},
	)

	// Wire-rejection counter — increments when a subscriber's resolved wire
	// binding rejects a payload: a tagged-map batch on the tagged-array
	// binding (engine wire family newer than the bound contract), a strict
	// map-binding batch failure, or an SGLang batch whose declared dp_rank
	// disagrees with the stream's socket-derived rank. The bounded reason
	// set is defined in pkg/loxinet/ai_kv_wire_bindings.go. Nonzero here is
	// the loud form of what used to be a silent debug-level skip that left
	// a healthy-looking but permanently stale inventory.
	kvSubscriberWireRejectTotal = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Name: "loxilb_kv_subscriber_wire_reject_total",
			Help: "Total KV event payloads rejected by the stream's wire binding (schema_mismatch | decode_error | rank_mismatch).",
		},
		[]string{"service", "ep", "reason"},
	)

	// Cap-hit eviction counter — increments by the number of blocks
	// evicted whenever an EP's kvInventory exceeds the per-EP kvMaxBlocks cap.
	// Authoritative "publisher misbehaving" signal: nonzero ⇒ a publisher is
	// emitting BlockStored without matching BlockRemoved. Event-driven
	// (incremented at the eviction site in ai_kv_subscriber.go AddBlocks),
	// never lossy. Mirrors the loxilb_kv_subscriber_* name family (plain name,
	// {service, ep} labels) — NOT the namespaced pd_kv family.
	kvInvCapEvictionsTotal = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Name: "loxilb_kv_inv_cap_evictions_total",
			Help: "Total KV inventory blocks evicted due to the per-EP kvMaxBlocks cap. Nonzero is the authoritative publisher-misbehaving signal (BlockStored without matching BlockRemoved).",
		},
		[]string{"service", "ep"},
	)

	// KV Tier-1.5 capacity-bounded-load spill counter. Incremented
	// by ai_kv_subscriber.go llb_ai_kv_best_worker when the UNIFIED prefix-CHWBL +
	// capacity-weighted-bounded-load mode spills past the highest-overlap
	// (affinity-preferred) EP because that EP is at/over its capacity-weighted cap
	// cap_i = ceil((1+ε)·total_load·capacity_i/Σcapacity). A nonzero value is the
	// authoritative C4 cap-enforcement signal — it proves the load/capacity term
	// fired and the selector did NOT herd to the affinity winner. Sibling of
	// pd_kv_tier15_hits_total; OFF entirely when the unified mode is disabled.
	kvTier15SpillsTotal = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Name: "loxilb_pd_kv_tier15_spills_total",
			Help: "Total Tier-1.5 unified-mode spills past the affinity-preferred EP because it exceeded its capacity-weighted bounded-load cap (C4 cap enforcement).",
		},
		[]string{"ep_idx"},
	)

	// Tier-1.5 cold-start seed counter. Incremented by ai_kv_subscriber.go
	// llb_ai_kv_best_worker when the bounded cold-start compensation diverts a
	// Tier-1.5 hit to a healthy EMPTY-inventory prefill EP (every Nth hit per
	// service while such an EP exists, LOXILB_KV_COLDSTART_SEED_N). Labeled by
	// the EP that RECEIVED the seed. Nonzero ⇒ a cold EP was re-admitted to
	// exact-mode traffic; the series goes quiet again once its inventory fills.
	// Sibling of pd_kv_tier15_spills_total.
	kvTier15ColdSeedsTotal = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Name: "loxilb_pd_kv_tier15_cold_seeds_total",
			Help: "Total Tier-1.5 hits diverted to a healthy empty-inventory prefill EP by the bounded cold-start compensation (every Nth hit per service while a cold EP exists).",
		},
		[]string{"ep_idx"},
	)

	// Tier-1.5 zero-hit watchdog counter. Incremented by
	// ai_kv_subscriber.go kvZeroHitWatchdog on EVERY lookup at-or-past the
	// LOXILB_KV_ZERO_HIT_N (default 50) consecutive-zero-hit threshold for a
	// service whose ELIGIBLE inventory is non-empty. Nonzero ⇒ that service's
	// inventories never match live traffic — the authoritative silent
	// kvBlockSize≠page-size / hash-algo parity-failure signal (the [KV_ZEROHIT]
	// WARN fires once per transition edge, shape; this counter carries
	// the volume). Per-service labeling ({service_id} = the rule number) keeps
	// the two-VIP coexistence scenario attributable per arm.
	kvZeroHitWatchdogTotal = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Name: "loxilb_pd_kv_zero_hit_watchdog_total",
			Help: "Total KV-exact lookups at-or-past the consecutive-zero-hit watchdog threshold against a non-empty inventory. Nonzero is the authoritative silent hash-parity-failure signal (kvBlockSize/page-size mismatch or hash-algo drift).",
		},
		[]string{"service_id"},
	)

	// ========================================================================
	// P/D admission + CB proactive-heal export
	// ========================================================================
	// Makes C-side counters Prometheus-visible (export-first, P11)
	// so operators observe admission/heal behavior via /metrics deltas, never
	// docker-log grep. These belong to the PER-EP admission layer (:
	// LLB_PD_MAX_INFLIGHT_PER_EP cap + LLB_PD_QUEUE_DEPTH_PER_EP FIFO) — a
	// DIFFERENT mechanism from global valve
	// (pd_admission_total_inflight/pd_admission_total_blocked, sockproxy.h),
	// exported as loxilb_proxy_context_inflight / loxilb_proxy_accept_blocked_total.

	// Metric #26: P/D per-EP admission sheds (Counter)
	pdAdmissionShedTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_admission_shed_total",
			Help: "Total requests shed (retriable 429) by the per-EP admission layer : every healthy prefill EP at the in-flight cap with no parked-FIFO room. Distinct from global total-inflight valve.",
		},
	)

	// Metric #27: P/D per-EP admission parks (Counter)
	pdAdmissionQueuedTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_admission_queued_total",
			Help: "Total requests PARKED (held, not shed) on a per-EP FIFO by the per-EP admission layer (hold-don't-drop). Distinct from global total-inflight valve.",
		},
	)

	// Metric #27b: P/D per-EP admission overflow sheds (Counter).
	// With LLB_PD_QUEUE_DEPTH_PER_EP > 0 the plain shed branch is
	// unreachable and this valve is the ONLY shed that can fire — without
	// this family every overload drop on a queueing deployment is
	// invisible.
	pdAdmissionOverflowShedTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_admission_overflow_shed_total",
			Help: "Total requests shed (retriable 429) by the per-EP admission layer because every healthy prefill EP was at the in-flight cap AND its parked FIFO was full (overflow valve; the only reachable shed when queueing is enabled). Distinct from loxilb_pd_admission_shed_total, which counts sheds with queueing disabled.",
		},
	)

	// Client connections dropped at the header-completion deadline (Counter)
	proxyHeaderDeadlineDropsTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_header_deadline_drops_total",
			Help: "Client connections closed because the request headers did not complete within the listener's header-completion deadline (timeout_tcp_inspect_ms, default 10 s). A steady trickle is slow or half-open clients being shed; a burst alongside a p99 rise is a slowloris hold being cut.",
		},
	)

	// Frontend TLS handshakes that did not complete (CounterVec by reason)
	proxyTLSHandshakeDropsTotal = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_tls_handshake_drops_total",
			Help: "Client connections closed on a TLS listener before their TLS handshake completed, by reason. deadline: the handshake did not complete within the listener's timeoutTcpInspect (default 10 s) of the accept; error: a TLS protocol failure (not TLS at all, no shared cipher or version, a bad certificate); peer_closed: the client closed or reset during the handshake, which TCP and TLS-hello probes do all the time; evicted: cut to make room for a new client when LLB_TLS_HS_MAX_PENDING handshakes were already waiting. deadline, error and evicted are logged as [TLS_HS] lines with the client address.",
		},
		[]string{"reason"},
	)
	proxyTLSHandshakesPending = datapathMetrics.NewGauge(
		prometheus.GaugeOpts{
			Name: "loxilb_proxy_tls_handshakes_pending",
			Help: "Client connections on TLS listeners whose TLS handshake is in progress right now. Bounded by LLB_TLS_HS_MAX_PENDING: at the bound the one that has waited longest is cut (loxilb_proxy_tls_handshake_drops_total{reason=\"evicted\"}). A level near the bound is a flood of connections that do not finish their handshake.",
		},
	)

	// The pool of idle backend connections (LLB_BACKEND_POOL)
	proxyBackendPoolReuseTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_backend_pool_reuse_total",
			Help: "Backend connections taken from the pool. A request sent on a connection taken from the pool counts once, at its take.",
		},
	)
	proxyBackendPoolIdleConnections = datapathMetrics.NewGauge(
		prometheus.GaugeOpts{
			Name: "loxilb_proxy_backend_pool_idle_connections",
			Help: "Backend connections parked in the pool now, all workers. They are also counted in loxilb_proxy_active_connections.",
		},
	)
	proxyBackendPoolUnansweredTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_backend_pool_unanswered_total",
			Help: "Connections taken from the pool that ended under a request before any byte of an answer; the client was answered 502.",
		},
	)

	// The process accept valve (LLB_PD_MAX_TOTAL_INFLIGHT): what it holds,
	// what it held back, and its bound.
	proxyContextInflight = datapathMetrics.NewGauge(
		prometheus.GaugeOpts{
			Name: "loxilb_proxy_context_inflight",
			Help: "Proxy connection contexts held right now, client and backend legs alike: the quantity the process accept valve (LLB_PD_MAX_TOTAL_INFLIGHT) bounds. It counts contexts, not requests. Maintained only while the valve is on (LLB_PD_MAX_TOTAL_INFLIGHT > 0): with no bound the proxy does not count, and this reads 0.",
		},
	)
	proxyAcceptBlockedTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_proxy_accept_blocked_total",
			Help: "Times the process valve paused accepting because loxilb_proxy_context_inflight had reached loxilb_proxy_accept_bound; connections then wait in the listen backlog until a context is released and the listener is re-armed. One count per pause, not per connection: a steady rate is the node reaching its connection footprint bound again and again, and a node that stays at the bound shows as loxilb_proxy_context_inflight at loxilb_proxy_accept_bound.",
		},
	)
	proxyAcceptBound = datapathMetrics.NewGauge(
		prometheus.GaugeOpts{
			Name: "loxilb_proxy_accept_bound",
			Help: "The process accept valve's bound on connection contexts (LLB_PD_MAX_TOTAL_INFLIGHT); 0 when unbounded.",
		},
	)

	// Metric #28: P/D circuit-breaker proactive heals (Counter)
	pdCbProactiveHealTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_cb_proactive_heal_total",
			Help: "Total circuit-breaker OPEN->HALF_OPEN transitions driven proactively by the 1Hz health pass (self-heal) without organic traffic. Sibling of loxilb_pd_cb_flips_total (which counts ALL CB state transitions).",
		},
	)

	// Metric #29: prefill endpoint deaths (Counter)
	pdPrefillEpDiedTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_prefill_ep_died_total",
			Help: "Prefill backend connections that died mid-request (client received 503). Counts endpoint-death EVENTS as detected per connection, complementing the request-outcome view in loxilb_ai_pd_requests_total.",
		},
	)

	// Metric #30: decode endpoint deaths (Counter)
	pdDecodeEpDiedTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_decode_ep_died_total",
			Help: "Decode endpoint failures detected: connect failure at decode initiation (after prefill completed) or backend EOF before any response byte was relayed.",
		},
	)

	// Metric #31: decode zero-byte EOFs (Counter)
	pdDecodeZeroByteEofTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_decode_zero_byte_eof_total",
			Help: "Decode backend EOF with ZERO response bytes relayed to the client (client received 502). Subset of loxilb_pd_decode_ep_died_total; the signature of an async connect to a dead decode endpoint.",
		},
	)

	// Metric #32: prefill connect failovers (Counter)
	pdConnectFailoverTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_connect_failover_total",
			Help: "Successful prefill connect failovers: the initially selected endpoint's TCP connect failed mid-health-cycle and a retry against another healthy prefill endpoint succeeded (client saw no error).",
		},
	)

	// Same-EP reconnects on transient backend connect failure (affinity-bearing
	// services: P/D disagg or KV-exact). Attempts vs successes; a success means
	// the cache-owner endpoint was preserved instead of falling to Tier-2.
	pdConnectRetrySameEpTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_connect_retry_same_ep_total",
			Help: "Same-endpoint reconnect attempts after a transient backend connect failure on an affinity-bearing service (P/D disaggregation or KV-exact). Bounded by LLB_PD_CONNECT_RETRY_SAME_EP (default 1).",
		},
	)
	pdConnectRetrySameEpOkTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_connect_retry_same_ep_ok_total",
			Help: "Same-endpoint reconnect attempts that succeeded: the originally selected (cache-owner) endpoint accepted on retry, preserving KV affinity instead of falling through to Tier-2 selection.",
		},
	)

	// Metric #33: raw shutdowns on selection failure (Counter)
	lbSelectFailureShutdownTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_lb_select_failure_shutdown_total",
			Help: "Full-proxy client connections shut down raw (TCP reset, no HTTP error body) because backend selection or connect failed on a non-P/D path. Nonzero means clients are seeing connection resets instead of 502/503 during endpoint outages.",
		},
	)

	// Metric #34: SGLang prefill-failure decode aborts (Counter)
	pdSgPrefillAbortDecodeTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_sg_prefill_abort_decode_total",
			Help: "SGLang P/D dual dispatch: prefill drain-leg failure (error status, transport death, or rendezvous timeout) forced an abort of the in-flight decode leg (client received 502/504). A storm here means prefill endpoints or the bootstrap rendezvous are unhealthy.",
		},
	)

	// Metric #35: SGLang decode-failure drain closes (Counter)
	pdSgDecodeCloseDrainTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_sg_decode_close_drain_total",
			Help: "SGLang P/D dual dispatch: a decode-leg failure closed the still-open prefill drain leg so it is not orphaned at the engine until the disaggregation timeout.",
		},
	)

	// Metric #36: SGLang pair retries with a fresh room (Counter)
	pdSgRoomRetryTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_sg_room_retry_total",
			Help: "SGLang P/D dual dispatch: the whole (prefill, decode) pair was re-dispatched with a fresh bootstrap room after a retriable failure.",
		},
	)

	// Metric #37: SGLang prefill 4xx relayed verbatim (Counter)
	pdSgPrefillRejectRelayTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_sg_prefill_reject_relay_total",
			Help: "SGLang P/D dual dispatch: the prefill engine answered a complete 4xx before decode produced output; the origin response was relayed to the client verbatim and the decode leg aborted. A client error, not an endpoint fault — a storm here means clients are sending unservable requests (for example prompts over the model context window).",
		},
	)

	// Metric #38: SGLang oversize fail-closed rejects (Counter)
	pdSgOversizeRejectTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_sg_oversize_reject_total",
			Help: "SGLang P/D: a streamable request (body above the gateway JSON inspection window) on a disaggregation rule was refused fail-closed with a 503 before contacting any engine, because bootstrap injection is impossible for an unbuffered body and disaggregation-mode engines cannot serve a bootstrap-less relay.",
		},
	)

	// Metric #39: TRT-LLM context early exits (Counter)
	pdTrtCtxEarlyExitTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_pd_trt_ctx_early_exit_total",
			Help: "TRT-LLM P/D: the context response finished the request in one step (finish_reason neither length nor not_finished) — the buffered response was relayed to the client and the generation leg skipped. A success outcome, not an error; a sustained high rate means prompts are completing within the context token cap.",
		},
	)

	// Metric #40: terminators the gateway synthesised (Counter)
	pdTerminatorSynthesizedTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_ai_pd_terminator_synthesized_total",
			Help: "P/D streams the gateway ended by writing the SSE [DONE] terminator the decode engine never sent (the graceful-[DONE] sweep, after the engine went silent). The mechanism behind part of loxilb_ai_pd_requests_total{phase=\"decode\",status=\"truncated\"}: the rest of that series is answers the gateway cut with an error (stream timeout, idle cap, duration cap).",
		},
	)

	// Metric #41: reaper ends the owner worker could not take (Counter)
	reapFallbackTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_ai_reap_fallback_total",
			Help: "Connections a reaper (a P/D timeout, the idle cap, the duration cap, a stalled client) ended from the health thread because the connection's owner worker could not be handed the end (no owner, or its wake failed). The request such an end frees has no request record. Expected 0; a non-zero rate means requests are missing from loxilb_ai_requests_total.",
		},
	)

	// Metric #42: requests with no Host on a model-routed listener (Counter)
	routeHostMissingTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_ai_route_host_missing_total",
			Help: "Requests that reached dispatch with no usable Host on a listener whose pools name models. Routed to the pool of the model the request named, or refused (503 model_unavailable / no_route); never sent to another model's pool. Expected 0: a non-zero rate means a path lost the Host.",
		},
	)
)

// tlsHandshakeDropReasons are the reason labels of
// loxilb_proxy_tls_handshake_drops_total, in the order of the snapshot's
// tls_hs_drops array (enum sp_tls_hs_end in sockproxy_tls_hs.h).
var tlsHandshakeDropReasons = [...]string{"deadline", "error", "peer_closed"}

// tlsHandshakeEvictedReason is the reason label of the handshakes evicted at
// the pending bound, which the snapshot counts apart (tls_hs_evicted).
const tlsHandshakeEvictedReason = "evicted"

func init() {
	for _, reason := range tlsHandshakeDropReasons {
		proxyTLSHandshakeDropsTotal.WithLabelValues(reason)
	}
	proxyTLSHandshakeDropsTotal.WithLabelValues(tlsHandshakeEvictedReason)
}

// pdKvT15MissReasonLabels enumerates the canonical guard reasons used by the
// Tier 1.5 miss-reason CounterVec. Keep aligned with the pd_kv_t15_miss_*
// atomic fields in proxy_global_stats_t (sockproxy.h) and the snapshot
// struct (sockproxy_metrics.h). Used by the CGO consumer below and by
// TestKvTier15MissCountersRegistered.
var pdKvT15MissReasonLabels = []string{
	"mode_off",
	"warmup",
	"text_empty",
	"model_empty",
	"tokenize",
	"hashes",
	"no_worker",
	"excluded",
	"shallow",
	// Binding-dataplane contract classes: the pre-tokenize contract gate
	// (not_ready / api_mode) and the typed-bridge strict-path classes
	// (unsupported_feature / runtime_fault). The legacy collapsed -1 stays
	// on the historical "tokenize" reason.
	"not_ready",
	"api_mode",
	"unsupported_feature",
	"runtime_fault",
}

// init pre-creates every reason child so the CounterVec appears in
// prometheus.DefaultGatherer output immediately after package init (before any
// increment). This guarantees downstream dashboards see every reason series
// and lets TestKvTier15MissCountersRegistered verify registration via Gather.
func init() {
	for _, reason := range pdKvT15MissReasonLabels {
		pdKvT15MissReasonTotal.WithLabelValues(reason)
	}
}

// ============================================================================
// TTFB Histogram - Custom ConstHistogram Collector (Metric #16)
// ============================================================================
// The C side keeps a CUMULATIVE le-bucket histogram: record_latency_sample
// (loxilb-ebpf/common/sockproxy_metrics.c) increments EVERY bucket whose
// upper bound >= sample, so latency_bucket[i] is already "count of samples
// <= bound[i]" — exactly Prometheus le-bucket semantics. Instead of
// reconstructing per-sample Observe calls from snapshot deltas (which
// livelocked on uint64 underflow when a torn C-side read made bucket[i+1] <
// bucket[i], and mis-attributed every sample to its bucket upper bound), the
// cumulative state is stored here and emitted as a ConstHistogram on scrape.
// latency_sum_us gives the exact _sum (converted to seconds).
// ============================================================================

// ttfbBucketBounds are the histogram upper bounds in SECONDS. Must match
// latency_bucket_bounds_us (microseconds) in
// loxilb-ebpf/common/sockproxy_metrics.c.
var ttfbBucketBounds = [12]float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0}

// ttfbSnapshot is the sanitized cumulative TTFB histogram state taken from a
// C-side proxy_metrics_snapshot_t.
type ttfbSnapshot struct {
	buckets [12]uint64 // cumulative counts keyed by ttfbBucketBounds index
	count   uint64     // total samples (includes samples above the last bound)
	sumSecs float64    // cumulative sum of all samples, in seconds
}

// ttfbStore is the mutex-guarded state shared between the 10s collection
// loop (writer) and ttfbCollector.Collect (reader, on scrape).
var (
	ttfbStoreMutex sync.Mutex
	ttfbStore      ttfbSnapshot
)

// sanitizeTtfbSnapshot absorbs torn reads inside one C snapshot: the 12
// bucket atomics are loaded one-by-one while the hot path increments them,
// so a later bucket can be read smaller than an earlier one. Clamp the
// cumulative sequence non-decreasing (cum[i] = max(cum[i], cum[i-1])) and
// clamp count to at least the highest bucket. Pure Go — unit tested without
// CGO in sockproxy_metrics_test.go.
func sanitizeTtfbSnapshot(raw ttfbSnapshot) ttfbSnapshot {
	s := raw
	for i := 1; i < len(s.buckets); i++ {
		if s.buckets[i] < s.buckets[i-1] {
			s.buckets[i] = s.buckets[i-1]
		}
	}
	if s.count < s.buckets[len(s.buckets)-1] {
		s.count = s.buckets[len(s.buckets)-1]
	}
	return s
}

// mergeTtfbSnapshot maintains monotonicity ACROSS snapshots: element-wise
// max of the previously exposed state and the new (sanitized) snapshot, so a
// torn read can never make the exposed histogram go backwards (Prometheus
// would misread that as a counter reset). Exception: a drastically lower
// count (< half of previous) is treated as a genuine C-side reset (process
// restart) and the new state replaces the old wholesale. Both inputs must be
// sanitized; element-wise max of two non-decreasing sequences stays
// non-decreasing. Pure Go — unit tested without CGO.
func mergeTtfbSnapshot(prev, next ttfbSnapshot) ttfbSnapshot {
	if next.count < prev.count/2 {
		return next
	}
	merged := next
	for i := range merged.buckets {
		if prev.buckets[i] > merged.buckets[i] {
			merged.buckets[i] = prev.buckets[i]
		}
	}
	if prev.count > merged.count {
		merged.count = prev.count
	}
	if prev.sumSecs > merged.sumSecs {
		merged.sumSecs = prev.sumSecs
	}
	return merged
}

// updateTtfbStore sanitizes+merges a raw snapshot into ttfbStore. Called
// once per collection cycle by RunSockproxyMetrics.
func updateTtfbStore(raw ttfbSnapshot) {
	next := sanitizeTtfbSnapshot(raw)
	ttfbStoreMutex.Lock()
	ttfbStore = mergeTtfbSnapshot(ttfbStore, next)
	ttfbStoreMutex.Unlock()
}

// ttfbDesc keeps the exact metric identity of the former promauto histogram.
var ttfbDesc = prometheus.NewDesc(
	"loxilb_proxy_http_ttfb_seconds",
	"HTTP/1.1 Time-To-First-Byte latency in seconds, of backend replies only; the gateway's own answers are not sampled.",
	nil, nil,
)

// ttfbCollector emits loxilb_proxy_http_ttfb_seconds as a ConstHistogram straight
// from ttfbStore on every scrape. Before the first snapshot it emits a
// zero-valued histogram (count=0), which is standard for an idle histogram.
type ttfbCollector struct{}

// Describe implements prometheus.Collector.
func (ttfbCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- ttfbDesc
}

// Collect implements prometheus.Collector.
func (ttfbCollector) Collect(ch chan<- prometheus.Metric) {
	ttfbStoreMutex.Lock()
	s := ttfbStore
	ttfbStoreMutex.Unlock()

	buckets := make(map[float64]uint64, len(ttfbBucketBounds))
	for i, ub := range ttfbBucketBounds {
		buckets[ub] = s.buckets[i]
	}
	ch <- prometheus.MustNewConstHistogram(ttfbDesc, s.count, s.sumSecs, buckets)
}

// init registers the TTFB collector once with the default registry (same
// registry the promauto metrics above use).
func init() {
	datapathRegisterer{}.MustRegister(ttfbCollector{})
}

// ============================================================================
// Previous State for Delta Calculation (Cumulative C Atomics)
// ============================================================================
// Pattern: Same as prevSecurityStats in prometheus.go
// Purpose: Calculate deltas from cumulative eBPF/C atomic counters
// ============================================================================

var prevSockproxyMetrics C.proxy_metrics_snapshot_t

// ============================================================================
// Helper Calculation Functions
// ============================================================================

// calculateBackpressureRatio computes ratio of connections with active backpressure
func calculateBackpressureRatio(metrics C.proxy_metrics_snapshot_t) float64 {
	total := float64(metrics.active_connections)
	if total == 0 {
		return 0.0
	}
	return float64(metrics.cache_backpressure_active) / total
}

// hcHistFromC reads one cumulative histogram out of the snapshot's arrays.
func hcHistFromC(buckets *[hcBounds]C.uint64_t, sumUs, count C.uint64_t) hcHist {
	var h hcHist
	for i := range h.buckets {
		h.buckets[i] = uint64(buckets[i])
	}
	h.count = uint64(count)
	h.sumSecs = float64(sumUs) / 1e6
	return h
}

// halfCloseFromC copies the half-close observation out of a snapshot. It
// lives here because C types are visible only in the file that imports "C";
// the rest is in halfclose_metrics.go.
func halfCloseFromC(m *C.proxy_metrics_snapshot_t) halfCloseSnapshot {
	var s halfCloseSnapshot
	for e := 0; e < hcEntrySampled; e++ {
		for st := 0; st < hcStreams; st++ {
			s.finGap[e][st] = hcHistFromC(&m.hc_fin_gap_bucket[e][st],
				m.hc_fin_gap_sum_us[e][st], m.hc_fin_gap_count[e][st])
		}
	}
	for e := 0; e < hcEntries; e++ {
		for o := 0; o < hcOutcomes; o++ {
			s.finTotal[e][o] = uint64(m.hc_fin_total[e][o])
		}
	}
	s.accelEarlyFin = uint64(m.hc_accel_early_fin)
	for p := 0; p < hcTLSPaths; p++ {
		for b := 0; b < 2; b++ {
			s.tlsFin[p][b] = uint64(m.hc_tls_fin[p][b])
		}
	}
	s.clientReset = uint64(m.hc_client_reset)
	for f := 0; f < hcUAFamilies; f++ {
		s.userAgent[f] = uint64(m.hc_user_agent[f])
	}
	for st := 0; st < hcStreams; st++ {
		s.firstGap[st] = hcHistFromC(&m.hc_first_gap_bucket[st],
			m.hc_first_gap_sum_us[st], m.hc_first_gap_count[st])
		s.maxGap[st] = hcHistFromC(&m.hc_max_gap_bucket[st],
			m.hc_max_gap_sum_us[st], m.hc_max_gap_count[st])
	}
	return s
}

// kvExactFromC copies the Tier-1.5 cost and match-depth histograms out of a
// snapshot; the rest is in kv_exact_metrics.go.
func kvExactFromC(m *C.proxy_metrics_snapshot_t) kvExactSnapshot {
	var s kvExactSnapshot
	for st := 0; st < kvStages; st++ {
		for o := 0; o < kvOutcomes; o++ {
			s.stage[st][o] = kvHistFromC(&m.kv_stage_bucket[st][o],
				m.kv_stage_sum_us[st][o], m.kv_stage_count[st][o], 1e-6)
		}
	}
	for k := 0; k < kvBlockKinds; k++ {
		s.blocks[k] = kvHistFromC(&m.kv_blocks_bucket[k], m.kv_blocks_sum[k],
			m.kv_blocks_count[k], 1)
	}
	return s
}

// kvHistFromC reads one 12-bound cumulative histogram out of the snapshot;
// scale converts the C sum into the exported unit (1e-6 for µs → s, 1 for
// blocks).
func kvHistFromC(buckets *[kvBounds]C.uint64_t, sum, count C.uint64_t, scale float64) kvHist {
	var h kvHist
	for i := range h.buckets {
		h.buckets[i] = uint64(buckets[i])
	}
	h.count = uint64(count)
	h.sum = float64(sum) * scale
	return h
}

// streamAbandonFromC copies the unfinished-stream state out of a snapshot;
// the rest is in stream_abandon_metrics.go.
func streamAbandonFromC(m *C.proxy_metrics_snapshot_t) streamAbandonSnapshot {
	var s streamAbandonSnapshot
	for r := 0; r < abandonReasons; r++ {
		s.total[r] = uint64(m.stream_abandon_total[r])
		s.age[r] = kvHistFromC(&m.stream_abandon_age_bucket[r], m.stream_abandon_age_sum_s[r],
			m.stream_abandon_age_count[r], 1)
	}
	s.stallAbortSec = uint64(m.stream_stall_abort_sec)
	return s
}

// poolFromC copies the pool counts out of a snapshot; the rest is in
// sockproxy_pool_metrics.go.
func poolFromC(m *C.proxy_metrics_snapshot_t) poolSnapshot {
	return poolSnapshot{live: uint64(m.pools_live), freed: uint64(m.pools_freed_total)}
}

// pdOccupancyFromC copies the P/D occupancy out of a snapshot; the rest is in
// sockproxy_pd_occupancy_metrics.go.
func pdOccupancyFromC(m *C.proxy_metrics_snapshot_t) pdOccupancySnapshot {
	return pdOccupancySnapshot{prefill: uint64(m.pd_prefill_inflight),
		decode: uint64(m.pd_decode_inflight), parked: uint64(m.pd_parked_connections)}
}

// holdFromC copies the half-close hold state out of a snapshot; the rest is
// in halfclose_hold_metrics.go.
func holdFromC(m *C.proxy_metrics_snapshot_t) holdSnapshot {
	s := holdSnapshot{
		held:           uint64(m.hold_held),
		oldestMs:       uint64(m.hold_oldest_ms),
		allowed:        uint64(m.hold_allowed),
		capSec:         uint64(m.hold_cap_sec),
		begun:          uint64(m.hold_begun),
		refusedResidue: uint64(m.hold_refused_residue),
		reentry:        uint64(m.hold_reentry),
		emptyOut:       uint64(m.hold_empty_out),
		accelSkipped:   uint64(m.hold_accel_skipped),
		defaultMode:    uint64(m.hold_default_mode),
	}
	for r := 0; r < holdEndReasons; r++ {
		s.ended[r] = uint64(m.hold_ended[r])
	}
	for b := 0; b < 2; b++ {
		for st := 0; st < hcStreams; st++ {
			s.expired[b][st] = uint64(m.hold_expired[b][st])
		}
	}
	return s
}

// ============================================================================
// RunSockproxyMetrics - Periodic Collection Goroutine
// ============================================================================
// Pattern: Follows RunSecurityRateStats from prometheus.go (lines 2521-2600)
// Purpose: Collect metrics from C, calculate deltas, update Prometheus gauges/counters
// Interval: PrometheusDefaultPeriod (10 seconds)
// ============================================================================

// RunSockproxyMetrics collects sockproxy metrics for AI/LLM workloads
// This function MUST be in sockproxy_metrics.go (not prometheus.go) because:
// - CGO's 'C' package is file-scoped (only accessible in file with 'import "C"')
// - C.proxy_metrics_snapshot_t type only exists in this file
func RunSockproxyMetrics(ctx context.Context) {
	if !datapathAvailable.Load() {
		return // No native context exists in peer-only or before registration.
	}
	safeGoroutineOperation(func(ctx context.Context) error {
		// 1. Fetch current metrics from C
		current := C.proxy_get_metrics()

		// 2. Update GAUGES (point-in-time values)
		proxyCacheBackpressureRatio.Set(calculateBackpressureRatio(current))
		proxyActiveConnections.Set(float64(current.active_connections))
		proxyActiveSslConnections.Set(float64(current.active_ssl_connections))
		proxyConversationSessions.Set(float64(current.conversation_sessions))
		proxyCacheBytes.Set(float64(current.cache_bytes_total))
		proxyCacheBytesMaxConn.Set(float64(current.cache_bytes_max_conn))
		proxyCacheConnsQueued.Set(float64(current.cache_conns_queued))
		proxyContextInflight.Set(float64(current.proxy_context_inflight))
		proxyAcceptBound.Set(float64(current.proxy_accept_bound))
		proxyTLSHandshakesPending.Set(float64(current.tls_hs_pending))
		proxyBackendPoolIdleConnections.Set(float64(current.bepool_idle))

		// 3. Update COUNTERS (delta from cumulative C atomics with overflow protection)
		if current.conversation_hits >= prevSockproxyMetrics.conversation_hits {
			delta := current.conversation_hits - prevSockproxyMetrics.conversation_hits
			proxyConversationHitsTotal.Add(float64(delta))
		}

		if current.conversation_misses >= prevSockproxyMetrics.conversation_misses {
			delta := current.conversation_misses - prevSockproxyMetrics.conversation_misses
			proxyConversationMissesTotal.Add(float64(delta))
		}

		if current.h2_sessions >= prevSockproxyMetrics.h2_sessions {
			delta := current.h2_sessions - prevSockproxyMetrics.h2_sessions
			proxyHttp2SessionsTotal.Add(float64(delta))
		}

		if current.cache_high_water_events >= prevSockproxyMetrics.cache_high_water_events {
			delta := current.cache_high_water_events - prevSockproxyMetrics.cache_high_water_events
			proxyCacheHighWaterEventsTotal.Add(float64(delta))
		}

		if current.chunked_responses >= prevSockproxyMetrics.chunked_responses {
			delta := current.chunked_responses - prevSockproxyMetrics.chunked_responses
			proxyChunkedResponsesTotal.Add(float64(delta))
		}

		if current.cache_drain_partial >= prevSockproxyMetrics.cache_drain_partial {
			delta := current.cache_drain_partial - prevSockproxyMetrics.cache_drain_partial
			proxyCacheDrainPartialTotal.Add(float64(delta))
		}

		if current.peer_eof_graceful >= prevSockproxyMetrics.peer_eof_graceful {
			delta := current.peer_eof_graceful - prevSockproxyMetrics.peer_eof_graceful
			proxyGracefulCloseTotal.Add(float64(delta))
		}

		if current.conversation_ttl_expired >= prevSockproxyMetrics.conversation_ttl_expired {
			delta := current.conversation_ttl_expired - prevSockproxyMetrics.conversation_ttl_expired
			proxyConversationTtlExpiredTotal.Add(float64(delta))
		}

		// 3b. Update L7 METRICS (HTTP RPS, Status Codes, TTFB Histogram)
		if current.http_responses_total >= prevSockproxyMetrics.http_responses_total {
			delta := current.http_responses_total - prevSockproxyMetrics.http_responses_total
			proxyHttpResponsesTotal.Add(float64(delta))
		}

		// Status code class deltas
		if current.http_status_2xx >= prevSockproxyMetrics.http_status_2xx {
			delta := current.http_status_2xx - prevSockproxyMetrics.http_status_2xx
			proxyHttpResponsesByStatus.WithLabelValues("2xx").Add(float64(delta))
		}
		if current.http_status_3xx >= prevSockproxyMetrics.http_status_3xx {
			delta := current.http_status_3xx - prevSockproxyMetrics.http_status_3xx
			proxyHttpResponsesByStatus.WithLabelValues("3xx").Add(float64(delta))
		}
		if current.http_status_4xx >= prevSockproxyMetrics.http_status_4xx {
			delta := current.http_status_4xx - prevSockproxyMetrics.http_status_4xx
			proxyHttpResponsesByStatus.WithLabelValues("4xx").Add(float64(delta))
		}
		if current.http_status_5xx >= prevSockproxyMetrics.http_status_5xx {
			delta := current.http_status_5xx - prevSockproxyMetrics.http_status_5xx
			proxyHttpResponsesByStatus.WithLabelValues("5xx").Add(float64(delta))
		}

		// TTFB Histogram: store the cumulative C-side state for ttfbCollector.
		// C buckets are already cumulative le counts (bucket[i] = samples <=
		// bound[i]) and latency_sum_us is the exact cumulative sum, so no
		// per-sample Observe reconstruction is needed — sanitize/merge in
		// updateTtfbStore absorbs torn reads and the collector emits a
		// ConstHistogram on scrape.
		var ttfbRaw ttfbSnapshot
		for i := 0; i < len(ttfbRaw.buckets); i++ {
			ttfbRaw.buckets[i] = uint64(current.latency_bucket[i])
		}
		ttfbRaw.count = uint64(current.latency_count)
		ttfbRaw.sumSecs = float64(current.latency_sum_us) / 1e6
		updateTtfbStore(ttfbRaw)

		// Half-close observation: cumulative C-side state for
		// halfCloseCollector, merged the same way.
		updateHalfCloseStore(halfCloseFromC(&current))
		// Tier-1.5 cost and match-depth histograms → kvExactCollector.
		updateKvExactStore(kvExactFromC(&current))
		// Unfinished streams by reason → streamAbandonCollector.
		updateStreamAbandonStore(streamAbandonFromC(&current))
		// Pools live and freed → poolCollector.
		updatePoolStore(poolFromC(&current))
		updatePdOccupancyStore(pdOccupancyFromC(&current))
		updateHoldStore(holdFromC(&current))

		// 3c. P/D buffer overflow counter
		if current.pd_kv_params_overflow >= prevSockproxyMetrics.pd_kv_params_overflow {
			delta := current.pd_kv_params_overflow - prevSockproxyMetrics.pd_kv_params_overflow
			proxyPdKvParamsOverflowTotal.Add(float64(delta))
		}

		// 3d. P/D Production Hardening metrics
		pdSessionsActive.Set(float64(current.pd_sessions_active))
		pdTrieNodes.Set(float64(current.pd_trie_nodes))

		if current.pd_cb_flips >= prevSockproxyMetrics.pd_cb_flips {
			delta := current.pd_cb_flips - prevSockproxyMetrics.pd_cb_flips
			pdCbFlipsTotal.Add(float64(delta))
		}
		if current.pd_fallback_to_normal >= prevSockproxyMetrics.pd_fallback_to_normal {
			delta := current.pd_fallback_to_normal - prevSockproxyMetrics.pd_fallback_to_normal
			pdFallbackToNormalTotal.Add(float64(delta))
		}

		// 3e. : KV Tier 1.5 routing diagnostics (per-guard miss + fallthrough)
		// Delta pattern matches existing counters; fields populate in plan 42-02.
		t15MissCurrent := [13]C.uint64_t{
			current.pd_kv_t15_miss_mode_off,
			current.pd_kv_t15_miss_warmup,
			current.pd_kv_t15_miss_text_empty,
			current.pd_kv_t15_miss_model_empty,
			current.pd_kv_t15_miss_tokenize,
			current.pd_kv_t15_miss_hashes,
			current.pd_kv_t15_miss_no_worker,
			current.pd_kv_t15_miss_excluded,
			current.pd_kv_t15_miss_shallow,
			current.pd_kv_t15_miss_not_ready,
			current.pd_kv_t15_miss_api_mode,
			current.pd_kv_t15_miss_unsupported,
			current.pd_kv_t15_miss_runtime_fault,
		}
		t15MissPrev := [13]C.uint64_t{
			prevSockproxyMetrics.pd_kv_t15_miss_mode_off,
			prevSockproxyMetrics.pd_kv_t15_miss_warmup,
			prevSockproxyMetrics.pd_kv_t15_miss_text_empty,
			prevSockproxyMetrics.pd_kv_t15_miss_model_empty,
			prevSockproxyMetrics.pd_kv_t15_miss_tokenize,
			prevSockproxyMetrics.pd_kv_t15_miss_hashes,
			prevSockproxyMetrics.pd_kv_t15_miss_no_worker,
			prevSockproxyMetrics.pd_kv_t15_miss_excluded,
			prevSockproxyMetrics.pd_kv_t15_miss_shallow,
			prevSockproxyMetrics.pd_kv_t15_miss_not_ready,
			prevSockproxyMetrics.pd_kv_t15_miss_api_mode,
			prevSockproxyMetrics.pd_kv_t15_miss_unsupported,
			prevSockproxyMetrics.pd_kv_t15_miss_runtime_fault,
		}
		for i, reason := range pdKvT15MissReasonLabels {
			if t15MissCurrent[i] >= t15MissPrev[i] {
				delta := t15MissCurrent[i] - t15MissPrev[i]
				pdKvT15MissReasonTotal.WithLabelValues(reason).Add(float64(delta))
			}
		}
		if current.pd_kv_t15_fallthrough_total >= prevSockproxyMetrics.pd_kv_t15_fallthrough_total {
			delta := current.pd_kv_t15_fallthrough_total - prevSockproxyMetrics.pd_kv_t15_fallthrough_total
			pdKvT15FallthroughTotal.Add(float64(delta))
		}

		// 3f. : per-EP admission layer + CB proactive-heal counters.
		// Delta pattern matches cache_high_water_events (monotonic >= guard).
		if current.pd_admission_shed >= prevSockproxyMetrics.pd_admission_shed {
			delta := current.pd_admission_shed - prevSockproxyMetrics.pd_admission_shed
			pdAdmissionShedTotal.Add(float64(delta))
		}
		if current.pd_admission_queued >= prevSockproxyMetrics.pd_admission_queued {
			delta := current.pd_admission_queued - prevSockproxyMetrics.pd_admission_queued
			pdAdmissionQueuedTotal.Add(float64(delta))
		}
		if current.pd_admission_overflow_shed >= prevSockproxyMetrics.pd_admission_overflow_shed {
			delta := current.pd_admission_overflow_shed - prevSockproxyMetrics.pd_admission_overflow_shed
			pdAdmissionOverflowShedTotal.Add(float64(delta))
		}
		if current.hdr_deadline_drops >= prevSockproxyMetrics.hdr_deadline_drops {
			delta := current.hdr_deadline_drops - prevSockproxyMetrics.hdr_deadline_drops
			proxyHeaderDeadlineDropsTotal.Add(float64(delta))
		}
		for i, reason := range tlsHandshakeDropReasons {
			if current.tls_hs_drops[i] >= prevSockproxyMetrics.tls_hs_drops[i] {
				delta := current.tls_hs_drops[i] - prevSockproxyMetrics.tls_hs_drops[i]
				proxyTLSHandshakeDropsTotal.WithLabelValues(reason).Add(float64(delta))
			}
		}
		if current.tls_hs_evicted >= prevSockproxyMetrics.tls_hs_evicted {
			delta := current.tls_hs_evicted - prevSockproxyMetrics.tls_hs_evicted
			proxyTLSHandshakeDropsTotal.WithLabelValues(tlsHandshakeEvictedReason).Add(float64(delta))
		}
		if current.bepool_reuse >= prevSockproxyMetrics.bepool_reuse {
			delta := current.bepool_reuse - prevSockproxyMetrics.bepool_reuse
			proxyBackendPoolReuseTotal.Add(float64(delta))
		}
		if current.bepool_unanswered >= prevSockproxyMetrics.bepool_unanswered {
			delta := current.bepool_unanswered - prevSockproxyMetrics.bepool_unanswered
			proxyBackendPoolUnansweredTotal.Add(float64(delta))
		}
		if current.proxy_accept_blocked >= prevSockproxyMetrics.proxy_accept_blocked {
			delta := current.proxy_accept_blocked - prevSockproxyMetrics.proxy_accept_blocked
			proxyAcceptBlockedTotal.Add(float64(delta))
		}
		if current.pd_cb_proactive_heal >= prevSockproxyMetrics.pd_cb_proactive_heal {
			delta := current.pd_cb_proactive_heal - prevSockproxyMetrics.pd_cb_proactive_heal
			pdCbProactiveHealTotal.Add(float64(delta))
		}

		// 3g. Failover observability counters (endpoint-death / failover events).
		if current.pd_prefill_ep_died >= prevSockproxyMetrics.pd_prefill_ep_died {
			delta := current.pd_prefill_ep_died - prevSockproxyMetrics.pd_prefill_ep_died
			pdPrefillEpDiedTotal.Add(float64(delta))
		}
		if current.pd_decode_ep_died >= prevSockproxyMetrics.pd_decode_ep_died {
			delta := current.pd_decode_ep_died - prevSockproxyMetrics.pd_decode_ep_died
			pdDecodeEpDiedTotal.Add(float64(delta))
		}
		if current.pd_decode_zero_byte_eof >= prevSockproxyMetrics.pd_decode_zero_byte_eof {
			delta := current.pd_decode_zero_byte_eof - prevSockproxyMetrics.pd_decode_zero_byte_eof
			pdDecodeZeroByteEofTotal.Add(float64(delta))
		}
		if current.pd_connect_failover >= prevSockproxyMetrics.pd_connect_failover {
			delta := current.pd_connect_failover - prevSockproxyMetrics.pd_connect_failover
			pdConnectFailoverTotal.Add(float64(delta))
		}
		if current.pd_connect_retry_same_ep >= prevSockproxyMetrics.pd_connect_retry_same_ep {
			delta := current.pd_connect_retry_same_ep - prevSockproxyMetrics.pd_connect_retry_same_ep
			pdConnectRetrySameEpTotal.Add(float64(delta))
		}
		if current.pd_connect_retry_same_ep_ok >= prevSockproxyMetrics.pd_connect_retry_same_ep_ok {
			delta := current.pd_connect_retry_same_ep_ok - prevSockproxyMetrics.pd_connect_retry_same_ep_ok
			pdConnectRetrySameEpOkTotal.Add(float64(delta))
		}
		if current.lb_select_failure_shutdown >= prevSockproxyMetrics.lb_select_failure_shutdown {
			delta := current.lb_select_failure_shutdown - prevSockproxyMetrics.lb_select_failure_shutdown
			lbSelectFailureShutdownTotal.Add(float64(delta))
		}
		if current.pd_sg_prefill_abort_decode >= prevSockproxyMetrics.pd_sg_prefill_abort_decode {
			delta := current.pd_sg_prefill_abort_decode - prevSockproxyMetrics.pd_sg_prefill_abort_decode
			pdSgPrefillAbortDecodeTotal.Add(float64(delta))
		}
		if current.pd_sg_decode_close_drain >= prevSockproxyMetrics.pd_sg_decode_close_drain {
			delta := current.pd_sg_decode_close_drain - prevSockproxyMetrics.pd_sg_decode_close_drain
			pdSgDecodeCloseDrainTotal.Add(float64(delta))
		}
		if current.pd_sg_room_retry >= prevSockproxyMetrics.pd_sg_room_retry {
			delta := current.pd_sg_room_retry - prevSockproxyMetrics.pd_sg_room_retry
			pdSgRoomRetryTotal.Add(float64(delta))
		}
		if current.pd_sg_prefill_reject_relay >= prevSockproxyMetrics.pd_sg_prefill_reject_relay {
			delta := current.pd_sg_prefill_reject_relay - prevSockproxyMetrics.pd_sg_prefill_reject_relay
			pdSgPrefillRejectRelayTotal.Add(float64(delta))
		}
		if current.pd_sg_oversize_reject >= prevSockproxyMetrics.pd_sg_oversize_reject {
			delta := current.pd_sg_oversize_reject - prevSockproxyMetrics.pd_sg_oversize_reject
			pdSgOversizeRejectTotal.Add(float64(delta))
		}
		if current.pd_trt_ctx_early_exit >= prevSockproxyMetrics.pd_trt_ctx_early_exit {
			delta := current.pd_trt_ctx_early_exit - prevSockproxyMetrics.pd_trt_ctx_early_exit
			pdTrtCtxEarlyExitTotal.Add(float64(delta))
		}
		if current.pd_terminator_synthesized >= prevSockproxyMetrics.pd_terminator_synthesized {
			delta := current.pd_terminator_synthesized - prevSockproxyMetrics.pd_terminator_synthesized
			pdTerminatorSynthesizedTotal.Add(float64(delta))
		}
		if current.reap_fallback >= prevSockproxyMetrics.reap_fallback {
			delta := current.reap_fallback - prevSockproxyMetrics.reap_fallback
			reapFallbackTotal.Add(float64(delta))
		}
		if current.route_host_missing >= prevSockproxyMetrics.route_host_missing {
			delta := current.route_host_missing - prevSockproxyMetrics.route_host_missing
			routeHostMissingTotal.Add(float64(delta))
		}

		// 3h. Byte shaper, admission gate, prefix affinity: republish the stores
		// their collectors emit from on scrape, exported raw, not as deltas (see
		// qos_shaper_metrics.go, ai_admission_metrics.go, radix_metrics.go).
		refreshRadixStore()
		refreshQosShaperStore()
		refreshAdmissionStore()
		// 4. Save state for next cycle
		prevSockproxyMetrics = current

		// 5. Sleep and loop (security pattern)
		waitMetricPeriod(ctx, PrometheusDefaultPeriod) // 10 seconds
		return nil
	}, "sockproxy_metrics", ctx)
}

// SetKvBlocksGauge updates the loxilb_pd_kv_blocks gauge for one endpoint.
// Called from pkg/loxinet/ai_kv_subscriber.go to bridge KV inventory sizes.
func SetKvBlocksGauge(service, epIdx string, count float64) {
	pdKvBlocks.WithLabelValues(service, epIdx).Set(count)
}

// IncKvTier15HitCounter increments the pd_kv_tier15_hits_total counter for a given EP index.
// Called from pkg/loxinet/ai_kv_subscriber.go llb_ai_kv_best_worker on every Tier-1.5 routing hit.
func IncKvTier15HitCounter(epIdx string) {
	pdKvTier15HitsTotal.WithLabelValues(epIdx).Inc()
}

// IncKvTier15SpillCounter increments the pd_kv_tier15_spills_total counter
// (C4) for the EP that the unified mode SPILLED TO. Called from
// llb_ai_kv_best_worker when the capacity-weighted bounded-load cap forces the
// selector off the highest-overlap EP. Nonzero ⇒ cap enforcement fired.
func IncKvTier15SpillCounter(epIdx string) {
	kvTier15SpillsTotal.WithLabelValues(epIdx).Inc()
}

// IncKvTier15ColdSeedCounter increments pd_kv_tier15_cold_seeds_total for the
// EP that received a cold-start seed. Called from llb_ai_kv_best_worker when
// the bounded cold-start compensation diverts a Tier-1.5 hit to a healthy
// empty-inventory prefill EP.
func IncKvTier15ColdSeedCounter(epIdx string) {
	kvTier15ColdSeedsTotal.WithLabelValues(epIdx).Inc()
}

// SetKvEpInfo records the ep_idx->IP identity for a P/D endpoint (info metric).
// Called from KvSubscriberStart, where the endpoint IP is known, for EVERY EP —
// so an ep_idx that has not yet emitted a (lazy) tier15_hits series is still
// discoverable. Value is always 1.
func SetKvEpInfo(service, epIdx, ep string) {
	pdEpInfo.WithLabelValues(service, epIdx, ep).Set(1)
}

// SetAiEngineInfo records a rule's engine identity (value always 1). Called
// from pkg/loxinet on admission of an engine-typed rule.
func SetAiEngineInfo(service, engine string) {
	aiEngineInfo.WithLabelValues(service, engine).Set(1)
}

// IncLlamacppProbeWarning counts one llama.cpp admission-probe advisory
// finding. Called from pkg/loxinet/ai_llamacpp_probe.go.
func IncLlamacppProbeWarning(service, kind string) {
	llamacppProbeWarnTotal.WithLabelValues(service, kind).Inc()
}

// ClearKvEpInfo removes the identity series for an EP when its subscriber stops,
// so a decommissioned ep_idx does not linger as a stale mapping. Matches on
// (service, ep_idx) so the caller need not know the IP at stop time.
func ClearKvEpInfo(service, epIdx string) {
	pdEpInfo.DeletePartialMatch(prometheus.Labels{"service": service, "ep_idx": epIdx})
}

// ClearKvEpSeries removes the per-EP KV series for a decommissioned endpoint
// (series lifecycle, metrics audit): the blocks gauge, subscriber liveness /
// reconnect / recv-error / cap-eviction series, and the ep_idx->IP identity
// mapping. Stale children otherwise linger on /metrics forever (a connected=0
// ghost, a frozen blocks count). All of these carry a service label, so the
// deletion is scoped to the one decommissioned (service, ep_idx).
//
// The Tier-1.5 hit/spill counters are DELIBERATELY NOT deleted here: they are
// keyed by ep_idx ONLY (no service label) and are therefore shared by every
// service that reuses that ep_idx. Deleting the shared child on one service's
// teardown corrupts the still-live count of the co-tenant service(s) — an EP
// churn on VIP-B would zero out VIP-A's tier15_hits{ep_idx} — and injects a
// spurious counter reset into rate() for a series that is still legitimately
// counting. A monotonic counter is meant to persist for the process lifetime;
// leaving a lazily-created ep_idx child in place is correct and harmless
// (ep_idx values are small integers reused across services, so they rarely go
// permanently stale). See cicd/sglang-loxilb-kvcache L3 isolation.
func ClearKvEpSeries(service, epIdx string) {
	pdKvBlocks.DeleteLabelValues(service, epIdx)
	kvSubscriberConnected.DeleteLabelValues(service, epIdx)
	kvSubscriberLastEventTs.DeleteLabelValues(service, epIdx)
	kvInventoryFresh.DeleteLabelValues(service, epIdx)
	kvSubscriberReconnectTotal.DeleteLabelValues(service, epIdx)
	kvSubscriberRecvErrorTotal.DeleteLabelValues(service, epIdx)
	// The wire-reject counter carries a third (bounded) reason label, so
	// the per-EP scope clears via partial match.
	kvSubscriberWireRejectTotal.DeletePartialMatch(prometheus.Labels{"service": service, "ep": epIdx})
	kvInvCapEvictionsTotal.DeleteLabelValues(service, epIdx)
	ClearKvEpInfo(service, epIdx)
}

// ClearKvServiceSeries removes service-scoped KV series (the zero-hit
// watchdog counter) when a whole service is torn down.
func ClearKvServiceSeries(serviceID string) {
	kvZeroHitWatchdogTotal.DeleteLabelValues(serviceID)
}

// TLSHandshakeDrops returns the datapath's cumulative counts of frontend TLS
// handshakes that did not complete, in tlsHandshakeDropReasons order.
// Test-only getter: it reads the C snapshot directly instead of the exported
// counter, so a datapath test sees the count without running the collector.
func TLSHandshakeDrops() [3]uint64 {
	m := C.proxy_get_metrics()
	return [3]uint64{uint64(m.tls_hs_drops[0]), uint64(m.tls_hs_drops[1]), uint64(m.tls_hs_drops[2])}
}

// TLSHandshakesPending returns the datapath's count of frontend TLS
// handshakes waiting now, and of those evicted at the pending bound so far.
// Test-only getter, like TLSHandshakeDrops.
func TLSHandshakesPending() (pending, evicted uint64) {
	m := C.proxy_get_metrics()
	return uint64(m.tls_hs_pending), uint64(m.tls_hs_evicted)
}

// KvTier15SpillValue returns the current spill-counter value for epIdx.
// Test-only getter (mirrors KvInventoryCapHitValue) — reads via dto.Metric.Write
// to keep prometheus/testutil out of the loxinet import graph.
func KvTier15SpillValue(epIdx string) float64 {
	c := kvTier15SpillsTotal.WithLabelValues(epIdx)
	m := &dto.Metric{}
	if err := c.Write(m); err != nil {
		return 0
	}
	if m.Counter == nil || m.Counter.Value == nil {
		return 0
	}
	return *m.Counter.Value
}

// KvTier15ColdSeedValue returns the current cold-seed-counter value for epIdx.
// Test-only getter (mirrors KvTier15SpillValue) — reads via dto.Metric.Write
// to keep prometheus/testutil out of the loxinet import graph.
func KvTier15ColdSeedValue(epIdx string) float64 {
	c := kvTier15ColdSeedsTotal.WithLabelValues(epIdx)
	m := &dto.Metric{}
	if err := c.Write(m); err != nil {
		return 0
	}
	if m.Counter == nil || m.Counter.Value == nil {
		return 0
	}
	return *m.Counter.Value
}

// KvSubscriberSeriesCount returns how many loxilb_kv_subscriber_connected
// children currently exist for the given service label. Test-only getter
// (mirrors KvTier15SpillValue) — reads via Collect/dto.Metric.Write to keep
// prometheus/testutil out of the loxinet import graph.
//
// Exists to pin the series-lifecycle guarantee: after a service is torn down,
// ZERO children may remain. A resurrected connected=0 child is invisible to
// every other assertion but permanently reds out the "KV subscribers up" panel.
func KvSubscriberSeriesCount(service string) int {
	ch := make(chan prometheus.Metric, 256)
	go func() {
		kvSubscriberConnected.Collect(ch)
		close(ch)
	}()
	n := 0
	for metric := range ch {
		m := &dto.Metric{}
		if err := metric.Write(m); err != nil {
			continue
		}
		for _, l := range m.Label {
			if l.GetName() == "service" && l.GetValue() == service {
				n++
			}
		}
	}
	return n
}

// KvFreshnessSeriesCount returns how many last-event-timestamp plus
// inventory-fresh children currently exist for the given service label.
// Test-only getter (mirrors KvSubscriberSeriesCount) — the two freshness
// gauges share the resurrect-after-delete lifecycle hazard of the other
// per-EP KV series, so teardown tests must prove ZERO children remain.
func KvFreshnessSeriesCount(service string) int {
	n := 0
	for _, vec := range []*prometheus.GaugeVec{
		kvSubscriberLastEventTs, kvInventoryFresh,
	} {
		ch := make(chan prometheus.Metric, 256)
		go func(v *prometheus.GaugeVec) {
			v.Collect(ch)
			close(ch)
		}(vec)
		for metric := range ch {
			m := &dto.Metric{}
			if err := metric.Write(m); err != nil {
				continue
			}
			for _, l := range m.Label {
				if l.GetName() == "service" && l.GetValue() == service {
					n++
				}
			}
		}
	}
	return n
}

// KvInventoryFreshValue returns the current inventory-freshness gauge value
// for (service, ep). Test-only getter — dto read keeps prometheus/testutil
// out of the loxinet import graph.
func KvInventoryFreshValue(service, ep string) float64 {
	g := kvInventoryFresh.WithLabelValues(service, ep)
	m := &dto.Metric{}
	if err := g.Write(m); err != nil || m.Gauge == nil || m.Gauge.Value == nil {
		return 0
	}
	return *m.Gauge.Value
}

// KvSubscriberLastEventValue returns the current last-event timestamp gauge
// value for (service, ep). Test-only getter (mirrors KvInventoryFreshValue).
func KvSubscriberLastEventValue(service, ep string) float64 {
	g := kvSubscriberLastEventTs.WithLabelValues(service, ep)
	m := &dto.Metric{}
	if err := g.Write(m); err != nil || m.Gauge == nil || m.Gauge.Value == nil {
		return 0
	}
	return *m.Gauge.Value
}

// KvEpCounterSeriesCount returns how many kv_subscriber_reconnect_total plus
// kv_subscriber_recv_error_total children currently exist for the given service
// label. Test-only getter (mirrors KvSubscriberSeriesCount). Exists because the
// counter children have the same resurrect-after-delete lifecycle hazard as the
// connected gauge: an unguarded Inc() landing after ClearKvEpSeries silently
// re-creates the child.
func KvEpCounterSeriesCount(service string) int {
	n := 0
	for _, vec := range []*prometheus.CounterVec{
		kvSubscriberReconnectTotal, kvSubscriberRecvErrorTotal,
	} {
		ch := make(chan prometheus.Metric, 256)
		go func(v *prometheus.CounterVec) {
			v.Collect(ch)
			close(ch)
		}(vec)
		for metric := range ch {
			m := &dto.Metric{}
			if err := metric.Write(m); err != nil {
				continue
			}
			for _, l := range m.Label {
				if l.GetName() == "service" && l.GetValue() == service {
					n++
				}
			}
		}
	}
	return n
}

// SetKvSubscriberConnected sets the subscriber-connected gauge for (service, ep).
// connected=1 when the ZMQ SUB socket is up and ingesting events; 0 during
// disconnect/rebuild. Called from ai_kv_subscriber.go on socket lifecycle
// transitions.
func SetKvSubscriberConnected(service, ep string, connected int) {
	kvSubscriberConnected.WithLabelValues(service, ep).Set(float64(connected))
}

// SetKvSubscriberLastEvent records the unix time of the most recent
// ACCEPTED event batch for (service, ep). Called from the subscriber loop
// after wire-binding decode and rank verification succeed.
func SetKvSubscriberLastEvent(service, ep string, unixSeconds float64) {
	kvSubscriberLastEventTs.WithLabelValues(service, ep).Set(unixSeconds)
}

// SetKvInventoryFresh sets the per-EP inventory freshness flag (1 = holds
// blocks from the current publisher incarnation, 0 = cleared/unproven).
// Called from the subscriber loop on BlockStored application and on every
// inventory-clear decision.
func SetKvInventoryFresh(service, ep string, fresh int) {
	kvInventoryFresh.WithLabelValues(service, ep).Set(float64(fresh))
}

// IncKvSubscriberReconnect increments the reconnect counter for (service, ep).
// Called on every successful socket rebuild after a dead-socket detection.
func IncKvSubscriberReconnect(service, ep string) {
	kvSubscriberReconnectTotal.WithLabelValues(service, ep).Inc()
}

// IncKvSubscriberRecvError increments the recv-error counter for (service, ep).
// Called on every RecvMultipart error.
func IncKvSubscriberRecvError(service, ep string) {
	kvSubscriberRecvErrorTotal.WithLabelValues(service, ep).Inc()
}

// IncKvSubscriberWireReject increments the wire-binding rejection counter
// for (service, ep, reason). Called from the subscriber loop when the
// resolved wire binding rejects a payload or a rank identity disagrees.
func IncKvSubscriberWireReject(service, ep, reason string) {
	kvSubscriberWireRejectTotal.WithLabelValues(service, ep, reason).Inc()
}

// IncKvInventoryCapHit increments the cap-eviction counter for
// (service, ep) by n. Called from ai_kv_subscriber.go AddBlocks when the per-EP
// kvMaxBlocks cap forces eviction. Uses .Add(n) (one call per eviction batch)
// rather than per-block.Inc to keep the eviction loop cheap under the write
// lock; the caller fires this OUTSIDE the critical section.
func IncKvInventoryCapHit(service, ep string, n int) {
	kvInvCapEvictionsTotal.WithLabelValues(service, ep).Add(float64(n))
}

// KvInventoryCapHitValue returns the current cap-eviction counter value for
// (service, ep). Test-only getter — reads the metric via dto.Metric.Write to
// avoid forcing the prometheus/testutil package into the loxinet import graph
// (mirrors SockproxySyncDropValue in sockproxy_sync_metrics.go).
func KvInventoryCapHitValue(service, ep string) float64 {
	c := kvInvCapEvictionsTotal.WithLabelValues(service, ep)
	m := &dto.Metric{}
	if err := c.Write(m); err != nil {
		return 0
	}
	if m.Counter == nil || m.Counter.Value == nil {
		return 0
	}
	return *m.Counter.Value
}

// IncKvZeroHitWatchdog increments zero-hit watchdog
// counter (loxilb_pd_kv_zero_hit_watchdog_total) for a service. Called from
// pkg/loxinet/ai_kv_subscriber.go kvZeroHitWatchdog on EVERY lookup at-or-past
// the consecutive-zero-hit threshold — the [KV_ZEROHIT] WARN carries the
// transition edge, this counter carries the volume (shape).
// svcID is the rule number (the kvServices registry key), labeled service_id.
// Lazy CounterVec idiom (IncKvInventoryCapHit precedent): the series appears
// on first increment.
func IncKvZeroHitWatchdog(svcID uint32) {
	kvZeroHitWatchdogTotal.WithLabelValues(strconv.FormatUint(uint64(svcID), 10)).Inc()
}

// KvZeroHitWatchdogValue returns the current watchdog counter value for a
// service. Test-only getter — same dto.Metric.Write idiom as
// KvInventoryCapHitValue (keeps prometheus/testutil out of the loxinet import
// graph).
func KvZeroHitWatchdogValue(svcID uint32) float64 {
	c := kvZeroHitWatchdogTotal.WithLabelValues(strconv.FormatUint(uint64(svcID), 10))
	m := &dto.Metric{}
	if err := c.Write(m); err != nil {
		return 0
	}
	if m.Counter == nil || m.Counter.Value == nil {
		return 0
	}
	return *m.Counter.Value
}

// ---- KV-exact attestation metrics (ai_kv_attest.go) ----

var (
	// Attestation ladder position per strict rule: exactly one state label
	// carries 1 per rule (the setter clears the previous state's series).
	// States: PROFILE_VALIDATED, TOKEN_PARITY_VERIFIED, ENGINE_HASH_ATTESTED,
	// READY, READY_FUNCTIONAL_ONLY, DEGRADED, ENFORCEMENT_FAULT, ...
	kvAttestState = datapathMetrics.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "loxilb_ai_kv_attest_state",
			Help: "KV-exact attestation ladder position per strict rule (1 on the current state's series).",
		},
		[]string{"rule", "state"},
	)

	// The KvExactEnforcementFault alert source (plan §7.4): 1 while a rule's
	// data-plane contract word could not be ACKed and the Go deny set is the
	// standing fence.
	kvAttestEnforcementFault = datapathMetrics.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "loxilb_ai_kv_enforcement_fault",
			Help: "1 while a strict KV-exact rule is in ENFORCEMENT_FAULT (contract word unACKable; Go deny set fencing).",
		},
		[]string{"rule"},
	)

	kvAttestProbeFailTotal = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Name: "loxilb_ai_kv_attest_probe_fail_total",
			Help: "Attestation probe failures by typed reason (identity/token-parity probes, plan section 5).",
		},
		[]string{"reason"},
	)

	kvAttestEchoTotal = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Name: "loxilb_ai_kv_attest_echo_total",
			Help: "Echo-challenge outcomes (plan section 6.2) by result (ok|fail).",
		},
		[]string{"result"},
	)

	// TRT-LLM drain ownership (plan section 17.4): the destructive-read
	// stream's continuity violations, by typed reason
	// (drain_sequence_gap | drain_ownership_lost), and the heals that
	// lift them (a created announcement or a stream re-acquire).
	kvTrtllmDrainOwnFaultTotal = datapathMetrics.NewCounterVec(
		prometheus.CounterOpts{
			Name: "loxilb_ai_kv_trtllm_drain_ownership_fault_total",
			Help: "TRT-LLM drain ownership continuity faults by typed reason (plan section 17.4).",
		},
		[]string{"reason"},
	)

	kvTrtllmDrainOwnHealTotal = datapathMetrics.NewCounter(
		prometheus.CounterOpts{
			Name: "loxilb_ai_kv_trtllm_drain_ownership_heal_total",
			Help: "TRT-LLM drain ownership fault clears (fresh engine cache announcement or stream re-acquire).",
		},
	)

	// kvAttestStatePrev tracks each rule's current state series so a
	// transition can clear the previous one (bounded label vocabulary,
	// exactly-one-hot per rule).
	kvAttestStateMu   sync.Mutex
	kvAttestStatePrev = make(map[string]string)
)

// SetKvAttestState publishes a rule's attestation ladder position (state ""
// removes the rule's series entirely — rule teardown).
func SetKvAttestState(rule, state string) {
	kvAttestStateMu.Lock()
	defer kvAttestStateMu.Unlock()
	if prev, ok := kvAttestStatePrev[rule]; ok && prev != state {
		kvAttestState.DeleteLabelValues(rule, prev)
	}
	if state == "" {
		delete(kvAttestStatePrev, rule)
		kvAttestEnforcementFault.DeleteLabelValues(rule)
		return
	}
	kvAttestStatePrev[rule] = state
	kvAttestState.WithLabelValues(rule, state).Set(1)
}

// SetKvAttestEnforcementFault raises/clears the enforcement-fault gauge.
func SetKvAttestEnforcementFault(rule string, fault bool) {
	v := 0.0
	if fault {
		v = 1.0
	}
	kvAttestEnforcementFault.WithLabelValues(rule).Set(v)
}

// IncKvAttestProbeFail counts one typed probe failure.
func IncKvAttestProbeFail(reason string) {
	kvAttestProbeFailTotal.WithLabelValues(reason).Inc()
}

// IncKvAttestEcho counts one echo-challenge outcome ("ok" | "fail").
func IncKvAttestEcho(result string) {
	kvAttestEchoTotal.WithLabelValues(result).Inc()
}

// IncKvTrtllmDrainOwnershipFault counts one drain-ownership continuity
// fault by typed reason (bounded vocabulary — the KvTrtllmFault* constants).
func IncKvTrtllmDrainOwnershipFault(reason string) {
	kvTrtllmDrainOwnFaultTotal.WithLabelValues(reason).Inc()
}

// IncKvTrtllmDrainOwnershipHeal counts one standing-fault clear.
func IncKvTrtllmDrainOwnershipHeal() {
	kvTrtllmDrainOwnHealTotal.Inc()
}
