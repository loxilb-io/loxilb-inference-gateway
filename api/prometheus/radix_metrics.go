/*
 * Copyright (c) 2026 LoxiLB Authors
 *
 * SPDX short identifier: BSD-3-Clause
 */

package prometheus

/*
#cgo CFLAGS: -I../../loxilb-ebpf/common
#include <stddef.h>
#include <stdint.h>

// Twin declaration of proxy_radix_svc_stat_t. CANONICAL definition lives in
// loxilb-ebpf/common/sockproxy_metrics.h, with the array lengths taken from
// the enums of sockproxy_radix_route.h and sockproxy_radix_scan.h; the weak
// stub's copy lives in proxy_metrics_stub.c. All three move in lockstep
// (TestProxyRadixStatLockstep).
#define PROXY_RADIX_STAT_MAX 256
#define PROXY_RADIX_POOL_LEN 64
#define PROXY_RADIX_REASONS 19
#define PROXY_RADIX_LEARN 7
#define PROXY_RADIX_SCAN 14

typedef struct proxy_radix_svc_stat {
    uint32_t xip;
    uint16_t xport;
    uint8_t  protocol;
    uint8_t  pad;
    char     pool[PROXY_RADIX_POOL_LEN];
    uint64_t decided[PROXY_RADIX_REASONS];
    uint64_t learn[PROXY_RADIX_LEARN];
    uint64_t scan_skip[PROXY_RADIX_SCAN];
} proxy_radix_svc_stat_t;
_Static_assert(sizeof(proxy_radix_svc_stat_t) == 392, "proxy_radix_svc_stat_t size");
_Static_assert(offsetof(proxy_radix_svc_stat_t, pool) == 8, "pool offset");
_Static_assert(offsetof(proxy_radix_svc_stat_t, decided) == 72, "decided offset");
_Static_assert(offsetof(proxy_radix_svc_stat_t, learn) == 224, "learn offset");
_Static_assert(offsetof(proxy_radix_svc_stat_t, scan_skip) == 280, "scan_skip offset");

extern int proxy_get_radix_stats(proxy_radix_svc_stat_t *out, int max);
*/
import "C"

import (
	"sort"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// ============================================================================
// PREFIX AFFINITY (radix) METRICS - per service, per pool with radix on
// ============================================================================
// The datapath counts, per pool, one decision per request, at most one learn
// outcome per request and the cause of each scan that stopped before a key.
// As the admission gate's: the 10s RunSockproxyMetrics cycle copies them into
// a Go-side store, and the collector emits it on scrape. Only pools whose
// radix is on are reported, so a pool switched off stops its series and
// returns with the counts kept when switched on again (the counters survive);
// a re-created pool counts from zero, which Prometheus reads as a reset.
// ============================================================================

// Label values, indexed as the datapath's enums and named as its name tables
// (rr_reason_names, rr_learn_names, radix_scan_rc_name). Two are never
// emitted: reason "off" is never counted, and cause "ok" is not a skip.
var radixReasonNames = [19]string{"hit", "off", "pipelined", "route_subset", "pinned", "ai_gw_off",
	"fc_inactive", "chunked", "inspect_size", "no_body", "salt_invalid", "nomem", "scan_skip",
	"ns_overflow", "miss", "work_cap", "below_threshold", "balance", "not_chat"}
var radixLearnNames = [7]string{"ok", "noop", "nomem", "too_large", "refused", "interim", "none"}
var radixScanNames = [14]string{"ok", "body_too_large", "malformed", "too_deep", "no_messages",
	"duplicate_key", "bad_message", "unknown_role", "non_text_part", "template_override",
	"invalid_utf8", "empty", "short", "bad_arg"}

const (
	radixReasonOff     = 1
	radixScanOK        = 0
	radixStatMax       = int(C.PROXY_RADIX_STAT_MAX)
	radixSeriesPerPool = len(radixReasonNames) - 1 + len(radixLearnNames) + len(radixScanNames) - 1
)

// radixSample is one pool's counters with its labels.
type radixSample struct {
	service  string
	pool     string
	decided  [19]float64
	learn    [7]float64
	scanSkip [14]float64
}

// radixStore is replaced wholesale each cycle (writer: refreshRadixStore;
// reader: Collect), so a pool no longer reported stops its series.
var (
	radixStoreMutex sync.Mutex
	radixStore      []radixSample
)

var (
	radixDecisionsDesc = prometheus.NewDesc(
		"loxilb_ai_prefix_affinity_decisions_total",
		"Prefix affinity (radix) decisions per pool and reason. hit replaced the selector's choice; every other reason kept it. A request decided more than once (a parked HTTP/1.1 request on wake, a re-forwarded HTTP/2 stream) is counted once, with its first reason.",
		[]string{"service", "pool", "reason"}, nil,
	)
	radixLearnDesc = prometheus.NewDesc(
		"loxilb_ai_prefix_affinity_learn_total",
		"Prefix affinity (radix) learn outcomes per pool, at most one per request, taken at the request's first final response status: ok (the request's prefix was learned for the endpoint that answered), noop (that endpoint already held the whole prefix), nomem and too_large (not learned: out of memory, or a prefix too long to store), refused (the status was not 2xx), none (nothing to learn, for example a request that was not scanned to a key, or one scanned before radix was switched off and on again). interim is not counted: an interim (1xx) status is never taken.",
		[]string{"service", "pool", "outcome"}, nil,
	)
	radixScanSkipDesc = prometheus.NewDesc(
		"loxilb_ai_prefix_affinity_scan_skip_total",
		"Requests whose prefix scan stopped before a key, per pool and cause (reason scan_skip in decisions).",
		[]string{"service", "pool", "cause"}, nil,
	)
)

// radixCollector emits the three families from radixStore on scrape.
type radixCollector struct{}

// Describe implements prometheus.Collector.
func (radixCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- radixDecisionsDesc
	ch <- radixLearnDesc
	ch <- radixScanSkipDesc
}

// Collect implements prometheus.Collector.
func (radixCollector) Collect(ch chan<- prometheus.Metric) {
	radixStoreMutex.Lock()
	samples := radixStore
	radixStoreMutex.Unlock()

	for _, s := range samples {
		for i, r := range radixReasonNames {
			if i != radixReasonOff {
				ch <- prometheus.MustNewConstMetric(radixDecisionsDesc, prometheus.CounterValue, s.decided[i], s.service, s.pool, r)
			}
		}
		for i, o := range radixLearnNames {
			ch <- prometheus.MustNewConstMetric(radixLearnDesc, prometheus.CounterValue, s.learn[i], s.service, s.pool, o)
		}
		for i, c := range radixScanNames {
			if i != radixScanOK {
				ch <- prometheus.MustNewConstMetric(radixScanSkipDesc, prometheus.CounterValue, s.scanSkip[i], s.service, s.pool, c)
			}
		}
	}
}

func init() {
	datapathRegisterer{}.MustRegister(radixCollector{})
}

// sortDedupeRadixSamples orders the samples by (service, pool) and keeps the
// first of two that share a label pair (two pool keys can sanitize alike), as
// the admission exporter does. Pure Go.
func sortDedupeRadixSamples(samples []radixSample) []radixSample {
	sort.SliceStable(samples, func(i, j int) bool {
		if samples[i].service != samples[j].service {
			return samples[i].service < samples[j].service
		}
		return samples[i].pool < samples[j].pool
	})
	out := samples[:0]
	for i, s := range samples {
		if i > 0 && s.service == samples[i-1].service && s.pool == samples[i-1].pool {
			continue
		}
		out = append(out, s)
	}
	return out
}

// refreshRadixStore copies the counters of every pool with radix on from the
// sockproxy and republishes the store. Called once per RunSockproxyMetrics
// cycle.
func refreshRadixStore() {
	var raw [C.PROXY_RADIX_STAT_MAX]C.proxy_radix_svc_stat_t

	n := int(C.proxy_get_radix_stats(&raw[0], C.int(len(raw))))
	if n < 0 {
		n = 0
	}
	if n > len(raw) {
		n = len(raw)
	}
	samples := make([]radixSample, 0, n)
	for i := 0; i < n; i++ {
		st := &raw[i]
		s := radixSample{
			service: admissionServiceLabel(uint32(st.xip), uint16(st.xport)),
			pool:    admissionPoolLabel(C.GoString(&st.pool[0])),
		}
		for j := range s.decided {
			s.decided[j] = float64(st.decided[j])
		}
		for j := range s.learn {
			s.learn[j] = float64(st.learn[j])
		}
		for j := range s.scanSkip {
			s.scanSkip[j] = float64(st.scan_skip[j])
		}
		samples = append(samples, s)
	}
	samples = sortDedupeRadixSamples(samples)

	radixStoreMutex.Lock()
	radixStore = samples
	radixStoreMutex.Unlock()
}
