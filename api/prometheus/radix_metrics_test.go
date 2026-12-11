/*
 * Copyright (c) 2026 LoxiLB Authors
 *
 * SPDX short identifier: BSD-3-Clause
 */

package prometheus

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

const (
	radixRouteHeader   = "../../loxilb-ebpf/common/sockproxy_radix_route.h"
	radixRouteSource   = "../../loxilb-ebpf/common/sockproxy_radix_route.c"
	radixScanHeader    = "../../loxilb-ebpf/common/sockproxy_radix_scan.h"
	radixScanSource    = "../../loxilb-ebpf/common/sockproxy_radix_scan.c"
	proxyMetricsHeader = "../../loxilb-ebpf/common/sockproxy_metrics.h"
)

// cEnumUntilCount lists a typedef enum's enumerators in order, without its
// trailing *__COUNT.
func cEnumUntilCount(t *testing.T, src, enum string) []string {
	t.Helper()
	m := regexp.MustCompile(`(?s)enum ` + enum + ` \{(.*?)\}`).FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("enum %s not found", enum)
	}
	body := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(m[1], "")
	var names []string
	for _, f := range strings.Split(body, ",") {
		f = strings.TrimSpace(strings.SplitN(f, "=", 2)[0])
		if f == "" || strings.HasSuffix(f, "__COUNT") {
			continue
		}
		names = append(names, f)
	}
	return names
}

// cNameTable reads `name[...] = { [ENUM] = "text", ... }` and returns the
// texts in the order of the enum's enumerators.
func cNameTable(t *testing.T, src, table string, order []string) []string {
	t.Helper()
	m := regexp.MustCompile(`(?s)` + regexp.QuoteMeta(table) + `\[[^\]]*\]\s*=\s*\{(.*?)\};`).FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("name table %s not found", table)
	}
	byEnum := map[string]string{}
	for _, e := range regexp.MustCompile(`\[(\w+)\]\s*=\s*"([^"]*)"`).FindAllStringSubmatch(m[1], -1) {
		byEnum[e[1]] = e[2]
	}
	if len(byEnum) != len(order) {
		t.Fatalf("%s names %d enumerators, the enum has %d", table, len(byEnum), len(order))
	}
	out := make([]string, len(order))
	for i, e := range order {
		n, ok := byEnum[e]
		if !ok {
			t.Fatalf("%s has no name for %s", table, e)
		}
		out[i] = n
	}
	return out
}

// The label values are the datapath's own names, index for index: a reason,
// outcome or cause added or moved on one side only would mislabel a counter.
func TestRadixLabelsMatchDatapath(t *testing.T) {
	routeH := readSubmoduleFile(t, radixRouteHeader)
	routeC := readSubmoduleFile(t, radixRouteSource)
	scanH := readSubmoduleFile(t, radixScanHeader)
	scanC := readSubmoduleFile(t, radixScanSource)

	reasons := cEnumUntilCount(t, routeH, "radix_route_reason")
	if got := cNameTable(t, routeC, "rr_reason_names", reasons); !reflect.DeepEqual(got, radixReasonNames[:]) {
		t.Errorf("reasons: datapath %v, Go %v", got, radixReasonNames)
	}
	learn := cEnumUntilCount(t, routeH, "radix_learn_rc")
	if got := cNameTable(t, routeC, "rr_learn_names", learn); !reflect.DeepEqual(got, radixLearnNames[:]) {
		t.Errorf("learn outcomes: datapath %v, Go %v", got, radixLearnNames)
	}
	scan := cEnumUntilCount(t, scanH, "radix_scan_rc")
	if got := cNameTable(t, scanC, "names", scan); !reflect.DeepEqual(got, radixScanNames[:]) {
		t.Errorf("scan causes: datapath %v, Go %v", got, radixScanNames)
	}

	// The two indices the families leave out, and why: off is never counted
	// (rr_count returns first), and a scan that ended in a key is not a skip
	// (scan_skip is counted only with reason scan_skip, whose scan_rc is not
	// ok).
	if reasons[radixReasonOff] != "RADIX_R_OFF" || scan[radixScanOK] != "RADIX_SCAN_OK" {
		t.Errorf("left-out indices: reason %d is %s, cause %d is %s",
			radixReasonOff, reasons[radixReasonOff], radixScanOK, scan[radixScanOK])
	}
	for _, want := range []string{
		"if (!p || out->reason == RADIX_R_OFF)\n    return;",
		"if (rq->scan_rc != RADIX_SCAN_OK)\n    return rr_end(p, out, RADIX_R_SCAN_SKIP);",
		"if (out->reason == RADIX_R_SCAN_SKIP && (unsigned)out->scan_rc < RADIX_SCAN__COUNT)\n    RR_INC(p, scan_skip[out->scan_rc]);",
	} {
		if !strings.Contains(routeC, want) {
			t.Errorf("sockproxy_radix_route.c no longer has %q: re-read which label values can count", want)
		}
	}
}

// cStruct reads the fields of `typedef struct name { ... } name_t;` as
// "type name[len]" with each array length resolved to a number.
func cStruct(t *testing.T, path, src, name string, resolve func(string) (int, bool)) []string {
	t.Helper()
	i := strings.Index(src, "typedef struct "+name+" {")
	if i < 0 {
		t.Fatalf("%s: no struct %s", path, name)
	}
	j := strings.Index(src[i:], "} "+name+"_t;")
	if j < 0 {
		t.Fatalf("%s: unterminated struct %s", path, name)
	}
	body := src[i : i+j]
	body = regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(body, "")
	body = regexp.MustCompile(`//[^\n]*`).ReplaceAllString(body, "")
	var out []string
	re := regexp.MustCompile(`\b(uint64_t|uint32_t|uint16_t|uint8_t|char)\s+(\w+)(?:\[(\w+)\])?\s*;`)
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		f := m[1] + " " + m[2]
		if m[3] != "" {
			n, ok := resolve(m[3])
			if !ok {
				t.Fatalf("%s: array length %s of %s not resolved", path, m[3], m[2])
			}
			f += "[" + strconv.Itoa(n) + "]"
		}
		out = append(out, f)
	}
	if len(out) == 0 {
		t.Fatalf("%s: struct %s has no field", path, name)
	}
	return out
}

// cDefines reads `#define NAME <decimal>` lines.
func cDefines(src string) map[string]int {
	out := map[string]int{}
	for _, m := range regexp.MustCompile(`(?m)^#define\s+(\w+)\s+(\d+)\b`).FindAllStringSubmatch(src, -1) {
		n, _ := strconv.Atoi(m[2])
		out[m[1]] = n
	}
	return out
}

// cLayoutSize is the size of a struct of these fields under the x86-64 and
// arm64 ABIs: each field at its own alignment, the size a multiple of the
// largest.
func cLayoutSize(t *testing.T, fields []string) int {
	t.Helper()
	sizes := map[string]int{"uint64_t": 8, "uint32_t": 4, "uint16_t": 2, "uint8_t": 1, "char": 1}
	off, maxAlign := 0, 1
	for _, f := range fields {
		typ, rest, _ := strings.Cut(f, " ")
		sz := sizes[typ]
		n := 1
		if k := strings.Index(rest, "["); k >= 0 {
			n, _ = strconv.Atoi(strings.TrimSuffix(rest[k+1:], "]"))
		}
		if off%sz != 0 {
			off += sz - off%sz
		}
		off += sz * n
		if sz > maxAlign {
			maxAlign = sz
		}
	}
	if off%maxAlign != 0 {
		off += maxAlign - off%maxAlign
	}
	return off
}

// The per-pool struct is declared three times: canonical in the datapath's
// sockproxy_metrics.h, the cgo twin in radix_metrics.go and the weak stub's
// copy in proxy_metrics_stub.c. The datapath has no assert on it, so a field
// added to the header only would shift every counter after it here. The
// fields, the three array lengths (resolved from the enums) and the pool
// length must agree, and the size the twin and the stub assert must be the
// header's.
func TestProxyRadixStatLockstep(t *testing.T) {
	hdr := readSubmoduleFile(t, proxyMetricsHeader)
	routeH := readSubmoduleFile(t, radixRouteHeader)
	scanH := readSubmoduleFile(t, radixScanHeader)

	hdrDefs := cDefines(hdr)
	counts := map[string]int{
		"RADIX_R__COUNT":     len(cEnumUntilCount(t, routeH, "radix_route_reason")),
		"RADIX_LEARN__COUNT": len(cEnumUntilCount(t, routeH, "radix_learn_rc")),
		"RADIX_SCAN__COUNT":  len(cEnumUntilCount(t, scanH, "radix_scan_rc")),
	}
	canon := cStruct(t, proxyMetricsHeader, hdr, "proxy_radix_svc_stat", func(s string) (int, bool) {
		if n, ok := counts[s]; ok {
			return n, true
		}
		n, ok := hdrDefs[s]
		return n, ok
	})
	size := cLayoutSize(t, canon)
	if size != 392 {
		t.Logf("proxy_radix_svc_stat_t is %d bytes at this pin (392 when the exporter was written)", size)
	}
	statMax, ok := hdrDefs["PROXY_RADIX_STAT_MAX"]
	if !ok {
		t.Fatalf("%s: no PROXY_RADIX_STAT_MAX", proxyMetricsHeader)
	}

	for _, p := range []string{"radix_metrics.go", "proxy_metrics_stub.c"} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		src := string(b)
		defs := cDefines(src)
		got := cStruct(t, p, src, "proxy_radix_svc_stat", func(s string) (int, bool) {
			n, ok := defs[s]
			return n, ok
		})
		if !reflect.DeepEqual(got, canon) {
			t.Errorf("%s declares %v, sockproxy_metrics.h %v; first difference at %s", p, got, canon, firstDiff(got, canon))
		}
		if want := fmt.Sprintf("_Static_assert(sizeof(proxy_radix_svc_stat_t) == %d,", size); !strings.Contains(src, want) {
			t.Errorf("%s does not assert the header's size: want %q", p, want)
		}
		if p == "radix_metrics.go" && defs["PROXY_RADIX_STAT_MAX"] != statMax {
			t.Errorf("%s: PROXY_RADIX_STAT_MAX %d, header %d", p, defs["PROXY_RADIX_STAT_MAX"], statMax)
		}
	}
}

// withRadixStore swaps the collector's store for the test's samples.
func withRadixStore(t *testing.T, samples []radixSample) {
	t.Helper()
	radixStoreMutex.Lock()
	saved := radixStore
	radixStore = samples
	radixStoreMutex.Unlock()
	t.Cleanup(func() {
		radixStoreMutex.Lock()
		radixStore = saved
		radixStoreMutex.Unlock()
	})
}

// A pool whose every counter is distinct; the two left-out indices hold a
// value that must not appear.
func radixTestSample(service, pool string) radixSample {
	s := radixSample{service: service, pool: pool}
	for i := range s.decided {
		s.decided[i] = float64(i + 1)
	}
	s.decided[radixReasonOff] = 999
	for i := range s.learn {
		s.learn[i] = float64(100 + i)
	}
	for i := range s.scanSkip {
		s.scanSkip[i] = float64(200 + i)
	}
	s.scanSkip[radixScanOK] = 999
	return s
}

// The three families as an operator scrapes them, names, help texts, labels
// and label values verbatim.
func TestRadixCollectorEmitsLabelledSeries(t *testing.T) {
	withRadixStore(t, []radixSample{radixTestSample("10.10.10.254:3001", "10.10.10.254___rx-model")})

	// Each series' labels in name order, as the exposition format writes them.
	series := func(name, label string, pairs [][2]string) string {
		var b strings.Builder
		for _, p := range pairs {
			l := []string{label + `="` + p[0] + `"`, `pool="10.10.10.254___rx-model"`, `service="10.10.10.254:3001"`}
			sort.Strings(l)
			fmt.Fprintf(&b, "%s{%s} %s\n", name, strings.Join(l, ","), p[1])
		}
		return b.String()
	}
	want := `
# HELP loxilb_ai_prefix_affinity_decisions_total Prefix affinity (radix) decisions per pool and reason. hit replaced the selector's choice; every other reason kept it. A request decided more than once (a parked HTTP/1.1 request on wake, a re-forwarded HTTP/2 stream) is counted once, with its first reason.
# TYPE loxilb_ai_prefix_affinity_decisions_total counter
` + series("loxilb_ai_prefix_affinity_decisions_total", "reason", [][2]string{
		{"ai_gw_off", "6"}, {"balance", "18"}, {"below_threshold", "17"}, {"chunked", "8"},
		{"fc_inactive", "7"}, {"hit", "1"}, {"inspect_size", "9"}, {"miss", "15"},
		{"no_body", "10"}, {"nomem", "12"}, {"not_chat", "19"}, {"ns_overflow", "14"},
		{"pinned", "5"}, {"pipelined", "3"}, {"route_subset", "4"}, {"salt_invalid", "11"},
		{"scan_skip", "13"}, {"work_cap", "16"},
	}) + `
# HELP loxilb_ai_prefix_affinity_learn_total Prefix affinity (radix) learn outcomes per pool, at most one per request, taken at the request's first final response status: ok (the request's prefix was learned for the endpoint that answered), noop (that endpoint already held the whole prefix), nomem and too_large (not learned: out of memory, or a prefix too long to store), refused (the status was not 2xx), none (nothing to learn, for example a request that was not scanned to a key, or one scanned before radix was switched off and on again). interim is not counted: an interim (1xx) status is never taken.
# TYPE loxilb_ai_prefix_affinity_learn_total counter
` + series("loxilb_ai_prefix_affinity_learn_total", "outcome", [][2]string{
		{"interim", "105"}, {"noop", "101"}, {"nomem", "102"}, {"none", "106"},
		{"ok", "100"}, {"refused", "104"}, {"too_large", "103"},
	}) + `
# HELP loxilb_ai_prefix_affinity_scan_skip_total Requests whose prefix scan stopped before a key, per pool and cause (reason scan_skip in decisions).
# TYPE loxilb_ai_prefix_affinity_scan_skip_total counter
` + series("loxilb_ai_prefix_affinity_scan_skip_total", "cause", [][2]string{
		{"bad_arg", "213"}, {"bad_message", "206"}, {"body_too_large", "201"}, {"duplicate_key", "205"},
		{"empty", "211"}, {"invalid_utf8", "210"}, {"malformed", "202"}, {"no_messages", "204"},
		{"non_text_part", "208"}, {"short", "212"}, {"template_override", "209"}, {"too_deep", "203"},
		{"unknown_role", "207"},
	})
	if err := testutil.CollectAndCompare(radixCollector{}, strings.NewReader(want),
		"loxilb_ai_prefix_affinity_decisions_total",
		"loxilb_ai_prefix_affinity_learn_total",
		"loxilb_ai_prefix_affinity_scan_skip_total"); err != nil {
		t.Errorf("prefix affinity series mismatch: %v", err)
	}
	if n := testutil.CollectAndCount(radixCollector{}); n != radixSeriesPerPool || radixSeriesPerPool != 38 {
		t.Errorf("one pool: %d series, radixSeriesPerPool %d, want 38 (18 reasons, 7 outcomes, 13 causes)", n, radixSeriesPerPool)
	}
}

// No pool with radix on: no series at all, so a gateway that never uses
// prefix affinity scrapes as before.
func TestRadixCollectorEmptyStore(t *testing.T) {
	withRadixStore(t, nil)
	if n := testutil.CollectAndCount(radixCollector{}); n != 0 {
		t.Errorf("empty store: %d series, want 0", n)
	}
}

// Without the datapath (the weak stub reports no pool) a refresh publishes
// an empty store.
func TestRadixRefreshWithoutDatapath(t *testing.T) {
	withRadixStore(t, []radixSample{radixTestSample("10.0.0.1:80", "stale")})
	refreshRadixStore()
	if n := testutil.CollectAndCount(radixCollector{}); n != 0 {
		t.Errorf("after a refresh with no pool reported: %d series, want 0", n)
	}
}

// The series are bounded by the getter's cap: at most PROXY_RADIX_STAT_MAX
// pools of 38 series, 9,728.
func TestRadixSeriesBound(t *testing.T) {
	var samples []radixSample
	for i := 0; i < radixStatMax; i++ {
		samples = append(samples, radixTestSample(fmt.Sprintf("10.0.%d.%d:80", i/250, i%250), "p"))
	}
	withRadixStore(t, samples)
	if n := testutil.CollectAndCount(radixCollector{}); n != radixStatMax*38 || radixStatMax != 256 {
		t.Errorf("%d pools: %d series, want %d (cap %d)", len(samples), n, 256*38, radixStatMax)
	}
}

// Two pool keys that sanitize to one label: the first wins and the scrape
// stays valid (as the admission exporter).
func TestSortAndDedupeRadixSamples(t *testing.T) {
	a := radixTestSample("10.0.0.2:80", "a")
	b := radixTestSample("10.0.0.1:80", "b")
	c := radixTestSample("10.0.0.1:80", "a")
	d := radixTestSample("10.0.0.1:80", "a")
	c.decided[0], d.decided[0] = 7, 8
	got := sortDedupeRadixSamples([]radixSample{a, b, c, d})
	var keys []string
	for _, s := range got {
		keys = append(keys, s.service+"/"+s.pool)
	}
	if want := []string{"10.0.0.1:80/a", "10.0.0.1:80/b", "10.0.0.2:80/a"}; !reflect.DeepEqual(keys, want) {
		t.Fatalf("order %v, want %v", keys, want)
	}
	if got[0].decided[0] != 7 {
		t.Errorf("duplicate label: kept hit=%v, want the first (7)", got[0].decided[0])
	}
	withRadixStore(t, got)
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(radixCollector{})
	if _, err := reg.Gather(); err != nil {
		t.Errorf("gather: %v", err)
	}
}
