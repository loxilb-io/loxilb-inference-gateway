#!/bin/bash
# legs_metrics.sh - METRICS: the prefix affinity metric families against the
# [RADIX_STATS] line, per pool (sourced by the validation.sh of radix-h1 and
# radix-h2 after the run's own traffic and before the rule-API legs, so the
# pools carry that traffic: no pool of the run has been re-created yet; uses
# their leg, results and client). Each family (decisions, learn, scan_skip)
# must carry a value that is not 0, or the copy of its array is not checked.
#
# The pools are those whose rule declares radix when the leg runs. A pool
# re-created during the run (a restore, a replace of the re-create class)
# counts from 0 while its older lines stay in the log, so the leg first sends
# one request to each radix rule and compares only pools that wrote a line
# after its mark. Then one wait of a full metrics period after that traffic
# (INFLIGHT_SETTLE_S, lib.sh), one scrape and the last line per pool, read
# once: equal, or the leg fails.
#
# The line carries only names whose count is not 0, so a name it does not
# carry reads 0. That holds only if the line was not cut at its 1024-byte
# buffer: a pool whose counters part is long enough to have lost a pair fails
# the leg.

metrics_leg() {
  local ports p mark
  ports=$(docker exec "${P}llb1" curl -s -m 8 "$API/config/loadbalancer/all" | python3 -c '
import json, sys
for r in json.load(sys.stdin).get("lbAttr") or []:
    a = r.get("serviceArguments") or {}
    if a.get("prefix_affinity_mode") == "radix":
        print(a.get("port"))' | sort -un)
  mark=$(docker exec "${P}llb1" date -u '+%Y-%m-%d %H:%M:%S')
  : > "$EVID/metrics-req.jsonl"
  for p in $ports; do
    client "$p" run "$(plan "metrics-$p" "[{\"rid\":\"metrics-$p\",\"body\":{\"kind\":\"conv\",\"conv\":990,\"turns\":1}}]")" \
      | results | sed "s/^{/{\"port\": $p, /" >> "$EVID/metrics-req.jsonl"
  done
  sleep "$INFLIGHT_SETTLE_S"
  docker exec "${P}llb1" curl -s -m 5 "$API/metrics" > "$EVID/metrics-scrape.txt"
  stats_lines > "$EVID/metrics-lines.txt"
  python3 - "$mark" "$VIP" "$ports" "$EVID/metrics-scrape.txt" "$EVID/metrics-lines.txt" "$EVID/metrics-req.jsonl" <<'EOF'
import json, re, sys
mark, vip, ports = sys.argv[1], sys.argv[2], sys.argv[3].split()
scrape, lines, reqs = sys.argv[4], sys.argv[5], sys.argv[6]
REASONS = ("hit pipelined route_subset pinned ai_gw_off fc_inactive chunked inspect_size no_body "
           "salt_invalid nomem scan_skip ns_overflow miss work_cap below_threshold balance not_chat").split()
OUTCOMES = "ok noop nomem too_large refused interim none".split()
CAUSES = ("body_too_large malformed too_deep no_messages duplicate_key bad_message unknown_role "
          "non_text_part template_override invalid_utf8 empty short bad_arg").split()
FAM = {"loxilb_ai_prefix_affinity_decisions_total": ("reason", REASONS, ""),
       "loxilb_ai_prefix_affinity_learn_total": ("outcome", OUTCOMES, "learn."),
       "loxilb_ai_prefix_affinity_scan_skip_total": ("cause", CAUSES, "scan.")}
CUT = 1024 - 96            # a pair is under 96 bytes: below this nothing was dropped
bad = []

# scrape: (service, pool) -> {line name: value}
got = {}
for l in open(scrape):
    m = re.match(r'(\w+)\{([^}]*)\} (\S+)$', l.strip())
    if not m or m.group(1) not in FAM:
        continue
    lab = dict(re.findall(r'(\w+)="([^"]*)"', m.group(2)))
    key, vocab, pfx = FAM[m.group(1)]
    if set(lab) != {"service", "pool", key} or lab[key] not in vocab:
        bad.append("labels %s" % m.group(2)); continue
    got.setdefault((lab["service"], lab["pool"]), {})[pfx + lab[key]] = int(float(m.group(3)))

# lines after the mark: the last one per pool; the gateway writes each line
# to two logs, both copies are the same text
last = {}
for l in open(lines):
    m = re.match(r'(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) .*\[RADIX_STATS\] pool=([^:/\s]+:\d+)/(\S+) ?(.*)$', l.rstrip("\n"))
    if not m or m.group(1) < mark:
        continue
    pool = re.sub(r'[^a-zA-Z0-9._\-]', '_', m.group(3))[:64] or "-"
    k = (m.group(2), pool)
    if k not in last or m.group(1) >= last[k][0]:
        last[k] = (m.group(1), m.group(4))

want_svc = {"%s:%s" % (vip, p) for p in ports}
svc = {s for s, _ in got}
if svc != want_svc:
    bad.append("scraped services %s, radix rules %s" % (sorted(svc), sorted(want_svc)))
for k, v in sorted(got.items()):
    if len(v) != 38:
        bad.append("%s/%s: %d series, want 38" % (k[0], k[1], len(v)))
    if sum(v.get("scan." + c, 0) for c in CAUSES) != v.get("scan_skip", 0):
        bad.append("%s/%s: causes sum %d, decisions scan_skip %d" % (k[0], k[1], sum(v.get("scan." + c, 0) for c in CAUSES), v.get("scan_skip", 0)))
compared, eq = [], 0
for k, (ts, text) in sorted(last.items()):
    if k not in got:
        continue
    if len(text) > CUT:
        bad.append("%s/%s: counters part %d bytes, may have been cut" % (k[0], k[1], len(text))); continue
    line = {n: int(c) for n, c in (kv.split("=", 1) for kv in text.split())}
    names = [pfx + x for _, vocab, pfx in FAM.values() for x in vocab]
    diff = ["%s %s/%s" % (n, got[k].get(n), line.get(n, 0)) for n in names if got[k].get(n) != line.get(n, 0)]
    compared.append(k[0] + "/" + k[1])
    if diff:
        bad.append("%s/%s scrape/line: %s" % (k[0], k[1], ", ".join(diff[:6])))
    else:
        eq += 1
ok200 = {str(r["port"]) for r in map(json.loads, open(reqs)) if r.get("status") == 200}
line_ports = {k[0].rsplit(":", 1)[1] for k in last}
if ok200 - line_ports:
    bad.append("answered 200 but no line after the mark: ports %s" % sorted(ok200 - line_ports))
if not compared:
    bad.append("no pool compared")
# The names the comparison carries that are not 0, per family, in the lines of
# the radix pools after the mark: a family whose values are all 0 would leave
# the copy of its array unchecked.
fam_of = {pfx + x: pfx for _, vocab, pfx in FAM.values() for x in vocab}
nzv, nzn = {"": 0, "learn.": 0, "scan.": 0}, {"": set(), "learn.": set(), "scan.": set()}
for k, (ts, text) in last.items():
    if k[0] not in want_svc or len(text) > CUT:
        continue
    for n, c in (kv.split("=", 1) for kv in text.split()):
        if n in fam_of and c != "0":
            nzv[fam_of[n]] += 1; nzn[fam_of[n]].add(n)
for pfx, fam in (("", "decisions"), ("learn.", "learn"), ("scan.", "scan_skip")):
    if not nzn[pfx]:
        bad.append("no %s value is not 0" % fam)
detail = ("radix rules %d, scraped pools %d, compared %d (equal %d), not compared %d; values not 0 %d, "
          "names %d (decisions %d, learn %d, causes %d); mark %s"
          % (len(ports), len(got), len(compared), eq, len(got) - len(compared), sum(nzv.values()),
             sum(len(x) for x in nzn.values()), len(nzn[""]), len(nzn["learn."]), len(nzn["scan."]), mark))
print(("FAIL " + detail + "; " + "; ".join(bad[:8])) if bad else ("PASS " + detail))
EOF
}

r=$(metrics_leg)
leg METRICS "${r%% *}" "${r#* }"
