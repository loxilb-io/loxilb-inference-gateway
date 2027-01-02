# radix-h1 — non-P/D prefix routing on HTTP/1.1

Scenario for the per-pool radix prefix routing of non-disaggregated pools on
the HTTP/1.1 path, declared per rule through the rule API
(`prefix_affinity_mode`, `prefix_affinity_match_pct`,
`prefix_affinity_balance_abs`), against three mock OpenAI-style backends.
It runs on the ordinary gateway image.

## Topology

| Container | Role | Address |
|---|---|---|
| `rx4-llb1` | gateway (privileged, 3 CPUs, 8 GB) | `10.10.10.254` (VIP), `31.31.3{1,2,3}.254` |
| `rx4-h1` | client (`client.py`) | `10.10.10.1` |
| `rx4-ep1..3` | mock backends (`mock_backend.py`, port 8000) | `31.31.3{1,2,3}.1` |

All containers: `--network none --cgroupns private --restart no`; the client
and mocks with `--cap-drop ALL`, 0.5 CPU and 512 MB. Links are veth pairs
created between the container namespaces with `nsenter` (nothing under
`/var/run/netns`). The scenario folder is mounted read-only; each container
writes only to its own run folder.

Rules (VIP `10.10.10.254`, fullproxy, `sse_mode`, `fc_mode: observe`, three
endpoints): `:3001` round robin, `:3002` CHWBL, `:3003` round robin with a
session header, `:3004` round robin with the circuit breaker, `:3005`
persistence (`sel` 3, client-IP stickiness), `:3006` CHWBL with the breaker
and admission `enforce` at one request per endpoint.

## Running

    RX_IMG_GW=<gateway image> RX_IMG_MOCK=<image with python3> \
    RX_RUN_DIR=<writable folder> ./run.sh

`run.sh` runs `config.sh` (host snapshot, client and mocks), `validation.sh`
(two gateway arms: rules without prefix affinity, then rules that declare
`prefix_affinity_mode: radix`; then a gateway of its own at info level for E9) and always `rmconfig.sh` (removal and
a host comparison); it exits non-zero when any leg fails. `mock.Dockerfile`
builds the image for the mocks and the client (CI: job `ai-radix-h1` in
`.github/workflows/ai-gateway-sanity.yml`). Results: `$RX_RUN_DIR/evidence/legs.txt`, one line per
leg (`LEG <id> PASS|FAIL|INFO <detail>`).

The gateway image comes from `RX_IMG_GW` only, so the same scenario, TOGGLE-rr
included, runs on a sanitizer build of the gateway (ASan/UBSan or TSan) by
pointing `RX_IMG_GW` at that image; TOGGLE-rr then also fails on any
sanitizer report the gateway prints while it runs. CI runs the ordinary image.

`hostcheck.sh` compares `sysctl -a`, `lsmod` and `bpftool prog / cgroup tree
/ net` with the snapshot taken before the first container, and checks after
the gateway starts that it loaded no host-wide program type and attached
cgroup programs only inside its own container. Two kinds of new cgroup
program elsewhere are accepted: the container runtime's cgroup_device filter
on the scenario's other containers, and the filters systemd attaches to its
own units (a cgroup_device or cgroup_skb program on a .service, .scope or
.socket unit under system.slice or user.slice, not a docker-*.scope, loaded
by systemd and named sd_* where bpftool reports either), counted per unit in
the "systemd unit filters accepted" notes line. Any other difference stops
the run. The comparison is `hostcheck.py`; `test_hostcheck.py` runs it on
snapshots recorded in `testdata/hostcheck` (a step of both radix jobs, before
the scenario).

## Legs

| Leg | Checks |
|---|---|
| E1a | the radix arm answers every request like the off arm (status, endpoint, SSE) |
| E1b | every rule that declares radix logs its pool on (one line per rule); none in the off arm |
| M1 | client-side latency p50/p99, off and on (report only) |
| KA | endpoints seen per kept-alive connection (report) |
| E2 | turn 2 of a conversation goes to turn 1's endpoint (round robin alone: never) |
| E2-KA | on one kept-alive connection, turns of two conversations learned on different endpoints each go to their own endpoint (keep-alive rule) |
| GUARD-FALLBACK | balance guard: four requests of a prefix held on its endpoint X (in flight 0..3, each a HIT); the fifth sees 4 - 0 > 3 and counts `balance` |
| GUARD-RULES-APART | four requests held on Y; a prefix learned on idle X is a HIT on X (radix pick - least loaded = 0); the previous rule (max - min) fell back |
| GUARD-QUIESCE | after both guard legs the pool's admission in-flight is 0 and no underflow line appeared |
| KA-session | a session-header pool on a kept-alive connection behaves as before (leg kept) |
| E3-session | a session header keeps its endpoint and counts as a pin |
| E4 | short body and miss counted under their own names |
| E5 | 500 not learned; 100 Continue then 200 learned; SSE learned |
| E6 | CHWBL pool, keep-alive, client and backend close: no load-unit underflow |
| E6-move | CHWBL pool: a radix HIT on another endpoint than the CHWBL pick moves the bounded-load unit (fresh, kept-alive client close, backend close) and an admission move after a HIT; no underflow line, in-flight back to 0 |
| PIPE | HTTP/1.1 pipelining: a request sent while an earlier answer is owed waits for it and then uses radix like any other: no `pipelined`, both requests learn, and their next turns hit |
| E3-cb/E7 | conversations learned on an endpoint; it goes down and its breaker opens (purge); after it returns, their next turns miss (no hit from old entries) and a new conversation learns on it again |
| STICKY | radix declared on a persistence rule (`sel` 3) is refused and the rule is unchanged; the pool keeps its pick and has no radix state |
| E8 | chunked and above-768 KiB bodies answered, bypass counted |
| TOKENS | a body above 8,192 JSON tokens is routed by radix |
| METRICS | after the traffic legs above, before the rule-API legs (no pool re-created yet): one request to each radix rule, one metrics period, then one scrape: the three `loxilb_ai_prefix_affinity_*` families equal the last `[RADIX_STATS]` line of each pool written after that request, per reason, outcome and cause (a name the line does not carry is 0); the scraped services are the radix rules; 38 series per pool; the causes sum to `scan_skip`; each family carries a value that is not 0 |
| ITEMA-* | a rule that runs without `sse_mode` gets `sse_mode`, a declared `fc_mode` and radix by replace (one request, or `sse_mode` first and radix in a second); a learned prefix then hits. CHWBL and round-robin pools |
| D1-SSE-h1, D1-SSE-h2 | INFO: a CHWBL rule without `sse_mode` gets it by replace (the pool is re-created) while an SSE answer is held open; records what that client receives and that the next request is served |
| XITION-* | off to radix, threshold 100, balance 1, radix to off, each by replace while an SSE answer is held open (the mocks delay it 5 s): the held answer completes and the new value is in force for the next request; the pool is refreshed in place. Round-robin and CHWBL pools. `XITION-<kind>-off-route`: while the rule is off, later turns of the conversation learned before are placed by the rule's own selection (round robin walks the three endpoints; CHWBL keeps the endpoint of the system prompt) and the learn counters, printed again once radix is declared again, are those of the last line before the off |
| E13 | a radix rule emptied answers 503; refilled, nothing learned before routes a request (a miss, not a hit) |
| TOGGLE-rr | round-robin pool: 4 clients send 40 non-streamed conversation requests each (answers delayed 150 ms) while 10 replaces 0.5 s apart turn radix on and off; every request answered 200, the gateway process is the same before and after, the pool's `[RADIX]` lines show the 10 transitions in order (on, off, ...), and no `AddressSanitizer`, `ThreadSanitizer` or `runtime error:` line appeared in the gateway log during the leg |
| CONFIG-values | create, replace and GET agree: default on omission at create, kept on omission at replace, explicit 0 resets |
| CONFIG-null | null refused for each field (400, `<field> must not be null`), the rule unchanged |
| CONFIG-refuse | every combination outside the allowed set refused on create (nothing created) and on replace (the rule unchanged), with its text |
| CONFIG-patch | PATCH: null refused; radix on an L4 rule refused; a fullproxy rule is not patchable |
| CONFIG-readback | a rule that never names the fields and the same rule set to `off` read back alike, and as `config-golden/` (recorded before the API had the fields) |
| CONFIG-restore | a radix rule deleted and restored from its snapshot reads back the same |
| FWD-RADIX | a rule that declares radix and `forwarded_for` (`:3061`, round robin); every request carries the client's own `X-Forwarded-For`, `-Proto` and `-Host`: (a) as E2 and E2-KA on new connections and on one kept connection (hit, `learn.ok`, `ka_moved` of that pool); (b) each of the 12 requests reaches its backend with exactly one `X-Forwarded-For` (the client's address), `X-Forwarded-Proto` (`http`) and `X-Forwarded-Host` (the request's `Host`), none of the client's values (the mock records those three fields for `fwd-` requests only) |
| E9 | a gateway at info level: a marker string in a request is absent from every gateway log |

Counters come from the gateway's `[RADIX_STATS]` log line (debug level,
names and counts only), per pool where a leg owns its rule. The rule-API legs
are in `legs_s6.sh` (shared with radix-h2) and `legs_config.sh`; METRICS is
in `legs_metrics.sh` (shared with radix-h2); FWD-RADIX in `legs_fwd.sh`.
