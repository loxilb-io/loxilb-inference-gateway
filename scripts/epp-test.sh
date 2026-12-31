#!/usr/bin/env bash
#
# The Endpoint Picker (EPP) test lanes, the same commands locally and in CI
# (.github/workflows/epp-sanity.yml), so a green run on a laptop means a
# green run on the runner.
#
#   unit      pkg/epp (the ext_proc client and its fake EPP) and the two
#             pure-Go commands. No root, no cgo, a few seconds.
#   datapath  the in-process data plane: the loxinet harness loads eBPF and
#             runs the real sockproxy workers, and the EPP tests drive HTTP
#             through a VIP to a fake EPP and fake backends. Needs root, jq
#             and a built loxilb-ebpf tree (make). The remote-backend test also
#             needs ip, tc and the netem qdisc; it skips without them.
#   listener  the same in-process data plane: what a full-proxy listener and
#             its client connections do when its last rule is deleted. Needs
#             what the datapath lane needs.
#   all       all three (the default).
#
# Usage: scripts/epp-test.sh [unit|datapath|listener|all]
#        sudo -E env "PATH=$PATH" scripts/epp-test.sh datapath
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 2
LANE="${1:-all}"
LOG="${EPP_TEST_LOG:-/tmp/epp-test-$$.log}"
FAILED=0

fail() { printf '  FAIL  %s\n' "$1"; FAILED=1; }
pass() { printf '  ok    %s\n' "$1"; }
run()  { # <label> <command...>: the command's output is kept on failure
  local label="$1"; shift
  if "$@" >"$LOG" 2>&1; then pass "$label"; else fail "$label"; tail -40 "$LOG"; fi
}

# Under sudo, reuse the invoking user's build cache (root's is empty and the
# datapath packages take minutes to compile) unless the caller set one.
if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ -z "${GOCACHE:-}" ]; then
  sudo_home="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  export GOCACHE="$sudo_home/.cache/go-build"
  export GOMODCACHE="${GOMODCACHE:-$sudo_home/go/pkg/mod}"
fi

unit_lane() {
  echo "==== epp unit (no root, no cgo) ===="
  run "go vet pkg/epp, cmd/epp-fake, cmd/epp-probe" \
    env CGO_ENABLED=0 go vet ./pkg/epp/... ./cmd/epp-fake ./cmd/epp-probe
  run "go test -race pkg/epp" \
    go test -race -count=1 ./pkg/epp/...
  run "cmd/epp-fake builds without cgo" \
    env CGO_ENABLED=0 go build -o /dev/null ./cmd/epp-fake
  run "cmd/epp-probe builds without cgo" \
    env CGO_ENABLED=0 go build -o /dev/null ./cmd/epp-probe
}

# What a lane on the in-process data plane needs. Sets CGO_LDFLAGS and bust.
datapath_ready() {
  if [ "$(id -u)" != 0 ]; then
    fail "the $1 lane needs root (sudo -E env \"PATH=\$PATH\" $0 $1)"
    return 1
  fi
  local lib="$ROOT/loxilb-ebpf/kernel/libloxilbdp.a"
  if [ ! -f "$lib" ]; then
    fail "loxilb-ebpf is not built ($lib missing): run make first"
    return 1
  fi
  if ! command -v jq >/dev/null; then
    fail "the $1 lane needs jq to read the go test -json results"
    return 1
  fi
  # Link against the submodule's libbpf, never a stale system one (R10), and
  # relink when the C library changed: Go's build cache does not see it.
  export CGO_LDFLAGS="-L$ROOT/loxilb-ebpf/libbpf/src/build/usr/lib64 ${CGO_LDFLAGS:-}"
  bust="$(stat -c %Y "$lib")"
}

datapath_lane() {
  echo "==== epp datapath (root, in-process eBPF + sockproxy) ===="
  datapath_ready datapath || return
  # The C side of the EPP stage: rule words reach the proxy pool.
  run "C unit test_epp" make -C loxilb-ebpf/common test_epp

  # The body-policy cases must run, including the one-worker refusal test.
  # Do not inherit a developer's body limit for the default arm. Each arm is
  # a fresh process, since the effective limit is cached at startup.
  local required=(
    TestEppPdBodyPolicy TestEppPdBodyPolicyHonorsExplicitPick
    TestEppPdBodylessDecodeOrder TestEppPdBodylessDoesNotHoldRoleCapacity
    TestEppPdLargeUploadCurl TestEppPdPipelinedBodyBound
    TestEppPdNonPdPipeline TestEppPdNonPdPipelineCredentials
    TestEppPdRefusalWorkerLatency
  )
  datapath_case() {
    local label=$1 pattern=$2; shift 2
    local output="${LOG%.log}.${label}.log" events="${LOG%.log}.${label}.json"
    local rc=0 passes skips passed skipped unexpected test
    # TestMain initializes the real harness; merely compiling EPP tests does
    # not prove that the datapath cases ran. The verdicts below come from go
    # test's JSON events, not from the text log: the harness logs to the
    # same stdout as the tests, and a log line written around a "--- PASS"
    # line once hid a test that had passed. $output is the readable log,
    # rebuilt from the same events.
    "$@" go test -json -count=1 -ldflags="-X=main.eppbust=$bust" \
      -run "$pattern" ./pkg/loxinet/ >"$events" 2>"$output.stderr" || rc=$?
    { jq -Rj 'fromjson? | .Output // empty' "$events"; cat "$output.stderr"; } >"$output"
    rm -f "$output.stderr"
    if [ "$rc" = 0 ]; then
      pass "EPP datapath $label"
    else
      fail "EPP datapath $label (full log: $output)"
      tail -60 "$output"
      return 1
    fi
    # Test names, subtests included ("TestX/case"), one per line.
    passes="$(jq -Rr 'fromjson? | select(.Action == "pass" and .Test) | .Test' "$events")"
    skips="$(jq -Rr 'fromjson? | select(.Action == "skip" and .Test) | .Test' "$events" |
      grep '^TestEpp')"
    passed="$(grep -c '^TestEpp[^/]*$' <<<"$passes")"
    skipped="$(grep -c . <<<"$skips")"
    printf '        %s EPP tests passed, %s skipped; log: %s\n' "$passed" "$skipped" "$output"
    if [ "$passed" -lt 8 ]; then
      fail "only $passed EPP tests ran in $label: harness did not start"
      return 1
    fi
    # Only this optional netns test may skip; a skipped body/latency test is
    # a failure even if many unrelated EPP tests passed.
    unexpected="$(grep -vFx TestEppRemoteBackendConnectsOncePerRequest <<<"$skips")"
    if [ -n "$unexpected" ]; then
      fail "required datapath test skipped in $label"
      printf '%s\n' "$unexpected"
      return 1
    fi
    for test in "${required[@]}"; do
      if ! grep -Fxq -- "$test" <<<"$passes"; then
        fail "$test did not pass in $label"
        return 1
      fi
    done
    return 0
  }
  [ "$FAILED" = 0 ] || return
  if ! datapath_case default 'TestMain|TestEpp' \
       env -u LLB_PD_MAX_BODY_BYTES LLB_PROXY_WORKERS=1; then return; fi
  datapath_case 32768 'TestMain|TestEppPd' \
    env LLB_PD_MAX_BODY_BYTES=32768 LLB_PROXY_WORKERS=1

}

listener_lane() {
  echo "==== full-proxy listener (root, in-process eBPF + sockproxy) ===="
  datapath_ready listener || return
  local names='Test(Held|KeptListener|Listener(Closed|Recreated|Reopen))'
  local output="${LOG%.log}.listener.log" events="${LOG%.log}.listener.json"
  local rc=0 wanted passes missing
  # The default number of proxy workers, as the gateway runs. make gotest has
  # the tags and flags the library was built with; go test alone has not, and
  # a rule that terminates TLS then reads as unsupported.
  env -u LLB_PROXY_WORKERS make -s gotest PKGS=./pkg/loxinet/ \
    GOTEST_ARGS="-json -count=1 -ldflags=-X=main.eppbust=$bust -run 'TestMain|^$names'" \
    >"$events" 2>"$output.stderr" || rc=$?
  { jq -Rj 'fromjson? | .Output // empty' "$events"; cat "$output.stderr"; } >"$output"
  rm -f "$output.stderr"
  if [ "$rc" != 0 ]; then
    fail "listener tests (full log: $output)"
    tail -60 "$output"
    return
  fi
  # go test is also green when tests were skipped because the harness did not
  # start: every test the source has under these names must have passed.
  wanted="$(sed -nE "s/^func ($names[A-Za-z0-9_]*)\(.*/\1/p" pkg/loxinet/*_test.go | sort)"
  passes="$(jq -Rr 'fromjson? | select(.Action == "pass" and .Test) | .Test' "$events" | sort)"
  missing="$(comm -23 <(printf '%s\n' "$wanted") <(printf '%s\n' "$passes"))"
  if [ -z "$wanted" ] || [ -n "$missing" ]; then
    fail "listener tests that did not pass (full log: $output)"
    printf '%s\n' "$missing"
    return
  fi
  pass "listener tests: $(grep -c . <<<"$wanted") passed; log: $output"
}

case "$LANE" in
  unit) unit_lane ;;
  datapath) datapath_lane ;;
  listener) listener_lane ;;
  all) unit_lane; datapath_lane; listener_lane ;;
  *) echo "usage: $0 [unit|datapath|listener|all]" >&2; exit 2 ;;
esac

if [ "$FAILED" = 0 ]; then rm -f "$LOG"; fi
if [ "$FAILED" != 0 ]; then echo "==== epp-test: FAILED ===="; exit 1; fi
echo "==== epp-test: ok ===="
