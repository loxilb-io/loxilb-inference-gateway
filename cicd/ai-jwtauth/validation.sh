#!/bin/bash
# ai-jwtauth validation.
#
# Every refusal below is paired with a control that differs in exactly ONE
# variable — the profile, the user, or the credential — so a 401 cannot be
# passed off as "something in the path was unhappy". The scenario reads no
# gateway log to reach its verdicts: the controlled variable carries the
# proof, and logs are dumped only to explain a failure.
#
# Do not soften an assertion to make a run pass. Two legs in particular are
# born red on purpose:
#   E2 (segmented send) is RED on a build whose bearer capture keeps only
#      one parser fragment of the Authorization value;
#   C4 (failed key, valid JWT) is RED on any build that falls back to the
#      JWT arm after an API key was rejected.
cd "$(dirname "$0")"
source ../common.sh
echo SCENARIO-ai-jwtauth

PASS=0
FAIL=0
VIP=10.10.10.254

if [ ! -f .state ]; then
  echo "  FATAL: .state missing — run ./config.sh first"
  echo "SCENARIO-ai-jwtauth [FAILED]"
  exit 1
fi
# shellcheck disable=SC1091
source .state

# Both helpers refuse an empty haystack. A request that never completed
# proves nothing either way, and for chk_not_has "absent from nothing" would
# otherwise be trivially true — a timeout would quietly turn every negative
# assertion green. The needle is matched literally: quoted inside [[ ]] it is
# a string, not a glob, so a needle containing * ? or [ cannot silently match
# something it does not equal.
# Every assertion name begins with its case ID. Recording them as they run
# is what lets the summary compare what executed against what was declared:
# a block that is deleted, renamed, or skipped by an early `continue` would
# otherwise just quietly stop being tested, and the suite would still say OK.
SEEN_CASES=""
note_case() {
  local id="${1%% *}"
  case "$id" in
    [A-Z][0-9]|[A-Z][0-9][0-9]) ;;
    # The QoS ladder's IDs are three-part and would not match the letter+digit
    # shapes above. A label this function declines is not an error anywhere —
    # it is simply never recorded, so Z1/Z2 cannot notice the case being
    # deleted, and the block would be exactly as unprotected as if it carried
    # no label at all.
    QOS-[A-Z][A-Z][A-Z]-[0-9][0-9][0-9]) ;;
    # ...and the fault-injection block's QOS-ID-nnn is two letters, not
    # three. Spelled out rather than loosened to a glob: this function
    # DECLINES silently, so a shape it does not list is a case Z1 can never
    # report missing, and a glob wide enough to catch it would also catch
    # a typo it should be reporting.
    QOS-[A-Z][A-Z]-[0-9][0-9][0-9]) ;;
    # ...and the HTTP/2 lifecycle block's IDs are a two-part prefix with a
    # digit inside it. Spelled out for the same reason as the two above: a
    # shape this function does not list is a case Z1 can never report
    # missing, so the block would run unprotected.
    H2-LIFE-[0-9][0-9][0-9]) ;;
    # ...and the HTTP/2 bounded-load block, same shape, its own prefix.
    H2-LOAD-[0-9][0-9][0-9]) ;;
    *) return ;;
  esac
  case " $SEEN_CASES " in
    *" $id "*) ;;
    *) SEEN_CASES="$SEEN_CASES $id" ;;
  esac
}

chk_has() { # chk_has <name> <needle> <haystack>
  note_case "$1"
  if [ -z "$3" ]; then
    echo "  [FAIL] $1 — empty response; the request never completed"; FAIL=$((FAIL + 1)); return
  fi
  if [[ "$3" == *"$2"* ]]; then
    echo "  [PASS] $1"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 — did not find '$2' in: $(echo "$3" | tr '\n' ' ' | head -c 300)"; FAIL=$((FAIL + 1))
  fi
}
chk_not_has() { # chk_not_has <name> <forbidden> <haystack>
  note_case "$1"
  if [ -z "$3" ]; then
    echo "  [FAIL] $1 — empty response; the request never completed"; FAIL=$((FAIL + 1)); return
  fi
  if [[ "$3" != *"$2"* ]]; then
    echo "  [PASS] $1"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 — found forbidden '$2' in: $(echo "$3" | tr '\n' ' ' | head -c 300)"; FAIL=$((FAIL + 1))
  fi
}
status_of() { echo "$1" | head -1; }

# http_code_of pulls the code curl reported, so a status can be compared for
# equality instead of by searching the whole response for a three-digit
# string that could as easily come from a body or a header.
http_code_of() { # http_code_of <response-with--w-http_code>
  local c="${1##*http_code=}"
  c="${c%%[!0-9]*}"
  echo "$c"
}
chk_code() { # chk_code <name> <expected> <response-with--w-http_code>
  note_case "$1"
  local got; got=$(http_code_of "$3")
  # 000 is curl's "no response at all". Asserting equality already excludes
  # it, but it earns its own message: it means the request never completed,
  # which is a different failure from the wrong status.
  if [ -z "$got" ] || [ "$got" = "000" ]; then
    echo "  [FAIL] $1 — no HTTP status (curl reported '${got:-none}'); the request never completed"
    FAIL=$((FAIL + 1)); return
  fi
  if [ "$got" = "$2" ]; then
    echo "  [PASS] $1 (HTTP $got)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 — HTTP $got, want $2"; FAIL=$((FAIL + 1))
  fi
}

# chk_aborted <name> <response> -- the ONE place a curl 000 is the expected
# answer: a case that cuts its own client off mid-request to strand a
# reservation. chk_code refuses 000 outright, and rightly -- everywhere else
# it means the measurement was lost. Here it is the measurement, so it gets a
# named oracle of its own rather than a hole in chk_code's guard: a request
# that completed is a request that was never aborted, and the case that rests
# on the abort would be measuring an ordinary served response.
chk_aborted() {
  note_case "$1"
  local got; got=$(http_code_of "$2")
  if [ "$got" = "000" ]; then
    echo "  [PASS] $1 (curl reported no completion, as the case requires)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 — the request COMPLETED with HTTP ${got:-none}; nothing was aborted,"
    echo "         so whatever this case concludes about a stranded claim is untested"
    FAIL=$((FAIL + 1))
  fi
}

# gw_log_count <needle> -- occurrences of a literal string in the gateway's
# own log. Used by exactly one case, and deliberately: the fine-grained JWT
# refusal reason is LOG-ONLY by design (pkg/jwtauth/verdict.go states it --
# the client-facing 401 collapses to invalid_token so the gate is not an
# oracle, and loxilb_ai_jwt_validation_total labels the COARSE code, with
# promoting the reasons to the metric named there as an open decision that
# has to land with the dashboards). So the log is the only place an operator
# can tell "the IdP is minting identities we cannot represent" from "clients
# are sending bad tokens", and it is what this case must read.
#
# -F, not a plain -c: grep counts a bracketed pattern as a character class,
# and this file has been bitten by that before.
gw_log_count() {
  # No `|| echo 0`. grep -c PRINTS the count and then exits 1 when that count
  # is zero, so the fallback fires on top of the number grep already emitted
  # and the helper returns the two-line string "0\n0". Every caller that
  # compares it numerically -- `[ "$a" -gt "$b" ]` -- then dies on "integer
  # expression expected" and the branch silently takes its else. This was
  # latent for as long as the helper has existed: its only caller happened to
  # be a needle that is always present, so the zero case was never taken.
  local n
  n=$(docker exec llb1 sh -c "cat /var/log/loxilb*.log 2>/dev/null" 2>/dev/null |
        grep -cF "$1")
  case "$n" in
    ''|*[!0-9]*) echo 0 ;;
    *) echo "$n" ;;
  esac
}

# ---------------------------------------------------------------------------
# Independent backend receipt oracle.
#
# "The backend was not reached" is the core claim of every denial here, and a
# denial's client response cannot support it: the backend's label is absent
# whether the gateway refused the request or forwarded it and threw the answer
# away. Each request carries a unique nonce; the backends count it and are
# asked for the total from INSIDE their own namespaces, never through the
# gateway, so the number cannot be manufactured by the path under test.
# ---------------------------------------------------------------------------
# The nonce is passed through a FILE, not a variable. Every request here is
# made inside a command substitution, which is a subshell: a variable set by
# req() dies with it and the parent would read back an empty nonce. An empty
# nonce is not harmless — the backend has no receipts for it, so it reads 0,
# and every "the backend saw nothing" assertion would pass on any build,
# including one that forwarded the request. This was a real bug in this
# harness, caught only because the admitted cases assert a delta of 1.
NONCE_FILE=.nonce
new_nonce() {
  local n
  n=$(( $(cat "$NONCE_FILE" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "$NONCE_FILE"
  LAST_NONCE="n$$-$n"
  echo "$LAST_NONCE" > "$NONCE_FILE.last"
}
# Reading CONSUMES the nonce. A receipt assertion that is not preceded by a
# fresh request would otherwise score the PREVIOUS request's count, which is
# how a direct curl call that bypasses req() silently inherits an unrelated
# oracle — it reported an admitted request's receipt against a denial and
# looked exactly like a backend leak.
last_nonce() {
  local n
  n=$(cat "$NONCE_FILE.last" 2>/dev/null)
  rm -f "$NONCE_FILE.last"
  echo "$n"
}
rm -f "$NONCE_FILE" "$NONCE_FILE.last"

# receipts <nonce> -> total across BOTH pools, or "unreadable"
receipts() {
  local n=$1 a b
  a=$($hexec l3ep1 curl -s --max-time 5 "http://127.0.0.1:8080/__receipts/$n" 2>/dev/null)
  b=$($hexec l3ep2 curl -s --max-time 5 "http://127.0.0.1:8080/__receipts/$n" 2>/dev/null)
  case "$a" in ''|*[!0-9]*) echo "unreadable"; return ;; esac
  case "$b" in ''|*[!0-9]*) echo "unreadable"; return ;; esac
  echo $((a + b))
}
chk_receipt() { # chk_receipt <name> <expected-count> [nonce]
  note_case "$1"
  local n="${3:-$(last_nonce)}" got
  # Without this the assertion silently degrades: an unknown nonce has no
  # receipts, so it reads 0 and every denial "passes" whatever the gateway
  # did with the request.
  if [ -z "$n" ]; then
    echo "  [FAIL] $1 — no nonce recorded for the last request; the receipt oracle is not wired"
    FAIL=$((FAIL + 1)); return
  fi
  got=$(receipts "$n")
  # A counter that cannot be read is not a counter that read zero. Reporting
  # "no receipts" here would turn a broken oracle into a passing denial.
  if [ "$got" = "unreadable" ]; then
    echo "  [FAIL] $1 — backend receipt counter unreadable; that is not proof of $2"
    FAIL=$((FAIL + 1)); return
  fi
  if [ "$got" = "$2" ]; then
    echo "  [PASS] $1 (backend receipts=$got)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 — backend receipts=$got, want $2"; FAIL=$((FAIL + 1))
  fi
}

# metric_value <family> -> the summed value of every series in the family,
# or "unreadable". Summed rather than pinned to one label set so a family
# that gains a label does not silently start reading zero.
metric_value() {
  local out
  out=$($hexec l3h1 curl -s --max-time 8 "http://$VIP:11111/netlox/v1/metrics" 2>/dev/null |
    awk -v fam="$1" '$0 ~ "^" fam "([{ ]|$)" { v=$NF; if (v+0==v) { s+=v; n++ } } END { if (n>0) printf "%d", s; else print "unreadable" }')
  case "$out" in
    ''|*[!0-9]*) echo "unreadable" ;;
    *) echo "$out" ;;
  esac
}

body_llama='{"model":"llama-70b","messages":[{"role":"user","content":"hi"}]}'
body_mistral='{"model":"mistral-7b","messages":[{"role":"user","content":"hi"}]}'

# req <port> <body> <extra curl args...>
# Mints the nonce for this request, so every call site gets an independent
# receipt oracle without having to remember to ask for one.
req() {
  local port=$1 body=$2; shift 2
  new_nonce
  # -w rides every data-plane request so a status can be asserted for
  # EQUALITY (chk_code) instead of searched for as a substring: curl's own
  # report cannot be satisfied by a three-digit string in a body or header,
  # and 000 keeps meaning "never completed" instead of matching nothing.
  $hexec l3h1 curl -s -i --max-time 10 -X POST \
    -H "Content-Type: application/json" \
    -H "X-Test-Nonce: $LAST_NONCE" \
    "$@" \
    -d "$body" \
    -w '\nhttp_code=%{http_code}' \
    "http://$VIP:$port/v1/chat/completions"
}
# bearer_req <port> <body> <token> <extra curl args...>
bearer_req() {
  local port=$1 body=$2 tok=$3; shift 3
  req "$port" "$body" -H "Authorization: Bearer $tok" "$@"
}

echo ""
echo "== A: the bearer arm on a JWT-enforcing service (port 2040, profile kc) =="

echo ""
echo "A1: valid token, model the token's roles allow → admitted"
r=$(bearer_req 2040 "$body_llama" "$TOK_ALICE")
chk_code    "A1 200 status" 200 "$r"
chk_has     "A1 llama pool answers" "server-llama" "$r"
chk_receipt "A1 backend received exactly one" 1

echo ""
echo "A2: no Authorization header at all → 401 missing_token"
r=$(req 2040 "$body_llama")
chk_code    "A2 401 status" 401 "$r"
chk_has     "A2 missing_token code"  "missing_token" "$r"
chk_receipt "A2 backend received nothing" 0

echo ""
echo "A3: same token with a corrupted signature → 401 invalid_token"
echo "    (header and payload are byte-identical to A1's token)"
r=$(bearer_req 2040 "$body_llama" "$TOK_BADSIG")
chk_code    "A3 401 status" 401 "$r"
chk_has     "A3 invalid_token code"  "invalid_token" "$r"
chk_receipt "A3 backend received nothing" 0

echo ""
echo "A4: expired token → 401 token_expired"
echo "    (minted from the short-lifespan client, then waited past exp+leeway)"
# Keycloak is minted from the HOST: the docker bridge it sits on is not
# reachable from inside the client namespace, which only sees the VIP subnet.
KC_TOK_URL="$KC_ISSUER/protocol/openid-connect/token"
TOK_SHORT=$(curl -s --max-time 10 -X POST \
  -d "client_id=$KC_CLIENT_SHORT" -d "username=alice" -d "password=alicepw" \
  -d "grant_type=password" "$KC_TOK_URL" |
  python3 -c "import sys,json; print(json.load(sys.stdin).get('access_token',''))" 2>/dev/null)
if [ -z "$TOK_SHORT" ]; then
  echo "  [FAIL] A4 could not mint a short-lifespan token"; FAIL=$((FAIL + 1))
else
  # Derive the wait from the token instead of assuming the configured
  # lifespan was honoured: a silently longer-lived token would turn this
  # leg into a test of a still-valid token quietly passing for the wrong
  # reason. Profile leeway is 2s; add 2s of margin.
  A4_WAIT=$(printf '%s' "$TOK_SHORT" | python3 -c "
import base64, json, sys, time
payload = sys.stdin.read().strip().split('.')[1]
payload += '=' * (-len(payload) % 4)
claims = json.loads(base64.urlsafe_b64decode(payload))
print(int(claims['exp'] - time.time()) + 4)
" 2>/dev/null)
  case "$A4_WAIT" in
    ''|*[!0-9-]*) A4_WAIT=-1 ;;
  esac
  if [ "$A4_WAIT" -gt 90 ]; then
    echo "  [FAIL] A4 short-lifespan client issued a token valid for ~${A4_WAIT}s —"
    echo "         the realm's access.token.lifespan override did not take effect,"
    echo "         so this leg cannot prove expiry within a sane runtime."
    FAIL=$((FAIL + 1))
  elif [ "$A4_WAIT" -lt 0 ]; then
    echo "  [FAIL] A4 could not read exp from the short-lifespan token"; FAIL=$((FAIL + 1))
  else
    [ "$A4_WAIT" -gt 0 ] && sleep "$A4_WAIT"
    r=$(bearer_req 2040 "$body_llama" "$TOK_SHORT")
    chk_code    "A4 401 status" 401 "$r"
    chk_has     "A4 token_expired code"  "token_expired" "$r"
    chk_receipt "A4 backend received nothing" 0
  fi
fi

echo ""
echo "A5: valid token with NO tenant claim → 401 (unattributable cannot be metered)"
echo "    (same profile and port as A1; only the user differs)"
r=$(bearer_req 2040 "$body_llama" "$TOK_CAROL")
chk_code    "A5 401 status" 401 "$r"
chk_has     "A5 invalid_token code"  "invalid_token" "$r"
chk_receipt "A5 backend received nothing" 0

echo ""
echo "A6: valid token, model its roles do NOT cover → 403, not 401, not a steer"
r=$(bearer_req 2040 "$body_mistral" "$TOK_ALICE")
chk_code    "A6 403 status" 403 "$r"
chk_has     "A6 model_not_allowed"     "model_not_allowed"  "$r"
chk_receipt "A6 backend received nothing" 0

echo ""
echo "A7: a different user's token DOES reach its own model → A6 is authorization,"
echo "    not an unreachable pool"
r=$(bearer_req 2040 "$body_mistral" "$TOK_BOB")
chk_code    "A7 200 status" 200 "$r"
chk_has "A7 mistral pool answers" "server-mistral" "$r"
chk_receipt "A7 backend received exactly one" 1

echo ""
echo "A8: non-Bearer Authorization scheme → reads as no bearer credential"
r=$(req 2040 "$body_llama" -H "Authorization: Basic YWxpY2U6cHc=")
chk_code    "A8 401 status" 401 "$r"
chk_has     "A8 missing_token code"  "missing_token" "$r"
chk_receipt "A8 backend received nothing" 0

echo ""
echo "== B: the profile decides — issuer and audience (2042/2043 vs 2040) =="

echo ""
echo "B1: profile demanding an audience the token does not carry → 401"
r=$(bearer_req 2042 "$body_llama" "$TOK_ALICE")
chk_code    "B1 401 status" 401 "$r"
chk_has     "B1 invalid_token code"  "invalid_token" "$r"
chk_receipt "B1 backend received nothing" 0

echo ""
echo "B2: profile naming a different issuer, same keys → 401"
r=$(bearer_req 2043 "$body_llama" "$TOK_ALICE")
chk_code    "B2 401 status" 401 "$r"
chk_has     "B2 invalid_token code"  "invalid_token" "$r"
chk_receipt "B2 backend received nothing" 0

echo ""
echo "B3: control — THAT SAME token is admitted on the correctly configured"
echo "    profile, so B1/B2 are the profile's doing and not a stale token"
r=$(bearer_req 2040 "$body_llama" "$TOK_ALICE")
chk_code    "B3 200 status" 200 "$r"
chk_has "B3 llama pool answers" "server-llama" "$r"
chk_receipt "B3 backend received exactly one" 1

echo ""
echo "== C: apikey-or-jwt precedence (port 2041) =="
echo "   the API key allows llama-70b only; bob's token allows mistral-7b only"

echo ""
echo "C1: API key alone, model it allows → admitted"
r=$(req 2041 "$body_llama" -H "X-Api-Key: $RAW_KEY")
chk_code    "C1 200 status" 200 "$r"
chk_has "C1 llama pool answers" "server-llama" "$r"
chk_receipt "C1 backend received exactly one" 1

echo ""
echo "C2: bearer alone, model it allows → admitted"
r=$(bearer_req 2041 "$body_mistral" "$TOK_BOB")
chk_code    "C2 200 status" 200 "$r"
chk_has "C2 mistral pool answers" "server-mistral" "$r"
chk_receipt "C2 backend received exactly one" 1

echo ""
echo "C3: BOTH present, model only the token allows → the key decides, alone"
echo "    → 403 from the key's allow-list; an identity merge would admit this"
r=$(req 2041 "$body_mistral" -H "X-Api-Key: $RAW_KEY" -H "Authorization: Bearer $TOK_BOB")
chk_code    "C3 403 status" 403 "$r"
chk_has     "C3 model_not_allowed"         "model_not_allowed" "$r"
chk_receipt "C3 backend received nothing" 0

echo ""
echo "C4: REJECTED key + valid token for the same model → 401, NO fallback"
echo "    (fallback would let a caller probe one credential per request"
echo "     behind a single 401 — this leg is red on any build that does it)"
r=$(req 2041 "$body_llama" -H "X-Api-Key: not-a-real-key" -H "Authorization: Bearer $TOK_ALICE")
chk_code    "C4 401 status" 401 "$r"
chk_has     "C4 API-key arm named the deny" "invalid_api_key" "$r"
chk_receipt "C4 backend received nothing" 0

echo ""
echo "C5: control — that same token alone IS admitted here, so C4's refusal"
echo "    is the failed key being final, not a bad token"
r=$(bearer_req 2041 "$body_llama" "$TOK_ALICE")
chk_code    "C5 200 status" 200 "$r"
chk_has "C5 llama pool answers" "server-llama" "$r"
chk_receipt "C5 backend received exactly one" 1

echo ""
echo "C6: neither credential → 401"
r=$(req 2041 "$body_llama")
chk_code    "C6 401 status" 401 "$r"
chk_receipt "C6 backend received nothing" 0

echo ""
echo "== D: upstream hygiene — the backend reports what reached it =="

echo ""
echo "D1: defaults (port 2040) → backend sees no Authorization and no identity"
r=$(bearer_req 2040 "$body_llama" "$TOK_ALICE")
chk_has "D1 backend answered"          "server-llama"       "$r"
chk_has "D1 Authorization stripped"    "authz=no"           "$r"
chk_has "D1 no tenant forwarded"       "xauth_tenant=-"     "$r"
chk_has "D1 no user forwarded"         "xauth_user=-"       "$r"
chk_receipt "D1 backend received exactly one" 1

echo ""
echo "D2: forward_identity=true (port 2045) → verified identity IS injected"
r=$(bearer_req 2045 "$body_llama" "$TOK_ALICE")
chk_has     "D2 backend answered"       "server-llama"           "$r"
chk_has     "D2 tenant forwarded"       "xauth_tenant=tenant-a"  "$r"
chk_not_has "D2 user forwarded"         "xauth_user=-"           "$r"
chk_has     "D2 Authorization still stripped" "authz=no"         "$r"
chk_receipt "D2 backend received exactly one" 1

echo ""
echo "D3: authorization_passthrough=true (port 2046) → header survives"
r=$(bearer_req 2046 "$body_llama" "$TOK_ALICE")
chk_has "D3 backend answered"        "server-llama" "$r"
chk_has "D3 Authorization passed on" "authz=yes"    "$r"
chk_receipt "D3 backend received exactly one" 1

echo ""
echo "D4: client-sent X-Auth-* on a non-forwarding service → stripped as a spoof"
r=$(bearer_req 2040 "$body_llama" "$TOK_ALICE" \
      -H "X-Auth-Tenant: evil-tenant" -H "X-Auth-User: evil-user")
chk_has     "D4 backend answered"        "server-llama"   "$r"
chk_not_has "D4 spoofed tenant stripped" "evil-tenant"    "$r"
chk_not_has "D4 spoofed user stripped"   "evil-user"      "$r"
chk_has     "D4 no tenant forwarded"     "xauth_tenant=-" "$r"
chk_receipt "D4 backend received exactly one" 1

echo ""
echo "D5: client-sent X-Auth-* on a FORWARDING service → replaced, never merged"
r=$(bearer_req 2045 "$body_llama" "$TOK_ALICE" \
      -H "X-Auth-Tenant: evil-tenant" -H "X-Auth-User: evil-user")
chk_has     "D5 backend answered"           "server-llama"          "$r"
chk_has     "D5 verified tenant forwarded"  "xauth_tenant=tenant-a" "$r"
chk_not_has "D5 spoofed tenant not present" "evil-tenant"           "$r"
chk_not_has "D5 spoofed user not present"   "evil-user"             "$r"
chk_receipt "D5 backend received exactly one" 1

echo ""
echo "D6: X-Api-Key is the gateway's namespace on JWT services too → stripped"
r=$(bearer_req 2040 "$body_llama" "$TOK_ALICE" -H "X-Api-Key: some-backend-key")
chk_has "D6 backend answered"     "server-llama" "$r"
chk_has "D6 X-Api-Key stripped"   "apikey=no"    "$r"
chk_receipt "D6 backend received exactly one" 1

echo ""
echo "== E: a large token delivered in fragments =="

echo ""
echo "E1: control — the large token is admitted when curl writes it normally"
DAVE_TOK=$(cat .tok_dave 2>/dev/null)
if [ -z "$DAVE_TOK" ]; then
  echo "  [FAIL] E1 .tok_dave missing — config.sh did not complete"; FAIL=$((FAIL + 1))
else
  r=$(bearer_req 2040 "$body_llama" "$DAVE_TOK")
  chk_code    "E1 200 status" 200 "$r"
  chk_has "E1 llama pool answers" "server-llama" "$r"
  chk_receipt "E1 backend received exactly one" 1
fi

echo ""
echo "E2: the SAME token in 200-byte writes → still admitted"
echo "    (the Authorization value now reaches the parser in many fragments;"
echo "     a capture that keeps one fragment answers 401 invalid_token here)"
# The nonce is minted HERE and handed to the sender: segmented_send.py is
# not req(), so without this the receipt assertion below would consume
# whatever nonce the previous leg left behind and score THAT request's
# delivery — a vacuous oracle that passes on any build (this was live in
# this suite: E2's receipt read E1's nonce until E1 began consuming it).
new_nonce
E2_NONCE=$LAST_NONCE
rm -f "$NONCE_FILE.last"   # carried explicitly; no leg may inherit it
r=$($hexec l3h1 python3 ./segmented_send.py "$VIP" 2040 "$(pwd)/.tok_dave" 200 15 "$E2_NONCE" 2>/dev/null)
chk_has     "E2 200 status"          " 200 "         "$(status_of "$r")"
chk_has     "E2 llama pool answers"  "server-llama"  "$r"
chk_receipt "E2 backend received exactly one" 1 "$E2_NONCE"
chk_not_has "E2 not a signature 401" "invalid_token" "$r"

echo ""
echo "== F: HTTP/2 runs the SAME admission gate as HTTP/1 (ports 2048/2049) =="
echo "   Port 2048 is jwt-only with a backend that actually speaks HTTP/2, so"
echo "   admitted and refused produce different client-visible outcomes; port"
echo "   2049 points at a raw recorder, the only oracle that can see a forward."

# The h2c echo keeps its own receipt counter (the :8080 oracle belongs to
# the H/1.1 pools). Same contract as chk_receipt: consumes the last nonce,
# an unreadable counter is never proof of zero.
h2_receipt() { # h2_receipt <name> <expected-count>
  note_case "$1"
  local n got
  n=$(last_nonce)
  if [ -z "$n" ]; then
    echo "  [FAIL] $1 — no nonce recorded for the last request"; FAIL=$((FAIL + 1)); return
  fi
  got=$($hexec l3ep1 curl -s --max-time 5 --http2-prior-knowledge \
        "http://127.0.0.1:8090/__receipts/$n" 2>/dev/null)
  case "$got" in
    ''|*[!0-9]*)
      echo "  [FAIL] $1 — h2 backend receipt counter unreadable; not proof of $2"
      FAIL=$((FAIL + 1)); return ;;
  esac
  if [ "$got" = "$2" ]; then
    echo "  [PASS] $1 (h2 backend receipts=$got)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 — h2 backend receipts=$got, want $2"; FAIL=$((FAIL + 1))
  fi
}

echo ""
echo "F1: H2 + valid JWT → admitted end-to-end, and the consumed token is"
echo "    stripped upstream (hygiene parity: the backend must not see Authorization)"
r=$(bearer_req 2048 "$body_llama" "$TOK_ALICE" --http2-prior-knowledge)
chk_code    "F1 200 status" 200 "$r"
chk_has    "F1 h2 pool answers"            "server-h2-llama"        "$r"
chk_has    "F1 Authorization stripped"     '"authorization": "no"'  "$r"
h2_receipt "F1 h2 backend received exactly one" 1

echo ""
echo "F2: H2 + valid API KEY on the jwt-only service → refused like HTTP/1"
echo "    (BORN RED on the H2-only gate: it ran the API-key arm no matter what"
echo "     the service declared, so this exact request was admitted+forwarded)"
r=$(req 2048 "$body_llama" -H "X-Api-Key: $RAW_KEY" --http2-prior-knowledge)
chk_code    "F2 401 status" 401 "$r"
chk_has    "F2 missing_token — the JWT arm decided, not the key arm" "missing_token" "$r"
h2_receipt "F2 h2 backend received nothing" 0

echo ""
echo "F3: H2 + no credential at all → 401 (this was true before the fix too;"
echo "    it is the control that F2's refusal is not 'H2 is just broken')"
r=$(req 2048 "$body_llama" --http2-prior-knowledge)
chk_code    "F3 401 status" 401 "$r"
h2_receipt "F3 h2 backend received nothing" 0

echo ""
echo "F4: the forwarding oracle — H2 + valid API KEY on the recorder-backed"
echo "    jwt-only service (2049). The recorded bytes must NOT contain the"
echo "    nonce: a client-side 401 alone cannot prove nothing was forwarded."
if ! $hexec l3ep1 test -f /tmp/ai-jwtauth-rawsink.out; then
  echo "  [FAIL] F4 recorder output missing — the forwarding oracle is not running"
  note_case "F4 recorder"; FAIL=$((FAIL + 1))
else
  # The marker must ride the BODY, not a header: forwarded HTTP/2 headers
  # are HPACK-compressed (usually Huffman-coded), so a header nonce is not
  # byte-searchable in the recording — DATA frames carry the body verbatim.
  # Minted here in the parent shell so the body can carry it; the direct
  # curl is deliberate (req() minted its nonce after the body was fixed).
  new_nonce
  F4_NONCE=$LAST_NONCE
  rm -f "$NONCE_FILE.last"   # consumed here; no later leg may inherit it
  f4_body='{"model":"llama-70b","messages":[{"role":"user","content":"'"$F4_NONCE"'"}]}'
  r=$($hexec l3h1 curl -s -i --max-time 10 -X POST \
        -H "Content-Type: application/json" \
        -H "X-Api-Key: $RAW_KEY" \
        --http2-prior-knowledge \
        -d "$f4_body" \
        -w '\nhttp_code=%{http_code}' \
        "http://$VIP:2049/v1/chat/completions")
  chk_code    "F4 401 status" 401 "$r"
  note_case "F4 nothing forwarded"
  # Give an in-flight forward a moment to land before declaring absence.
  sleep 2
  F4_HITS=$($hexec l3ep1 grep -c "$F4_NONCE" /tmp/ai-jwtauth-rawsink.out 2>/dev/null)
  case "$F4_HITS" in ''|*[!0-9]*) F4_HITS=unreadable ;; esac
  if [ "$F4_HITS" = "0" ]; then
    echo "  [PASS] F4 nothing forwarded (recorder never saw the body marker)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] F4 nothing forwarded — recorder saw the body marker $F4_HITS time(s);"
    echo "         the gateway forwarded a request its declared policy refuses"
    FAIL=$((FAIL + 1))
  fi
fi

echo ""
echo "== L: the exact raw-Authorization capture boundary (H1 and H2) =="
echo "   The data planes store the complete raw Authorization value in a"
echo "   4096-byte buffer with one byte reserved for the terminator: 4095"
echo "   raw bytes is the largest value that can reach verification, 4096"
echo "   is dropped at capture — BEFORE the verifier sees a byte. RFC 7235"
echo "   allows repeated SP after the scheme, so the SAME valid token is"
echo "   padded to land the raw value exactly on each side of the cliff: a"
echo "   credential that verifies at 4095 and is refused at 4096 pins the"
echo "   boundary to the capture, not to anything about the token."

ALICE_LEN=${#TOK_ALICE}
L_PAD_OK=$((4095 - 7 - ALICE_LEN))     # raw = "Bearer "(7) + pad + token
L_PAD_OVER=$((L_PAD_OK + 1))
if [ "$L_PAD_OK" -le 0 ]; then
  note_case "L1 pad"; note_case "L2 pad"; note_case "L3 pad"; note_case "L4 pad"
  echo "  [FAIL] L1-L4 alice's token is $ALICE_LEN chars — too large to pad up"
  echo "         to the boundary; the realm no longer mints what these legs need"
  FAIL=$((FAIL + 4))
else
  PAD_OK=$(printf '%*s' "$L_PAD_OK" '')
  PAD_OVER=$(printf '%*s' "$L_PAD_OVER" '')

  echo ""
  echo "L1: raw value of exactly 4095 bytes, valid token → admitted"
  r=$(req 2040 "$body_llama" -H "Authorization: Bearer ${PAD_OK}${TOK_ALICE}")
  chk_code    "L1 200 status" 200 "$r"
  chk_has     "L1 llama pool answers" "server-llama" "$r"
  chk_receipt "L1 backend received exactly one" 1

  echo ""
  echo "L2: the SAME token, raw value 4096 bytes → 401 at the capture, and"
  echo "    never stored truncated (a truncated store would verify a prefix"
  echo "    or misreport the deny as a bad signature on a smaller token)"
  r=$(req 2040 "$body_llama" -H "Authorization: Bearer ${PAD_OVER}${TOK_ALICE}")
  chk_code    "L2 401 status" 401 "$r"
  chk_has     "L2 invalid_token code" "invalid_token" "$r"
  chk_receipt "L2 backend received nothing" 0

  echo ""
  echo "L3: the same 4095-byte raw value over HTTP/2 → admitted (parity)"
  r=$(req 2048 "$body_llama" --http2-prior-knowledge \
        -H "Authorization: Bearer ${PAD_OK}${TOK_ALICE}")
  chk_code   "L3 200 status" 200 "$r"
  chk_has    "L3 h2 pool answers" "server-h2-llama" "$r"
  h2_receipt "L3 h2 backend received exactly one" 1

  echo ""
  echo "L4: the same 4096-byte raw value over HTTP/2 → 401 (parity)"
  r=$(req 2048 "$body_llama" --http2-prior-knowledge \
        -H "Authorization: Bearer ${PAD_OVER}${TOK_ALICE}")
  chk_code   "L4 401 status" 401 "$r"
  chk_has    "L4 invalid_token code" "invalid_token" "$r"
  h2_receipt "L4 h2 backend received nothing" 0
fi

echo ""
echo "== K: actual Transfer-Encoding: chunked requests (E2 was only TCP =="
echo "   fragmentation of a Content-Length request — a different layer)."
echo ""
echo "   The incremental scanner resolves the model in decoded chunked JSON."
echo "   Valid JWTs are admitted and consumed credentials are stripped."
echo "   Existing upstream policy still omits X-Auth-* insertion for chunked"
echo "   framing, including forward_identity services, independent of casing."
echo "   Malformed framing, absent credentials and forbidden models stay denied."

k_req() { # k_req <port> <mode> <token>
  local port=$1 mode=$2 tok=$3
  new_nonce
  $hexec l3h1 python3 ./raw_http.py "$VIP" "$port" "$mode" "$tok" "$LAST_NONCE" 2>/dev/null
}
# A refusal needs an independent zero-receipt assertion as well as no pool label.
k_not_served() {
  note_case "$1"
  if [[ "$2" == *"server-llama"* ]] || [[ "$2" == *"server-mistral"* ]]; then
    echo "  [FAIL] $1 — a refused request reached a backend pool"; FAIL=$((FAIL + 1))
  else
    echo "  [PASS] $1 (no backend pool answered)"; PASS=$((PASS + 1))
  fi
}

k_http_code() {
  local line
  line=$(status_of "$1")
  line=${line#* }
  echo "${line%% *}"
}
k_admitted() { # <case-id> <raw-response>
  chk_code "$1 200 status" 200 "http_code=$(k_http_code "$2")"
  chk_has "$1 correct llama pool" "server-llama" "$2"
  chk_has "$1 consumed Authorization stripped" "authz=no" "$2"
  chk_has "$1 chunked tenant insertion omitted" "xauth_tenant=-" "$2"
  chk_has "$1 chunked user insertion omitted" "xauth_user=-" "$2"
  chk_receipt "$1 backend received exactly one" 1
}

echo ""
echo "K1: chunked + valid JWT on the default service → admitted with hygiene"
r=$(k_req 2040 chunked "$TOK_ALICE")
k_admitted K1 "$r"

echo ""
echo "K2: forward_identity preserves the documented chunked insertion skip"
r=$(k_req 2045 chunked "$TOK_ALICE")
k_admitted K2 "$r"

echo ""
echo "K3: Transfer-Encoding: Chunked has the same admission and hygiene contract"
r=$(k_req 2045 chunked-mixed "$TOK_ALICE")
k_admitted K3 "$r"

echo ""
echo "K4: Content-Length AND Transfer-Encoding on one request → never"
echo "    forwarded. CL+TE disagreement is the classic request-smuggling"
echo "    vector; llhttp refuses the pair, and the gate must refuse the"
echo "    request BEFORE any backend rather than relay the unparsed buffer."
echo "    (BORN RED while a parse error on an enforcing service falls back"
echo "     to a raw relay: this exact request reached a JWT-only backend"
echo "     credential-free — an authentication bypass — with receipt 1)"
new_nonce
K4_NONCE=$LAST_NONCE
rm -f "$NONCE_FILE.last"   # carried explicitly; no leg may inherit it
r=$($hexec l3h1 python3 ./raw_http.py "$VIP" 2040 cl-te "$TOK_ALICE" "$K4_NONCE" 2>/dev/null)
k_not_served "K4 not admitted" "$r"
chk_receipt  "K4 backend received nothing" 0 "$K4_NONCE"

echo ""
echo "K5: CL+TE with NO credential on the JWT-only service → the decisive"
echo "    bypass probe. If a credential-free malformed request reaches the"
echo "    backend, the admission gate was skipped entirely."
new_nonce
K5_NONCE=$LAST_NONCE
rm -f "$NONCE_FILE.last"
r=$($hexec l3h1 python3 ./raw_http.py "$VIP" 2040 cl-te "" "$K5_NONCE" 2>/dev/null)
k_not_served "K5 credential-free request not served" "$r"
chk_receipt  "K5 backend received nothing" 0 "$K5_NONCE"

echo ""
echo "K6: well-formed chunked JSON without a credential → 401, no backend"
r=$(k_req 2040 chunked "")
chk_code "K6 missing credential refused" 401 "http_code=$(k_http_code "$r")"
k_not_served "K6 no pool answered" "$r"
chk_receipt "K6 backend received nothing" 0

echo ""
echo "K7: well-formed chunked JSON with a forbidden model → 403, no backend"
r=$(k_req 2040 chunked "$TOK_BOB")
chk_code "K7 model policy enforced" 403 "http_code=$(k_http_code "$r")"
k_not_served "K7 no pool answered" "$r"
chk_receipt "K7 backend received nothing" 0

echo ""
echo "== W: a request's bytes are the client's; only its header block is =="
echo "   edited, once (port 2071: jwt, forward_identity, sse_mode). The"
echo "   backend is a witness: it returns the body it received byte for"
echo "   byte and keeps its own record of what reached it while it was"
echo "   streaming an answer. A blank line in a body is not the end of a"
echo "   header block, and bytes a client sends while its answer is still"
echo "   running belong to no admitted request."

W_DIR=$(mktemp -d /tmp/ai-jwtauth-w.XXXXXX)
W_LOG=/tmp/ai-jwtauth-body-witness.jsonl
W_PORT=2071
# w_head <body file> <extra header lines> -> header block on stdout
w_head() {
  printf 'POST /v1/chat/completions HTTP/1.1\r\nHost: %s:%s\r\nContent-Type: application/json\r\nAuthorization: Bearer %s\r\nX-Auth-Tenant: spoof\r\n%sContent-Length: %d\r\n\r\n' \
    "$VIP" "$W_PORT" "$TOK_ALICE" "$2" "$(stat -c %s "$1")"
}
w_chk() { # w_chk <name> <want (glob)> <got>
  note_case "$1"
  # shellcheck disable=SC2053
  if [[ "$3" == $2 ]]; then
    echo "  [PASS] $1 ($3)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 — want '$2', got '$3'"; FAIL=$((FAIL + 1))
  fi
}
# w_split <tag> <pause-ms> <pieces...> -> "<status> | <what the backend received, against the body sent>"
w_split() {
  local tag=$1 pause=$2 code; shift 2
  code=$($hexec l3h1 python3 ./split_send.py "$VIP" "$W_PORT" "$W_DIR/$tag.json" "$pause" "$@" 2>/dev/null)
  echo "$code | $(python3 ./body_verdict.py "$W_DIR/$tag.json.1" "$W_DIR/body.bin" 2>/dev/null)"
}
# w_stream <tag> <file sent while the answer streams> -> "<status> <1 = the stream reached its end at the client> | <the backend's own record>"
w_stream() {
  local tag=$1 r i
  sed "s/WITNESS-ID/$tag/" "$W_DIR/streq.tmpl" > "$W_DIR/streq-$tag.bin"
  r=$($hexec l3h1 python3 ./stream_send.py "$VIP" "$W_PORT" "$W_DIR/$tag.client.json" "$W_DIR/streq-$tag.bin" "$2" 2>/dev/null)
  for i in $(seq 1 20); do
    grep -q "\"id\": \"$tag\"" "$W_LOG" 2>/dev/null && break
    sleep 0.5
  done
  grep "\"id\": \"$tag\"" "$W_LOG" 2>/dev/null | tail -1 > "$W_DIR/$tag.json"
  echo "$r | $(python3 ./body_verdict.py "$W_DIR/$tag.json" "$W_DIR/stream-body.bin" "$2" 2>/dev/null)"
}
printf '{"model":"llama-70b",\r\n\r\n"messages":[{"role":"user","content":"hi"}],\r\n"max_tokens":8}' > "$W_DIR/body.bin"
printf '{"model":"llama-70b","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"hi"}],"max_tokens":8}' > "$W_DIR/stream-body.bin"
w_head "$W_DIR/body.bin" $'Connection: close\r\n' > "$W_DIR/head.bin"
{ w_head "$W_DIR/stream-body.bin" $'X-Witness-Stream: 3\r\nX-Witness-Id: WITNESS-ID\r\n'; cat "$W_DIR/stream-body.bin"; } > "$W_DIR/streq.tmpl"
printf 'not a request\r\nX-Auth-Canary: 1\r\n\r\ntail\r\n' > "$W_DIR/mid-bytes.bin"
# The request sent while the answer runs carries NO token: served, it is a
# request no credential was checked for.
{ printf 'POST /v1/chat/completions HTTP/1.1\r\nHost: %s:%s\r\nContent-Type: application/json\r\nX-Auth-Tenant: spoof\r\nContent-Length: %d\r\n\r\n' "$VIP" "$W_PORT" "$(stat -c %s "$W_DIR/body.bin")"; cat "$W_DIR/body.bin"; } > "$W_DIR/mid-request.bin"
: > "$W_DIR/mid-none.bin"

echo ""
echo "W1: a body with a blank CRLF line, sent in a write of its own after the"
echo "    header block → the verified tenant once in the header block, the"
echo "    client's own X-Auth-Tenant gone, the body byte for byte"
w_chk "W1 identity once, body as sent" "200 | hdr=1:tenant-a body=same extra=0 short=0 inbody=0" \
  "$(w_split w1 300 "$W_DIR/head.bin" "$W_DIR/body.bin" READ)"

echo ""
echo "W2: control — a streamed answer with nothing sent while it runs → it"
echo "    reaches its end, and the backend received nothing after the request"
w_chk "W2 the stream runs to its end" "200 1 | hdr=1:tenant-a body=same after=none short=0 inbody=0 cut=0" \
  "$(w_stream w2 "$W_DIR/mid-none.bin")"

echo ""
echo "W3: bytes with a blank CRLF line sent while the answer runs → none of"
echo "    them reaches the backend and no identity is written into them; the"
echo "    connection is closed"
echo "    (BORN RED while the relay path took any read holding a blank line"
echo "     for a header block: the backend received these bytes with"
echo "     X-Auth-Tenant and X-Auth-User spliced in)"
w_chk "W3 nothing relayed, connection closed" "200 0 | hdr=1:tenant-a body=same after=none short=0 inbody=0 cut=1" \
  "$(w_stream w3 "$W_DIR/mid-bytes.bin")"

echo ""
echo "W4: a second request with NO token sent while the answer runs → it"
echo "    does not reach the backend"
echo "    (BORN RED: it reached the backend with the first request's verified"
echo "     identity written into its header block — no credential checked)"
w_chk "W4 the unadmitted request is not forwarded" "200 0 | hdr=1:tenant-a body=same after=none short=0 inbody=0 cut=1" \
  "$(w_stream w4 "$W_DIR/mid-request.bin")"

echo ""
echo "W5: after them, a streamed request on a new connection runs to its end"
w_chk "W5 the service still streams" "200 1 | hdr=1:tenant-a body=same after=none short=0 inbody=0 cut=0" \
  "$(w_stream w5 "$W_DIR/mid-none.bin")"
rm -rf "$W_DIR"

echo ""
echo "== X: repeated Authorization headers — deterministic, never a leak =="
echo "   RFC 9110 defines no merge for a repeated singleton field. Pinned"
echo "   contract: the LAST Authorization value decides admission, exactly"
echo "   one credential is evaluated, identities are never merged, and"
echo "   EVERY instance is stripped upstream on a consuming service."

echo ""
echo "X1: bad-signature first, valid last → the last value decides:"
echo "    admitted, and the backend sees NO Authorization instance at all"
r=$(req 2040 "$body_llama" \
      -H "Authorization: Bearer $TOK_BADSIG" \
      -H "Authorization: Bearer $TOK_ALICE")
chk_code    "X1 200 status" 200 "$r"
chk_has     "X1 llama pool answers" "server-llama" "$r"
chk_has     "X1 every instance stripped" "authz=no" "$r"
chk_receipt "X1 backend received exactly one" 1

echo ""
echo "X2: valid first, bad-signature last → the last value decides: 401."
echo "    The earlier valid credential cannot rescue the request — rescue"
echo "    semantics would let a caller probe credentials pairwise."
r=$(req 2040 "$body_llama" \
      -H "Authorization: Bearer $TOK_ALICE" \
      -H "Authorization: Bearer $TOK_BADSIG")
chk_code    "X2 401 status" 401 "$r"
chk_has     "X2 invalid_token code" "invalid_token" "$r"
chk_receipt "X2 backend received nothing" 0

echo ""
echo "== M: multi-model multiplexing on ONE HTTP/2 connection (port 2050) =="
echo "   Two model pools on one VIP, each pool's endpoint list starting at"
echo "   index 0, each pool a different backend. A backend cache keyed by"
echo "   endpoint index alone has an alias here, and only a connection that"
echo "   holds two in-flight streams of different models can reach it."

# Per-backend receipt reader: M's whole point is WHICH backend a stream
# reached, so the two counters are read separately (h2_receipt sums into
# one namespace and cannot tell a cross-delivery from a clean run).
h2_receipt_at() { # h2_receipt_at <ns> <name> <expected> <nonce>
  note_case "$2"
  local got
  got=$($hexec "$1" curl -s --max-time 5 --http2-prior-knowledge \
        "http://127.0.0.1:8090/__receipts/$4" 2>/dev/null)
  case "$got" in
    ''|*[!0-9]*)
      echo "  [FAIL] $2 — receipt counter in $1 unreadable; not proof of $3"
      FAIL=$((FAIL + 1)); return ;;
  esac
  if [ "$got" = "$3" ]; then
    echo "  [PASS] $2 ($1 receipts=$got)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $2 — $1 receipts=$got, want $3"; FAIL=$((FAIL + 1))
  fi
}

chk_num() { # chk_num <name> <want> <got>
  note_case "$1"
  case "$3" in
    ''|*[!0-9-]*)
      echo "  [FAIL] $1 — value '$3' unreadable"; FAIL=$((FAIL + 1)); return ;;
  esac
  if [ "$3" -eq "$2" ]; then
    echo "  [PASS] $1 ($3)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 — got $3, want $2"; FAIL=$((FAIL + 1))
  fi
}

# metric_labeled <family> <label-substr> [label-substr2] -> summed value of
# the series carrying every given label, or "unreadable" when the scrape
# itself failed (an absent family reads 0 — baselines need a number).
metric_labeled() {
  local body
  body=$($hexec l3h1 curl -s --max-time 8 "http://$VIP:11111/netlox/v1/metrics" 2>/dev/null)
  case "$body" in
    *loxilb_*) ;;
    *) echo "unreadable"; return ;;
  esac
  echo "$body" | awk -v fam="$1" -v a="$2" -v b="${3:-}" '
    $0 ~ "^" fam "{" {
      if (index($0, a) == 0) next
      if (b != "" && index($0, b) == 0) next
      v = $NF; if (v + 0 == v) s += v
    }
    END { printf "%d", s }'
}

# metric_labeled_f <family> <label-substr> [label-substr2] -> the summed value
# of the matching series with the FRACTION KEPT, or "unreadable" when the
# scrape itself failed.
#
# metric_labeled prints %d, which is right for a counter and wrong for every
# utilization ratio: a bucket sitting at 1.2 of its quota reads back as 1 and
# one at 0.6 reads back as 0 - the same number an ABSENT family gives. A ratio
# oracle that truncates cannot tell "spent" from "never existed".
metric_labeled_f() {
  local body
  body=$($hexec l3h1 curl -s --max-time 8 "http://$VIP:11111/netlox/v1/metrics" 2>/dev/null)
  case "$body" in
    *loxilb_*) ;;
    *) echo "unreadable"; return ;;
  esac
  echo "$body" | awk -v fam="$1" -v a="$2" -v b="${3:-}" '
    $0 ~ "^" fam "{" {
      if (index($0, a) == 0) next
      if (b != "" && index($0, b) == 0) next
      v = $NF; if (v + 0 == v) s += v
    }
    END { printf "%.4f", s }'
}

# chk_fgt <name> <floor> <got> -- a readable value strictly above floor.
# "unreadable" is a LOST MEASUREMENT and fails; it is never read as zero.
chk_fgt() {
  note_case "$1"
  if [ -z "$3" ] || [ "$3" = "unreadable" ]; then
    echo "  [FAIL] $1 — LOST MEASUREMENT: the /metrics scrape did not complete"
    FAIL=$((FAIL + 1)); return
  fi
  if awk -v g="$3" -v f="$2" 'BEGIN { exit !(g + 0 > f + 0) }'; then
    echo "  [PASS] $1 ($3 > $2)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 — got $3, want strictly above $2"; FAIL=$((FAIL + 1))
  fi
}

# chk_flt <name> <ceiling> <got> -- a readable value strictly below ceiling.
chk_flt() {
  note_case "$1"
  if [ -z "$3" ] || [ "$3" = "unreadable" ]; then
    echo "  [FAIL] $1 — LOST MEASUREMENT: the /metrics scrape did not complete"
    FAIL=$((FAIL + 1)); return
  fi
  if awk -v g="$3" -v c="$2" 'BEGIN { exit !(g + 0 < c + 0) }'; then
    echo "  [PASS] $1 ($3 < $2)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 — got $3, want strictly below $2"; FAIL=$((FAIL + 1))
  fi
}

# chk_fzero <name> <got> -- the series is absent or exactly zero, read off a
# scrape that DID complete. Separate from chk_flt so an absence claim cannot
# be satisfied by a tiny number nobody meant to allow.
chk_fzero() {
  note_case "$1"
  if [ -z "$2" ] || [ "$2" = "unreadable" ]; then
    echo "  [FAIL] $1 — LOST MEASUREMENT: the /metrics scrape did not complete"
    FAIL=$((FAIL + 1)); return
  fi
  if awk -v g="$2" 'BEGIN { exit !(g + 0 == 0) }'; then
    echo "  [PASS] $1 ($2)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 — got $2, want 0"; FAIL=$((FAIL + 1))
  fi
}

# chk_metric_delta <name> <want> <before> <after> -- an exact counter delta
# that refuses to score across a scrape that did not complete. An unreadable
# baseline is not a delta of zero, it is no measurement at all.
chk_metric_delta() {
  note_case "$1"
  case "$3$4" in
    *unreadable*)
      echo "  [FAIL] $1 — LOST MEASUREMENT: a /metrics scrape did not complete (before='$3' after='$4')"
      FAIL=$((FAIL + 1)); return ;;
    ''|*[!0-9]*)
      echo "  [FAIL] $1 — values '$3'/'$4' unreadable"; FAIL=$((FAIL + 1)); return ;;
  esac
  local got=$(( $4 - $3 ))
  if [ "$got" -eq "$2" ]; then
    echo "  [PASS] $1 (delta=$got)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 — expected delta $2, got $got (before=$3 after=$4)"; FAIL=$((FAIL + 1))
  fi
}

# wait_lower <family> <label> <label2> <baseline> <secs> -> the first reading
# strictly below baseline, or the last reading taken.
#
# A utilization ratio is computed at SCRAPE time from the bucket's live drain
# time, so a bucket that is spent and not charged again must read lower on
# every later scrape. That decay is the whole difference between a scrape-time
# ratio and a gauge frozen at its last write, and it is a mechanism to wait on
# rather than an interval to guess: a charge of 12 against a quota of 10 drops
# the ratio by 0.1 every 6 seconds, so the poll normally returns on its first
# or second sample and the assert reports the real number on a timeout.
wait_lower() {
  local fam="$1" lab="$2" lab2="$3" base="$4" secs="${5:-20}" got="" i
  for i in $(seq 1 "$secs"); do
    got=$(metric_labeled_f "$fam" "$lab" "$lab2")
    [ "$got" = "unreadable" ] && { echo "$got"; return; }
    if awk -v g="$got" -v b="$base" 'BEGIN { exit !(g + 0 < b + 0) }'; then
      echo "$got"; return
    fi
    sleep 1
  done
  echo "$got"
}

echo ""
echo "M1: control — each model reaches its own pool on SEPARATE connections"
echo "    (rules out 'pool-B was never routable' as the reading of an M2/M3 red)"
r=$(bearer_req 2050 "$body_llama" "$TOK_ALICE" --http2-prior-knowledge)
chk_code "M1 llama 200 on its own connection" 200 "$r"
chk_has "M1 llama pool answers"                "server-h2-llama"  "$r"
rm -f "$NONCE_FILE.last"
r=$(bearer_req 2050 "$body_mistral" "$TOK_BOB" --http2-prior-knowledge)
chk_code "M1 mistral 200 on its own connection" 200 "$r"
chk_has "M1 mistral pool answers"              "server-h2-mistral" "$r"
rm -f "$NONCE_FILE.last"

# Metric baselines AFTER the controls (they settle tokens of their own).
sleep 2
TKA0=$(metric_labeled loxilb_ai_tokens_consumed_total 'tenant="tenant-a"' 'model="llama-70b"')
TKB0=$(metric_labeled loxilb_ai_tokens_consumed_total 'tenant="tenant-b"' 'model="mistral-7b"')
ESTA0=$(metric_labeled loxilb_ai_tokens_estimated_total 'tenant="tenant-a"')
ESTB0=$(metric_labeled loxilb_ai_tokens_estimated_total 'tenant="tenant-b"')

echo ""
echo "M2: the multiplexed case — one connection, two interleaved streams,"
echo "    different models, different identities. Both requests are on the"
echo "    wire before either response is read."
new_nonce; MA=$LAST_NONCE
new_nonce; MB=$LAST_NONCE
rm -f "$NONCE_FILE.last"   # minted here, consumed here; no leg may inherit
printf '%s' "$TOK_ALICE" > .tok_alice_mux
printf '%s' "$TOK_BOB"   > .tok_bob_mux
MOUT=$($hexec l3h1 python3 ./h2_mux_client.py "$VIP" 2050 \
        "llama-70b|$(pwd)/.tok_alice_mux|$MA" \
        "mistral-7b|$(pwd)/.tok_bob_mux|$MB" 2>/dev/null)
rm -f .tok_alice_mux .tok_bob_mux
LLAMA_LINE=$(echo "$MOUT" | grep '"model": "llama-70b"')
MIS_LINE=$(echo "$MOUT" | grep '"model": "mistral-7b"')
chk_has     "M2 llama stream 200"                    '"status": "200"'   "$LLAMA_LINE"
chk_has     "M2 llama stream answered by its pool"   "server-h2-llama"   "$LLAMA_LINE"
chk_has     "M2 mistral stream 200"                  '"status": "200"'   "$MIS_LINE"
chk_has     "M2 mistral stream answered by its pool" "server-h2-mistral" "$MIS_LINE"
chk_not_has "M2 mistral stream not cross-answered"   "server-h2-llama"   "$MIS_LINE"

echo ""
echo "M3: backend-delivery evidence — each pool's OWN receipt counter, read"
echo "    inside its namespace. A client-visible body cannot substitute:"
echo "    delivery to the wrong pool is only visible at the pools."
h2_receipt_at l3ep1 "M3 llama backend saw the llama nonce once"     1 "$MA"
h2_receipt_at l3ep2 "M3 mistral backend saw the mistral nonce once" 1 "$MB"
h2_receipt_at l3ep1 "M3 llama backend never saw the mistral nonce"  0 "$MB"
h2_receipt_at l3ep2 "M3 mistral backend never saw the llama nonce"  0 "$MA"

echo ""
echo "M4: settlement attribution — each stream's tokens land on ITS tenant"
echo "    and model, exactly (5 prompt + 7 completion from the echo), and"
echo "    exactly, i.e. extracted from the usage object, never estimated."
sleep 2
TKA1=$(metric_labeled loxilb_ai_tokens_consumed_total 'tenant="tenant-a"' 'model="llama-70b"')
TKB1=$(metric_labeled loxilb_ai_tokens_consumed_total 'tenant="tenant-b"' 'model="mistral-7b"')
ESTA1=$(metric_labeled loxilb_ai_tokens_estimated_total 'tenant="tenant-a"')
ESTB1=$(metric_labeled loxilb_ai_tokens_estimated_total 'tenant="tenant-b"')
if [ "$TKA0" = "unreadable" ] || [ "$TKA1" = "unreadable" ] || \
   [ "$TKB0" = "unreadable" ] || [ "$TKB1" = "unreadable" ]; then
  note_case "M4 metrics"
  echo "  [FAIL] M4 metrics scrape unreadable — cannot prove settlement attribution"
  FAIL=$((FAIL + 1))
else
  chk_num "M4 tenant-a charged exactly its stream's tokens"  12 $((TKA1 - TKA0))
  chk_num "M4 tenant-b charged exactly its stream's tokens"  12 $((TKB1 - TKB0))
  chk_num "M4 tenant-a charge was exact, not estimated"       0 $((ESTA1 - ESTA0))
  chk_num "M4 tenant-b charge was exact, not estimated"       0 $((ESTB1 - ESTB0))
fi

echo ""
echo "== N: the keyless per-VIP token bound (ports 2051 H/1.1, 2052 H/2) =="
echo "   vip_shared_tpm=10 and every echoed answer settles 12 tokens, so the"
echo "   contract is decided in two requests: the first is admitted against"
echo "   a clean bucket, its settle puts the bucket in debt, the second is"
echo "   refused at admission. No credential is sent on any of them."

echo ""
echo "N1: first keyless HTTP/1.1 request → admitted, answered, settled"
r=$(req 2051 "$body_llama")
chk_code    "N1 200 status" 200 "$r"
chk_has     "N1 the H/1.1 pool answers"        "server-llama" "$r"
chk_receipt "N1 backend received exactly one"  1

echo ""
echo "N2: second keyless HTTP/1.1 request → 429 from the bucket's debt"
sleep 2   # the settle rides the response relay; give it a beat to land
r=$(req 2051 "$body_llama")
chk_code    "N2 429 status" 429 "$r"
chk_has     "N2 token_quota_exceeded code"    "token_quota_exceeded" "$r"
chk_has     "N2 Retry-After header"           "Retry-After: 60"      "$r"
chk_receipt "N2 backend received nothing"     0

echo ""
echo "N3: first keyless HTTP/2 request → admitted, answered, settled"
r=$(req 2052 "$body_llama" --http2-prior-knowledge)
chk_code    "N3 200 status" 200 "$r"
chk_has    "N3 the h2 pool answers"           "server-h2-llama" "$r"
h2_receipt "N3 backend received exactly one"  1

echo ""
echo "N4: second keyless HTTP/2 request → 429, exactly like N2"
echo "    (BORN RED while the H2 settle path skips keyless streams: the"
echo "     bucket never learns of N3's spend and this request is admitted)"
sleep 2
r=$(req 2052 "$body_llama" --http2-prior-knowledge)
chk_code    "N4 429 status" 429 "$r"
chk_has    "N4 token_quota_exceeded code"   "token_quota_exceeded" "$r"
chk_has    "N4 retry-after header"          "retry-after: 60"      "$r"
h2_receipt "N4 backend received nothing"    0

echo ""
echo "== G: fail-closed when the keyset was never fetched (port 2044) =="
echo "   nothing listens on the profile's JWKS endpoint, so the verifier has"
echo "   no keys — that is the gateway's outage, worth retrying: 503, and"
echo "   never a 200"
r=$(bearer_req 2044 "$body_llama" "$TOK_ALICE")
chk_code    "G1 503 status" 503 "$r"
chk_has     "G1 policy_store_unavailable"    "policy_store_unavailable"  "$r"
chk_receipt "G1 backend received nothing" 0

echo ""
echo "G2: that refusal is visible on the metric an operator watches"
echo "    (a keyset that was never fetched is the one denial worth paging on;"
echo "     the API-key arm has always counted it, so the bearer arm counting"
echo "     nothing would make a JWKS outage invisible where it is looked for)"
before=$(metric_value loxilb_ai_policy_store_unavailable_total)
r=$(bearer_req 2044 "$body_llama" "$TOK_ALICE")
chk_code "G2 still 503" 503 "$r"
chk_receipt "G2 backend received nothing" 0
after=$(metric_value loxilb_ai_policy_store_unavailable_total)
note_case "G2"
if [ "$before" = "unreadable" ] || [ "$after" = "unreadable" ]; then
  # Metrics that cannot be read are not metrics that read zero: treating an
  # unreachable endpoint as "no change" would make this assertion pass on a
  # gateway that exports nothing at all.
  echo "  [FAIL] G2 metric unreadable (before=$before after=$after); that is not a delta of 1"
  FAIL=$((FAIL + 1))
elif [ "$((after - before))" = "1" ]; then
  echo "  [PASS] G2 policy_store_unavailable incremented by exactly 1 ($before -> $after)"
  PASS=$((PASS + 1))
else
  echo "  [FAIL] G2 policy_store_unavailable went $before -> $after, want exactly +1"
  FAIL=$((FAIL + 1))
fi

echo ""
echo "== I: the IdP goes down and comes back (port 2047, profile kc-outage) =="
echo "   G is an IdP that was never reachable. This is the operational case:"
echo "   keys were fetched, then Keycloak went away. Admission must keep"
echo "   working on the last-known-good keyset — a gateway that answered 503"
echo "   for every request whenever its IdP restarted would turn a survivable"
echo "   IdP blip into a total outage of the inference plane."
echo "   kc-outage refreshes every 10s and the fetch timeout is 10s, so the"
echo "   pause below outlives a refresh that must fail."

# Freeze rather than stop: kc-aigw runs with --rm, so stopping it destroys
# the container and there is nothing to bring back. A pause keeps the same
# container and the same IP, so the profile's jwks_url stays valid and the
# outage is exactly "the endpoint stopped answering".
KC_PAUSED=""
unpause_kc() {
    if [ -n "$KC_PAUSED" ]; then
        docker unpause "$KC_NAME" >/dev/null 2>&1
        KC_PAUSED=""
    fi
}
# An early exit between the pause and the unpause would leave the realm
# frozen for whatever runs next on this host.
trap unpause_kc EXIT

# I0 first: if the port were broken for an unrelated reason, every assertion
# below would "pass" for the wrong reason.
r=$(bearer_req 2047 "$body_llama" "$TOK_ALICE")
chk_code "I0 control: admitted while the IdP is up" 200 "$r"
chk_has "I0 llama pool answers"                    "server-llama" "$r"
chk_receipt "I0 backend received exactly one" 1

if docker pause "$KC_NAME" >/dev/null 2>&1; then
    KC_PAUSED=1
    echo "  kc-aigw paused; waiting 25s so a refresh falls inside the outage"
    sleep 25

    # I1 is what stops the rest of this group being vacuous: it proves the
    # IdP really is unreachable. Without it, I2 passing would say nothing —
    # a Keycloak that never went down also admits traffic.
    OUTAGE_TOK=$(curl -s --max-time 5 -X POST \
      -d "client_id=aigw-client" -d "username=alice" -d "password=alicepw" \
      -d "grant_type=password" "$KC_ISSUER/protocol/openid-connect/token" |
      python3 -c "import sys,json; print(json.load(sys.stdin).get('access_token',''))" 2>/dev/null)
    note_case "I1"
    if [ -z "$OUTAGE_TOK" ]; then
        echo "  [PASS] I1 the IdP is genuinely unreachable (no new token can be minted)"
        PASS=$((PASS + 1))
    else
        echo "  [FAIL] I1 minted a token while Keycloak was paused — the outage is not"
        echo "         real, so I2 below would prove nothing"
        FAIL=$((FAIL + 1))
    fi

    # I2: the already-issued token still works. The verifier holds keys, not
    # a session with the IdP, so admission does not depend on it per request.
    r=$(bearer_req 2047 "$body_llama" "$TOK_ALICE")
    chk_code    "I2 admitted during the IdP outage" 200 "$r"
    chk_has     "I2 llama pool answers"                 "server-llama" "$r"
    chk_receipt "I2 backend received exactly one" 1
    # Named separately because 503 is the specific wrong answer here: it is
    # what G returns, and returning it here would mean the fail-closed reflex
    # fired on an outage the gateway was equipped to survive.
    chk_not_has "I2 NOT policy_store_unavailable"       "policy_store_unavailable" "$r"

    unpause_kc
    echo "  kc-aigw unpaused"

    # I3: the IdP is back, and the gateway did not wedge while it was away.
    # A freshly minted token exercises the whole chain again, end to end.
    for i in $(seq 1 30); do
        BACK_TOK=$(curl -s --max-time 5 -X POST \
          -d "client_id=aigw-client" -d "username=alice" -d "password=alicepw" \
          -d "grant_type=password" "$KC_ISSUER/protocol/openid-connect/token" |
          python3 -c "import sys,json; print(json.load(sys.stdin).get('access_token',''))" 2>/dev/null)
        [ -n "$BACK_TOK" ] && break
        sleep 1
    done
    if [ -z "$BACK_TOK" ]; then
        echo "  [FAIL] I3 Keycloak never answered again after unpause"; FAIL=$((FAIL + 1))
    else
        r=$(bearer_req 2047 "$body_llama" "$BACK_TOK")
        chk_code "I3 token minted after recovery is admitted" 200 "$r"
        chk_has "I3 llama pool answers"                      "server-llama" "$r"
        chk_receipt "I3 backend received exactly one" 1
    fi
else
    echo "  [FAIL] I could not pause $KC_NAME — the outage group did not run"
    FAIL=$((FAIL + 1))
fi
trap - EXIT

echo ""
echo "== H: the profile reference is validated, both directions =="
echo "   (kept last: H1 deliberately tries to create a rule, so a build that"
echo "    wrongly accepts it cannot disturb the legs above)"

# The assertions below read CONFIGURED STATE back rather than guessing which
# 2xx a create or delete returns: what matters is whether the profile is
# still there, not which success code carried the answer.
profile_names() {
  $hexec l3h1 curl -s --max-time 8 \
    "http://$VIP:11111/netlox/v1/config/ai/jwtauthprofile" |
  python3 -c '
import sys, json
try:
    doc = json.load(sys.stdin)
except Exception:
    sys.exit(0)
names = [str(p.get("name", "")) for p in doc.get("jwtAuthProfileAttr") or []]
# Space-padded so an assertion can match a whole name: "kc" must not be
# satisfied by "kc-wrongaud".
print(" " + " ".join(names) + " ")
'
}

echo ""
echo "H0: control — the listing is readable and names the profiles config.sh made"
names=$(profile_names)
chk_has "H0 kc listed"          " kc "          "$names"
chk_has "H0 kc-fwd listed"      " kc-fwd "      "$names"
chk_has "H0 kc-blackhole listed" " kc-blackhole " "$names"

echo ""
echo "H1: a jwt-mode rule naming a profile that is not configured → rejected"
echo "    (accepting it would leave a service that can only ever fail closed)"
r=$($hexec l3h1 curl -s --max-time 8 -w ' http_code=%{http_code}' -X POST \
  "http://$VIP:11111/netlox/v1/config/loadbalancer" \
  -H "Content-Type: application/json" \
  -d '{
    "serviceArguments": {
      "externalIP": "10.10.10.254", "port": 2049, "protocol": "tcp",
      "sel": 0, "mode": 4, "host": "10.10.10.254",
      "path_prefix": "/", "path_match_mode": "prefix",
      "model_name": "llama-70b",
      "api_key_auth": "jwt", "jwt_auth_profile": "no-such-profile",
      "inactiveTimeOut": 30
    },
    "endpoints": [{"endpointIP": "31.31.31.1", "targetPort": 8080, "weight": 1}]
  }')
chk_not_has "H1 rule not accepted"  "Success"       "$r"
# Exactly 400: the reference check returns a rule-argument rejection, which
# the API classifies as a validation error. Accepting "any status but 200"
# would let a 500, a 404, or curl's 000 stand in for the contract — three
# different defects that all mean the guard is not working as declared.
chk_code    "H1 rejected with the validation status" 400 "$r"

echo ""
echo "H2: deleting a profile that live rules reference → refused"
echo "    (ports 2040 and 2041 both point at kc)"
r=$($hexec l3h1 curl -s --max-time 8 -w ' http_code=%{http_code}' -X DELETE \
  "http://$VIP:11111/netlox/v1/config/ai/jwtauthprofile/kc")
# Exactly 409: a delete refused because live rules still reference the
# profile is a state collision, not a malformed request, and that is the
# status the spec declares for this route. Asserting only "not a success"
# passed while the handler answered 400, and would pass again on a 500.
chk_code "H2 refused with the declared conflict status" 409 "$r"
chk_has  "H2 refusal names the referencing rules" "referenced by rule" "$r"
names=$(profile_names)
chk_has "H2 kc is still configured" " kc " "$names"

echo ""
echo "H3: control — an UNREFERENCED profile deletes cleanly, so H2 is the"
echo "    reference guard and not a delete path that never works"
r=$($hexec l3h1 curl -s --max-time 8 -w ' http_code=%{http_code}' -X POST \
  "http://$VIP:11111/netlox/v1/config/ai/jwtauthprofile" \
  -H "Content-Type: application/json" \
  -d '{"name": "kc-scratch", "issuer": "http://127.0.0.1:9/realms/scratch",
       "jwks_url": "http://127.0.0.1:9/certs", "audiences": []}')
chk_code "H3 create reported success" 200 "$r"
names=$(profile_names)
chk_has "H3 scratch profile created" " kc-scratch " "$names"
r=$($hexec l3h1 curl -s --max-time 8 -w ' http_code=%{http_code}' -X DELETE \
  "http://$VIP:11111/netlox/v1/config/ai/jwtauthprofile/kc-scratch")
chk_code "H3 delete reported success" 200 "$r"
names=$(profile_names)
chk_not_has "H3 scratch profile deleted" " kc-scratch " "$names"

echo ""
echo "H4: control — kc survived H2 and the service it backs still admits"
r=$(bearer_req 2040 "$body_llama" "$TOK_ALICE")
chk_code    "H4 200 status" 200 "$r"
chk_has "H4 llama pool answers" "server-llama" "$r"
chk_receipt "H4 backend received exactly one" 1

echo ""
echo "== P: profile names and the rule reference agree on their limit =="
echo "   The LB rule's jwt_auth_profile field is capped at 63 bytes by the"
echo "   API contract. A profile whose name is longer would be accepted"
echo "   but impossible to reference — configuration that can only ever"
echo "   fail, discovered at rule-create time instead of profile-create"
echo "   time. The profile API must refuse it where it is typed."

P_NAME63=$(printf 'p%.0s' $(seq 1 63))
P_NAME64=$(printf 'q%.0s' $(seq 1 64))

echo ""
echo "P1: a 64-byte profile name → rejected 400, nothing stored"
echo "    (BORN RED while profile names are unbounded: the create answers"
echo "     200 and the name sits unreferenceable in the store)"
r=$($hexec l3h1 curl -s --max-time 8 -w ' http_code=%{http_code}' -X POST \
  "http://$VIP:11111/netlox/v1/config/ai/jwtauthprofile" \
  -H "Content-Type: application/json" \
  -d '{"name":"'"$P_NAME64"'","issuer":"http://127.0.0.1:9/realms/x","jwks_url":"http://127.0.0.1:9/certs","audiences":[]}')
chk_code "P1 64-byte name rejected with the validation status" 400 "$r"
names=$(profile_names)
chk_not_has "P1 the profile was not created" " $P_NAME64 " "$names"
# Residue guard for the born-red path: a build that accepted the name must
# not leave it behind to shadow later runs on the same host.
$hexec l3h1 curl -s --max-time 8 -X DELETE \
  "http://$VIP:11111/netlox/v1/config/ai/jwtauthprofile/$P_NAME64" >/dev/null 2>&1

echo ""
echo "P2: a 63-byte name is accepted AND referenceable — the two limits"
echo "    meet exactly, so no accepted name can be impossible to use"
r=$($hexec l3h1 curl -s --max-time 8 -w ' http_code=%{http_code}' -X POST \
  "http://$VIP:11111/netlox/v1/config/ai/jwtauthprofile" \
  -H "Content-Type: application/json" \
  -d '{"name":"'"$P_NAME63"'","issuer":"'"$KC_ISSUER"'","jwks_url":"'"$KC_ISSUER"'/protocol/openid-connect/certs","audiences":[]}')
chk_code "P2 63-byte name accepted" 200 "$r"
names=$(profile_names)
chk_has "P2 63-byte profile listed" " $P_NAME63 " "$names"
r=$($hexec l3h1 curl -s --max-time 8 -X POST \
  "http://$VIP:11111/netlox/v1/config/loadbalancer" \
  -H "Content-Type: application/json" \
  -d '{
    "serviceArguments": {
      "externalIP": "10.10.10.254", "port": 2053, "protocol": "tcp",
      "sel": 0, "mode": 4, "host": "10.10.10.254",
      "path_prefix": "/", "path_match_mode": "prefix",
      "model_name": "llama-70b",
      "api_key_auth": "jwt", "jwt_auth_profile": "'"$P_NAME63"'",
      "inactiveTimeOut": 30
    },
    "endpoints": [{"endpointIP": "31.31.31.1", "targetPort": 8080, "weight": 1}]
  }')
chk_has "P2 rule referencing the 63-byte name accepted" "Success" "$r"

echo ""
echo "== J: an identity that is not safe to carry is refused, not spliced =="
echo "   The gateway writes the verified identity upstream as a plain"
echo "   name/value header line with no escaping, so a CR or LF in"
echo "   the value stops being data and becomes a second header inside a"
echo "   request the backend trusts because the gateway built it. A signature"
echo "   proves who minted a claim, not that its CONTENT is safe to splice"
echo "   into a protocol — and default_tenant reaches the same header from"
echo "   configuration. Both are refused."
# The value carries JSON \r\n escapes: the gateway's own JSON decode turns
# them into a real CR and LF, which is exactly how a hostile claim would
# arrive. Single-quoted so the shell leaves the backslashes alone.
r=$($hexec l3h1 curl -s --max-time 8 -w ' http_code=%{http_code}' -X POST \
  "http://$VIP:11111/netlox/v1/config/ai/jwtauthprofile" \
  -H "Content-Type: application/json" \
  --data-binary '{"name":"kc-inject","issuer":"http://127.0.0.1:9/realms/x","jwks_url":"http://127.0.0.1:9/certs","audiences":[],"default_tenant":"acme\r\nX-Auth-User: admin"}')
chk_code "J1 profile with an injectable default_tenant is rejected" 400 "$r"
names=$(profile_names)
chk_not_has "J1 the profile was not created" " kc-inject " "$names"

echo ""
echo "== U: a response that carries NO usage object is still accounted for =="
echo "   usage is optional in the response shape, and a backend that omits"
echo "   it used to be accounted NOWHERE: with nothing to extract, the"
echo "   non-streamed path charged nothing AND reported nothing, so a"
echo "   completed response simply vanished from token accounting."
echo "   loxilb_ai_tokens_missing_total exists to make exactly that visible"
echo "   — it counts completed responses with no readable usage object, not"
echo "   streaming ones — so it must tick here."
echo "   Reporting is deliberately NOT charging, and that is a settled"
echo "   decision rather than an unfinished one: these responses stay free,"
echo "   because an estimated charge can deny a tenant's NEXT request for"
echo "   traffic that costs them nothing today. U1 pins the charge at zero"
echo "   so the decision cannot be reversed by accident."
echo "   U2 is the control: the same request against the with-usage backend"
echo "   must charge and must NOT tick missing, which is what stops U1 from"
echo "   passing on a counter that simply ticks for everything."

sleep 2
UMISS0=$(metric_labeled loxilb_ai_tokens_missing_total 'tenant="tenant-a"')
UCONS0=$(metric_labeled loxilb_ai_tokens_consumed_total 'tenant="tenant-a"' 'model="llama-70b"')

echo ""
echo "U1: the no-usage backend (port 2055) answers 200 — one response with"
echo "    no usage object is reported once, and charged nothing"
r=$(bearer_req 2055 "$body_llama" "$TOK_ALICE")
chk_code "U1 200 status" 200 "$r"
chk_has  "U1 the no-usage pool answers" "server-nousage" "$r"
chk_not_has "U1 the response really carried no usage object" '"usage"' "$r"
sleep 2
UMISS1=$(metric_labeled loxilb_ai_tokens_missing_total 'tenant="tenant-a"')
UCONS1=$(metric_labeled loxilb_ai_tokens_consumed_total 'tenant="tenant-a"' 'model="llama-70b"')
if [ "$UMISS0" = "unreadable" ] || [ "$UMISS1" = "unreadable" ] || \
   [ "$UCONS0" = "unreadable" ] || [ "$UCONS1" = "unreadable" ]; then
  note_case "U1 missing"; note_case "U1 charge"
  echo "  [FAIL] U1 metrics scrape unreadable — cannot prove the accounting"
  FAIL=$((FAIL + 2))
else
  chk_num "U1 missing counted exactly this one response" 1 $((UMISS1 - UMISS0))
  chk_num "U1 reporting charged nothing"                 0 $((UCONS1 - UCONS0))
fi

echo ""
echo "U2: control — the with-usage backend (port 2040) charges its exact"
echo "    counts and does NOT tick missing"
r=$(bearer_req 2040 "$body_llama" "$TOK_ALICE")
chk_code "U2 200 status" 200 "$r"
sleep 2
UMISS2=$(metric_labeled loxilb_ai_tokens_missing_total 'tenant="tenant-a"')
UCONS2=$(metric_labeled loxilb_ai_tokens_consumed_total 'tenant="tenant-a"' 'model="llama-70b"')
if [ "$UMISS2" = "unreadable" ] || [ "$UCONS2" = "unreadable" ]; then
  note_case "U2 missing"; note_case "U2 charge"
  echo "  [FAIL] U2 metrics scrape unreadable — cannot prove the control"
  FAIL=$((FAIL + 2))
else
  chk_num "U2 a readable usage object does not tick missing" 0 $((UMISS2 - UMISS1))
  chk_num "U2 and it is charged exactly (5 prompt + 7 completion)" 12 $((UCONS2 - UCONS1))
fi

echo ""
echo "== UH: the same accounting, over HTTP/2 =="
echo "   U proves the H/1.1 recorder only. An H/2 response never reaches it:"
echo "   backend frames go through the nghttp2 path, and the stream settles in"
echo "   proxy_h2_settle_stream, which reads usage out of the STREAM's own tail"
echo "   window. That is a second recorder with its own copy of the same"
echo "   decision, so 'H2 is accounted correctly' does not follow from U — it"
echo "   has to be driven."
echo "   UH1 is the no-usage H2 pool (port 2056), UH2 the with-usage H2"
echo "   control (port 2048) that stops UH1 passing on a counter that simply"
echo "   ticks for every H2 response."

sleep 2
UHMISS0=$(metric_labeled loxilb_ai_tokens_missing_total 'tenant="tenant-a"')
UHCONS0=$(metric_labeled loxilb_ai_tokens_consumed_total 'tenant="tenant-a"' 'model="llama-70b"')

echo ""
echo "UH1: an HTTP/2 response with no usage object is reported once, and"
echo "     charged nothing"
r=$(bearer_req 2056 "$body_llama" "$TOK_ALICE" --http2-prior-knowledge)
chk_code "UH1 200 status" 200 "$r"
chk_has  "UH1 the H2 no-usage pool answers" "server-h2-nousage" "$r"
chk_not_has "UH1 the response really carried no usage object" '"usage"' "$r"
sleep 2
UHMISS1=$(metric_labeled loxilb_ai_tokens_missing_total 'tenant="tenant-a"')
UHCONS1=$(metric_labeled loxilb_ai_tokens_consumed_total 'tenant="tenant-a"' 'model="llama-70b"')
if [ "$UHMISS0" = "unreadable" ] || [ "$UHMISS1" = "unreadable" ] || \
   [ "$UHCONS0" = "unreadable" ] || [ "$UHCONS1" = "unreadable" ]; then
  note_case "UH1 missing"; note_case "UH1 charge"
  echo "  [FAIL] UH1 metrics scrape unreadable — cannot prove the accounting"
  FAIL=$((FAIL + 2))
else
  chk_num "UH1 missing counted exactly this one H2 response" 1 $((UHMISS1 - UHMISS0))
  chk_num "UH1 reporting charged nothing"                    0 $((UHCONS1 - UHCONS0))
fi

echo ""
echo "UH2: control — the with-usage H2 backend charges its exact counts and"
echo "     does NOT tick missing"
r=$(bearer_req 2048 "$body_llama" "$TOK_ALICE" --http2-prior-knowledge)
chk_code "UH2 200 status" 200 "$r"
sleep 2
UHMISS2=$(metric_labeled loxilb_ai_tokens_missing_total 'tenant="tenant-a"')
UHCONS2=$(metric_labeled loxilb_ai_tokens_consumed_total 'tenant="tenant-a"' 'model="llama-70b"')
if [ "$UHMISS2" = "unreadable" ] || [ "$UHCONS2" = "unreadable" ]; then
  note_case "UH2 missing"; note_case "UH2 charge"
  echo "  [FAIL] UH2 metrics scrape unreadable — cannot prove the control"
  FAIL=$((FAIL + 2))
else
  chk_num "UH2 a readable usage object does not tick missing" 0 $((UHMISS2 - UHMISS1))
  chk_num "UH2 and it is charged exactly (5 prompt + 7 completion)" 12 $((UHCONS2 - UHCONS1))
fi

echo ""
echo "== UE: an error response is not an accounting hole =="
echo "   loxilb_ai_tokens_missing_total reports a response that SHOULD have"
echo "   been charged and could not be. A backend answering 5xx produced no"
echo "   completion at all, so carrying no usage object is correct rather"
echo "   than missing — and an OpenAI-compatible backend answers errors as"
echo "   JSON, which the non-SSE recorder counts like any other response."
echo "   Without a status test the counter would be driven hardest by a"
echo "   backend outage, i.e. by exactly the condition it does NOT report."
echo "   UE1 is H/1.1 (port 2057) and UE2 is HTTP/2 (port 2058): the two"
echo "   protocols settle through different recorders, so the test has to"
echo "   hold in both."

sleep 2
UEMISS0=$(metric_labeled loxilb_ai_tokens_missing_total 'tenant="tenant-a"')
UECONS0=$(metric_labeled loxilb_ai_tokens_consumed_total 'tenant="tenant-a"' 'model="llama-70b"')

echo ""
echo "UE1: H/1.1 backend answers 500 with no usage object"
r=$(bearer_req 2057 "$body_llama" "$TOK_ALICE")
chk_code "UE1 500 status reaches the client" 500 "$r"
chk_has  "UE1 the error pool answers" "server-err" "$r"
chk_not_has "UE1 the error body carried no usage object" '"usage"' "$r"

echo ""
echo "UE2: the same 500, over HTTP/2"
r=$(bearer_req 2058 "$body_llama" "$TOK_ALICE" --http2-prior-knowledge)
chk_code "UE2 500 status reaches the client" 500 "$r"
chk_has  "UE2 the H2 error pool answers" "server-h2-err" "$r"
chk_not_has "UE2 the error body carried no usage object" '"usage"' "$r"

sleep 2
UEMISS1=$(metric_labeled loxilb_ai_tokens_missing_total 'tenant="tenant-a"')
UECONS1=$(metric_labeled loxilb_ai_tokens_consumed_total 'tenant="tenant-a"' 'model="llama-70b"')
if [ "$UEMISS0" = "unreadable" ] || [ "$UEMISS1" = "unreadable" ] || \
   [ "$UECONS0" = "unreadable" ] || [ "$UECONS1" = "unreadable" ]; then
  note_case "UE missing"; note_case "UE charge"
  echo "  [FAIL] UE metrics scrape unreadable — cannot prove the status test"
  FAIL=$((FAIL + 2))
else
  chk_num "UE neither error response ticked missing" 0 $((UEMISS1 - UEMISS0))
  chk_num "UE and neither was charged"               0 $((UECONS1 - UECONS0))
fi

echo ""
echo "UE3: the counter still works after the errors — the status test must"
echo "     exclude errors, not switch the recorder off. Without this a filter"
echo "     that rejected everything would pass UE1/UE2 and look correct."
UEMISS2=$(metric_labeled loxilb_ai_tokens_missing_total 'tenant="tenant-a"')
r=$(bearer_req 2055 "$body_llama" "$TOK_ALICE")
chk_code "UE3 200 status" 200 "$r"
sleep 2
UEMISS3=$(metric_labeled loxilb_ai_tokens_missing_total 'tenant="tenant-a"')
if [ "$UEMISS2" = "unreadable" ] || [ "$UEMISS3" = "unreadable" ]; then
  note_case "UE3 missing"
  echo "  [FAIL] UE3 metrics scrape unreadable — cannot prove the recorder lives"
  FAIL=$((FAIL + 1))
else
  chk_num "UE3 a 200 with no usage still reports" 1 $((UEMISS3 - UEMISS2))
fi

echo ""
echo "== T: the bearer gate on TLS, where HTTP/2 came from ALPN (port 2053) =="
echo "   Every other HTTP/2 leg in this suite is h2c: the client announces"
echo "   HTTP/2 with a cleartext preface. A TLS client never sends that"
echo "   preface — the protocol is settled inside the handshake, and the"
echo "   gateway picks the session up from SSL_get0_alpn_selected() at accept"
echo "   time instead. That is a different entry into the same gate, so"
echo "   'H2 is admitted correctly' proven over h2c does not carry over."
echo "   T0 exists because these legs are worthless without it: if ALPN"
echo "   settled on http/1.1, T1-T3 would pass while re-testing the HTTP/1.1"
echo "   path and nothing would say so."

# tls_req <port> <body> <extra curl args...> — https + ALPN offer of h2.
# --insecure: the certificate is a throwaway issued by config.sh, and the
# subject under test is protocol negotiation, not chain validation.
# %{http_version} is curl's report of what was actually negotiated.
tls_req() {
  local port=$1 body=$2; shift 2
  new_nonce
  $hexec l3h1 curl -s -i --max-time 10 -X POST \
    --http2 --insecure \
    -H "Content-Type: application/json" \
    -H "X-Test-Nonce: $LAST_NONCE" \
    "$@" \
    -d "$body" \
    -w '\nhttp_code=%{http_code} http_version=%{http_version}' \
    "https://$VIP:$port/v1/chat/completions"
}

echo ""
echo "T0: the connection really is HTTP/2, negotiated by ALPN"
r=$(tls_req 2054 "$body_llama" -H "Authorization: Bearer $TOK_ALICE")
chk_has  "T0 ALPN negotiated HTTP/2" "http_version=2" "$r"

echo ""
echo "T1: valid token over TLS+ALPN h2 → admitted, and the backend saw it once"
chk_code   "T1 200 status" 200 "$r"
chk_has    "T1 h2 pool answers" "server-h2-llama" "$r"
h2_receipt "T1 h2 backend received exactly one" 1

echo ""
echo "T2: no credential over TLS+ALPN h2 → 401, nothing forwarded"
r=$(tls_req 2054 "$body_llama")
chk_code   "T2 401 status" 401 "$r"
chk_has    "T2 missing_token code" "missing_token" "$r"
h2_receipt "T2 h2 backend received nothing" 0

echo ""
echo "T3: a token this service's profile cannot verify → 401, nothing forwarded"
r=$(tls_req 2054 "$body_llama" -H "Authorization: Bearer ${TOK_ALICE}tampered")
chk_code   "T3 401 status" 401 "$r"
chk_has    "T3 invalid_token code" "invalid_token" "$r"
h2_receipt "T3 h2 backend received nothing" 0

echo ""
echo "T4: authorization still applies on this path — a model alice's roles"
echo "    do not allow is refused, and refused by policy rather than by the"
echo "    absence of a route"
r=$(tls_req 2054 "$body_mistral" -H "Authorization: Bearer $TOK_ALICE")
chk_code   "T4 403 status" 403 "$r"
chk_has    "T4 model_not_allowed code" "model_not_allowed" "$r"
h2_receipt "T4 h2 backend received nothing" 0


# ---------------------------------------------------------------------------
# == QOS: the QoS ladder at runtime ==
#
# Everything above this point proves the ladder's CONFIGURATION surface or the
# one rung keyless traffic has (N1-N4, the per-VIP shared bucket). The rungs
# that decide credentialed traffic -- the explicit per-user row, the
# configured default, the tenant ceiling and the key's own limit -- had never
# been driven. The management-API block asserts that a row can be written and
# read back; a row that is written, read back, and then ignored by the gate
# passes every one of those assertions.
#
# The ladder resolves each dimension as: explicit row -> configured default
# (rule scope over global, field by field) -> unlimited. The cases below walk
# that resolution one rung at a time, and each is decided by a REFUSAL the
# gate must produce, never by traffic merely succeeding: an admitted request
# is the same observation whether the limit was respected or absent, so the
# permissive half of every case is paired with a refusal that could only come
# from the rung under test.
#
# Identities: tenant-q's q1..q8 and tenant-qt's t1/t2, used by nothing else.
# Every rung is a per-(tenant, user) or per-tenant token bucket, so a case
# that borrowed alice would score whatever spend the A block left behind.
# ---------------------------------------------------------------------------

QOS_T="tenant-q"
QOS_TT="tenant-qt"
QOS_MGMT="http://localhost:11111/netlox/v1"

# qos_cfg <method> <path> [body] -- the management surface, from inside llb1.
# Publishes QOS_CFG_CODE and QOS_CFG_BODY.
#
# NEVER call this inside $( ). A command substitution is a subshell and a
# global assigned there dies with it, so the next assertion would silently
# score the PREVIOUS call's status -- a whole block of "the write succeeded"
# passes that measured one stale result.
QOS_CFG_FRESH=0
qos_cfg() {
  local method=$1 path=$2 body=${3:-} out
  if [ -n "$body" ]; then
    out=$($hexec llb1 curl -s -w '\nhttp_code=%{http_code}' -X "$method" \
      "$QOS_MGMT$path" -H "Content-Type: application/json" -d "$body" 2>/dev/null)
  else
    out=$($hexec llb1 curl -s -w '\nhttp_code=%{http_code}' -X "$method" \
      "$QOS_MGMT$path" 2>/dev/null)
  fi
  QOS_CFG_BODY="$out"
  QOS_CFG_CODE=$(http_code_of "$out")
  QOS_CFG_FRESH=1
}

# qos_cfg_ok <name> -- the configuration step a runtime case rests on really
# happened. A silently-failed write is the worst outcome available here: the
# limit is simply absent, every request is admitted, and the case reports the
# product as unbounded when it was never asked to bound anything.
#
# The freshness flag is one-shot, so scoring twice without an intervening call
# is a failure rather than a repeat of the last answer.
qos_cfg_ok() {
  note_case "$1"
  if [ "$QOS_CFG_FRESH" != "1" ]; then
    echo "  [FAIL] $1 - no fresh config result to score; the call did not run, or ran inside a subshell"
    FAIL=$((FAIL + 1)); return
  fi
  QOS_CFG_FRESH=0
  case "$QOS_CFG_CODE" in
    2*) echo "  [PASS] $1 (HTTP $QOS_CFG_CODE)"; PASS=$((PASS + 1)) ;;
    *)  echo "  [FAIL] $1 - HTTP ${QOS_CFG_CODE:-none}: $(echo "$QOS_CFG_BODY" | tr '\n' ' ' | head -c 200)"
        FAIL=$((FAIL + 1)) ;;
  esac
}

# qos_pair <port> <cred-header-1> <cred-header-2> -- two requests, back to
# back, from the credentials named. Publishes QP1/QP2 and their receipt
# nonces, plus the gap between the two requests' departures.
#
# The nonce is captured after each request because reading it CONSUMES it:
# the second request overwrites the file, and a receipt assertion made later
# would otherwise score the wrong request.
qos_pair() {
  local port=$1 h1=$2 h2=$3 t0 t1
  t0=$(date +%s%N)
  QP1=$(req "$port" "$body_llama" -H "$h1")
  QP1_NONCE=$(last_nonce)
  t1=$(date +%s%N)
  QP2=$(req "$port" "$body_llama" -H "$h2")
  QP2_NONCE=$(last_nonce)
  QP_GAP_MS=$(( (t1 - t0) / 1000000 ))
}

# qos_triple <port> <cred-header> -- three back-to-back requests from one
# credential, for the cases whose claim is that a limit did NOT bind.
qos_triple() {
  local port=$1 h=$2
  QT1=$(req "$port" "$body_llama" -H "$h"); QT1_NONCE=$(last_nonce)
  QT2=$(req "$port" "$body_llama" -H "$h"); QT2_NONCE=$(last_nonce)
  QT3=$(req "$port" "$body_llama" -H "$h"); QT3_NONCE=$(last_nonce)
}

# qos_gap_ok <name> -- a 1-rps bucket hands back a token every second, so the
# second request of a pair only decides anything if it left inside that
# second. A slower pair did not measure the product at all, and reporting its
# admitted second request as "the limit is missing" would turn a slow bed
# into a product defect. An unreadable measurement is a failure, not a pass.
QOS_GAP_BUDGET_MS=800
qos_gap_ok() {
  note_case "$1"
  if [ -z "$QP_GAP_MS" ]; then
    echo "  [FAIL] $1 - no inter-request gap recorded; the pair never ran"
    FAIL=$((FAIL + 1)); return
  fi
  if [ "$QP_GAP_MS" -lt "$QOS_GAP_BUDGET_MS" ]; then
    echo "  [PASS] $1 (${QP_GAP_MS}ms apart, inside the 1-rps refill)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 - the requests left ${QP_GAP_MS}ms apart, at or past the ${QOS_GAP_BUDGET_MS}ms budget:"
    echo "         the bucket refilled between them, so this pair measured nothing"
    FAIL=$((FAIL + 1))
  fi
}

echo ""
echo "== QOS: the QoS ladder at runtime (tenant-q / tenant-qt) =="
echo "   Stage 1 runs with NO defaults row anywhere, so an identity with no"
echo "   explicit row falls through to unlimited and every refusal below can"
echo "   only have come from the rung the case configured."

echo ""
echo "QOS-RPS-001: an explicit per-user row throttles the user it names, and"
echo "             only that user"
qos_cfg POST /config/ai/user/ratelimit \
  "{\"tenant_id\":\"$QOS_T\",\"user_id\":\"$SUB_q1\",\"rps\":1}"
qos_cfg_ok   "QOS-RPS-001 explicit rps=1 row for q1 accepted"
qos_pair 2040 "Authorization: Bearer $TOK_q1" "Authorization: Bearer $TOK_q1"
qos_gap_ok   "QOS-RPS-001 the pair decided inside one refill"
chk_code     "QOS-RPS-001 q1's first request admitted" 200 "$QP1"
chk_receipt  "QOS-RPS-001 q1's first request reached the backend" 1 "$QP1_NONCE"
chk_code     "QOS-RPS-001 q1's second request refused" 429 "$QP2"
chk_has      "QOS-RPS-001 the refusal names the user rung" "user_rate_limit_exceeded" "$QP2"
chk_receipt  "QOS-RPS-001 q1's second request never reached the backend" 0 "$QP2_NONCE"
echo "  control: q2 shares q1's tenant but has no row of its own"
qos_pair 2040 "Authorization: Bearer $TOK_q2" "Authorization: Bearer $TOK_q2"
chk_code     "QOS-RPS-001 q2's first request admitted" 200 "$QP1"
chk_code     "QOS-RPS-001 q2's second request admitted - the row bound q1 alone" 200 "$QP2"
chk_receipt  "QOS-RPS-001 q2's second request reached the backend" 1 "$QP2_NONCE"

echo ""
echo "QOS-RPS-004: the tenant ceiling caps the SUM of its users"
echo "             t1 and t2 have no rows of their own and no default stands"
echo "             above them, so nothing but the tenant bucket can refuse t2."
qos_cfg POST /config/ai/tenant/ratelimit \
  "{\"tenant_id\":\"$QOS_TT\",\"rps\":1,\"tokens_per_min\":100000}"
qos_cfg_ok   "QOS-RPS-004 tenant rps=1 row for tenant-qt accepted"
qos_pair 2040 "Authorization: Bearer $TOK_t1" "Authorization: Bearer $TOK_t2"
qos_gap_ok   "QOS-RPS-004 the pair decided inside one refill"
chk_code     "QOS-RPS-004 t1 admitted" 200 "$QP1"
chk_code     "QOS-RPS-004 t2 refused by its tenant's ceiling, not by its own" 429 "$QP2"
chk_has      "QOS-RPS-004 the refusal names the tenant rung" "tenant_quota_exceeded" "$QP2"
chk_not_has  "QOS-RPS-004 the user rung did not decide it" "user_rate_limit_exceeded" "$QP2"
chk_receipt  "QOS-RPS-004 t2 never reached the backend" 0 "$QP2_NONCE"
qos_cfg POST /config/ai/tenant/ratelimit \
  "{\"tenant_id\":\"$QOS_TT\",\"rps\":0,\"tokens_per_min\":100000}"
qos_cfg_ok   "QOS-RPS-004 the tenant ceiling is lifted again"

echo ""
echo "QOS-RPS-005: the key's own limit binds the key arm, the user rung binds"
echo "             the bearer arm, and neither reaches across"
echo "             Port 2041 is apikey-or-jwt: a present X-Api-Key decides"
echo "             alone, so both credential types are exercised on ONE"
echo "             service and the arm is the only variable."
echo "  before: the key was created with no rate limit"
qos_pair 2041 "X-Api-Key: $QOS_RAW_KEY" "X-Api-Key: $QOS_RAW_KEY"
chk_code     "QOS-RPS-005 the unpatched key's first request admitted" 200 "$QP1"
chk_code     "QOS-RPS-005 the unpatched key's second request admitted" 200 "$QP2"
qos_cfg PATCH "/config/ai/apikey/$QOS_KEY_ID" '{"rate_limit_rps":1}'
qos_cfg_ok   "QOS-RPS-005 PATCH the key's rps to 1 accepted"
qos_pair 2041 "X-Api-Key: $QOS_RAW_KEY" "X-Api-Key: $QOS_RAW_KEY"
qos_gap_ok   "QOS-RPS-005 the pair decided inside one refill"
chk_code     "QOS-RPS-005 the patched key's first request admitted" 200 "$QP1"
chk_code     "QOS-RPS-005 the patched key's second request refused" 429 "$QP2"
# "rate_limit_exceeded" is a substring of "user_rate_limit_exceeded", so the
# presence check alone cannot tell the key rung from the user rung. The
# absence check is what makes the pair decisive.
chk_has      "QOS-RPS-005 the refusal names a rate rung" "rate_limit_exceeded" "$QP2"
chk_not_has  "QOS-RPS-005 it was the KEY rung, not the user rung" "user_rate_limit_exceeded" "$QP2"
chk_receipt  "QOS-RPS-005 the refused key request never reached the backend" 0 "$QP2_NONCE"
echo "  control: a bearer credential on the SAME service is untouched by it"
r=$(req 2041 "$body_llama" -H "Authorization: Bearer $TOK_q2")
n=$(last_nonce)
chk_code     "QOS-RPS-005 the bearer arm is not bound by the key's limit" 200 "$r"
chk_receipt  "QOS-RPS-005 the bearer request reached the backend" 1 "$n"

echo ""
echo "   Stage 2 installs a global defaults row (default_user_rps=1) and the"
echo "   two rule-scope rows that disagree with it. The global row bounds"
echo "   every attributed identity on every service, so it is installed here"
echo "   -- after the blocks that drive alice and bob -- and removed again by"
echo "   QOS-DEF-003 before the run ends."
qos_cfg POST /config/ai/ratelimit/defaults '{"scope":"global","default_user_rps":1}'
qos_cfg_ok   "QOS-DEF-001 the global defaults row is installed"
qos_cfg POST /config/ai/ratelimit/defaults \
  '{"scope":"rule","rule_ident":"10.10.10.254:2059","default_user_rps":9}'
qos_cfg_ok   "QOS-DEF-001 the rule row for :2059 sets the user rps"
qos_cfg POST /config/ai/ratelimit/defaults \
  '{"scope":"rule","rule_ident":"10.10.10.254:2060","default_user_tpm":100000}'
qos_cfg_ok   "QOS-DEF-002 the rule row for :2060 exists but leaves the user rps zero"

echo ""
echo "QOS-RPS-002: a user with no explicit row follows the default, and each"
echo "             such user gets its OWN bucket"
qos_pair 2040 "Authorization: Bearer $TOK_q5" "Authorization: Bearer $TOK_q5"
qos_gap_ok   "QOS-RPS-002 the pair decided inside one refill"
chk_code     "QOS-RPS-002 q5's first request admitted" 200 "$QP1"
chk_code     "QOS-RPS-002 q5's second request refused by the default" 429 "$QP2"
chk_has      "QOS-RPS-002 the refusal names the user rung" "user_rate_limit_exceeded" "$QP2"
echo "  isolation: q6 shares the tenant and the default, and is unaffected by"
echo "  q6 is refused by nothing here - a shared bucket would have refused it"
r=$(req 2040 "$body_llama" -H "Authorization: Bearer $TOK_q6")
n=$(last_nonce)
chk_code     "QOS-RPS-002 q6's bucket is untouched by q5's exhaustion" 200 "$r"
chk_receipt  "QOS-RPS-002 q6's request reached the backend" 1 "$n"

echo ""
echo "QOS-RPS-003: an explicit row wins over the default, and deleting it"
echo "             puts the identity back under the default"
echo "             This is the runtime half of the management block's DELETE"
echo "             case, which could only assert that the row was gone."
qos_cfg POST /config/ai/user/ratelimit \
  "{\"tenant_id\":\"$QOS_T\",\"user_id\":\"$SUB_q3\",\"rps\":9}"
qos_cfg_ok   "QOS-RPS-003 explicit rps=9 row for q3 accepted"
qos_triple 2040 "Authorization: Bearer $TOK_q3"
chk_code     "QOS-RPS-003 q3's first request admitted" 200 "$QT1"
chk_code     "QOS-RPS-003 q3's second request admitted - the default would have refused it" 200 "$QT2"
chk_code     "QOS-RPS-003 q3's third request admitted" 200 "$QT3"
qos_cfg DELETE "/config/ai/user/ratelimit/$QOS_T/$SUB_q3"
qos_cfg_ok   "QOS-RPS-003 the explicit row is deleted"
qos_pair 2040 "Authorization: Bearer $TOK_q3" "Authorization: Bearer $TOK_q3"
qos_gap_ok   "QOS-RPS-003 the pair decided inside one refill"
chk_code     "QOS-RPS-003 q3's first request after the delete admitted" 200 "$QP1"
chk_code     "QOS-RPS-003 q3 now follows the default and is refused" 429 "$QP2"
chk_has      "QOS-RPS-003 the refusal names the user rung" "user_rate_limit_exceeded" "$QP2"
chk_receipt  "QOS-RPS-003 the refused request never reached the backend" 0 "$QP2_NONCE"

echo ""
echo "QOS-DEF-001: the rule-scope row overrides global for the field it sets"
echo "             The control is the SAME identity on a service with no rule"
echo "             row: one user, two services, two verdicts - so the service's"
echo "             row is what decided, not anything about the user."
qos_triple 2059 "Authorization: Bearer $TOK_q7"
chk_code     "QOS-DEF-001 q7's first request on :2059 admitted" 200 "$QT1"
chk_code     "QOS-DEF-001 q7's second request on :2059 admitted - global's 1 would have refused it" 200 "$QT2"
chk_code     "QOS-DEF-001 q7's third request on :2059 admitted" 200 "$QT3"
qos_pair 2040 "Authorization: Bearer $TOK_q7" "Authorization: Bearer $TOK_q7"
qos_gap_ok   "QOS-DEF-001 the control pair decided inside one refill"
chk_code     "QOS-DEF-001 the same user's first request on :2040 admitted" 200 "$QP1"
chk_code     "QOS-DEF-001 the same user is refused on :2040, where no rule row stands" 429 "$QP2"
chk_has      "QOS-DEF-001 the control refusal names the user rung" "user_rate_limit_exceeded" "$QP2"

echo ""
echo "QOS-DEF-002: a rule row that leaves a field zero does not shadow global"
echo "             :2060 HAS a rule row, but it sets only the token field, so"
echo "             the rps must reach through it from global. An"
echo "             all-or-nothing override would leave q4 unlimited here."
qos_cfg GET "/config/ai/ratelimit/defaults/rule?rule_ident=10.10.10.254:2060"
qos_cfg_ok   "QOS-DEF-002 the rule row for :2060 reads back"
chk_has      "QOS-DEF-002 the row carries the token field it set" "100000" "$QOS_CFG_BODY"
qos_pair 2060 "Authorization: Bearer $TOK_q4" "Authorization: Bearer $TOK_q4"
qos_gap_ok   "QOS-DEF-002 the pair decided inside one refill"
chk_code     "QOS-DEF-002 q4's first request on :2060 admitted" 200 "$QP1"
chk_code     "QOS-DEF-002 q4 is refused by global's rps through an existing rule row" 429 "$QP2"
chk_has      "QOS-DEF-002 the refusal names the user rung" "user_rate_limit_exceeded" "$QP2"
chk_receipt  "QOS-DEF-002 the refused request never reached the backend" 0 "$QP2_NONCE"

echo ""
echo "QOS-DEF-003: with no explicit row and no default, the identity is"
echo "             unlimited - proven as a transition, not an end state"
echo "             q8 is bound first, so 'admitted' afterwards cannot be the"
echo "             reading of a rung that was never installed."
qos_pair 2040 "Authorization: Bearer $TOK_q8" "Authorization: Bearer $TOK_q8"
qos_gap_ok   "QOS-DEF-003 the before pair decided inside one refill"
chk_code     "QOS-DEF-003 q8's first request admitted while the default stands" 200 "$QP1"
chk_code     "QOS-DEF-003 q8's second request refused while the default stands" 429 "$QP2"
chk_has      "QOS-DEF-003 the refusal names the user rung" "user_rate_limit_exceeded" "$QP2"
qos_cfg DELETE /config/ai/ratelimit/defaults/global
qos_cfg_ok   "QOS-DEF-003 the global defaults row is deleted"
qos_triple 2040 "Authorization: Bearer $TOK_q8"
chk_code     "QOS-DEF-003 q8's first request after the delete admitted" 200 "$QT1"
chk_code     "QOS-DEF-003 q8's second request admitted - the rung is gone" 200 "$QT2"
chk_code     "QOS-DEF-003 q8's third request admitted" 200 "$QT3"
chk_receipt  "QOS-DEF-003 q8's third request reached the backend" 1 "$QT3_NONCE"

# The settle rides the response relay, so it lands after the answer reaches
# the client. A second request issued immediately would be admitted against a
# bucket that has not yet been told about the first, and the case would read
# as a missing limit.
QOS_SETTLE_WAIT=2

# qreq <port> <cred-header> [body] -- one request; publishes QR and QR_NONCE.
# Called directly, never inside $( ), so the globals reach the caller.
qreq() {
  local port=$1 h=$2 b=${3:-$body_llama}
  QR=$(req "$port" "$b" -H "$h")
  QR_NONCE=$(last_nonce)
}

echo ""
echo "   The per-VIP shared bucket. N1..N4 already pin its TOKEN half on"
echo "   keyless traffic; these two pin the halves N1..N4 cannot see — the"
echo "   RATE half, and what happens to it when the caller DOES present a"
echo "   credential. Both run here, before any token rung is configured, so"
echo "   the identities they use still carry no rows of their own."

echo ""
echo "QOS-VIP-001: the shared bucket's RATE half caps traffic carrying no"
echo "             credential at all. :2062 arms rps=1 with NO token bound,"
echo "             so the refusal names the rate rung and the token rung"
echo "             cannot be what produced it — which is exactly what"
echo "             N1..N4 cannot tell you, since there the rate side is"
echo "             deliberately left wide open so only tokens can bind."
qv_t0=$(date +%s%N)
QV1=$(req 2062 "$body_llama"); QV1_NONCE=$(last_nonce)
qv_t1=$(date +%s%N)
QV2=$(req 2062 "$body_llama"); QV2_NONCE=$(last_nonce)
QP_GAP_MS=$(( (qv_t1 - qv_t0) / 1000000 ))
qos_gap_ok   "QOS-VIP-001 the keyless pair decided inside one refill"
chk_code     "QOS-VIP-001 the first keyless request admitted" 200 "$QV1"
chk_receipt  "QOS-VIP-001 the first keyless request reached the backend" 1 "$QV1_NONCE"
chk_code     "QOS-VIP-001 the second keyless request refused" 429 "$QV2"
chk_has      "QOS-VIP-001 the refusal names the rate rung" "rate_limit_exceeded" "$QV2"
chk_not_has  "QOS-VIP-001 the token rung did not decide it" "token_quota_exceeded" "$QV2"
chk_receipt  "QOS-VIP-001 the refused request never reached the backend" 0 "$QV2_NONCE"
echo "  and it is a bucket, not a wedge: the token is back a second later."
sleep 2
QV3=$(req 2062 "$body_llama"); QV3_NONCE=$(last_nonce)
chk_code     "QOS-VIP-001 the refilled bucket admits again" 200 "$QV3"
chk_receipt  "QOS-VIP-001 the refilled request reached the backend" 1 "$QV3_NONCE"

echo ""
echo "QOS-VIP-004: an answer served to a CREDENTIALED caller charges the"
echo "             shared bucket too, so the bucket bounds the SERVICE and"
echo "             not merely its anonymous half."
echo "             q4 (tenant-q) and t1 (tenant-qt) carry no rows of their"
echo "             own here and sit in different tenants, so the VIP is the"
echo "             only thing they share. The limit gauge is the charge"
echo "             oracle: a quota key publishes its limit only when"
echo "             something CHARGES it, so absent-then-10 is the spend"
echo "             arriving, not a row being configured."
#             The oracle reads the per-VIP family, and it has to. This case
#             used to read the shared bucket off the TENANT family, as
#             tenant="v_10.10.10.254_2061" — the VIP's wire key published in
#             a label that means a tenant. That was a defect, it was fixed by
#             dropping those rows, and dropping them left this assertion
#             reading 0 forever against a bucket that was being charged
#             perfectly well: the gauge it watched had stopped existing, and
#             a charge oracle that can only go down cannot fail loudly. The
#             bucket is now published as loxilb_ai_vip_token_quota_* keyed by
#             service, which is what this case wanted to name all along.
QOS_VIP_LABEL='service="10.10.10.254_2061"'
VLIM0=$(metric_labeled loxilb_ai_vip_token_quota_limit_tokens "$QOS_VIP_LABEL")
chk_num      "QOS-VIP-004 nothing has charged the shared bucket yet" 0 "$VLIM0"
qreq 2061 "Authorization: Bearer $TOK_q4"
chk_code     "QOS-VIP-004 q4's credentialed request admitted" 200 "$QR"
chk_receipt  "QOS-VIP-004 q4's request reached the backend" 1 "$QR_NONCE"
sleep $QOS_SETTLE_WAIT
VLIM1=$(metric_labeled loxilb_ai_vip_token_quota_limit_tokens "$QOS_VIP_LABEL")
chk_num      "QOS-VIP-004 the credentialed answer charged the shared bucket" 10 "$VLIM1"
qreq 2061 "Authorization: Bearer $TOK_t1"
chk_code     "QOS-VIP-004 a different tenant is refused by what q4 spent" 429 "$QR"
chk_has      "QOS-VIP-004 the shared bucket refused it before dispatch" "token_quota_would_exceed" "$QR"
chk_receipt  "QOS-VIP-004 the refused request never reached the backend" 0 "$QR_NONCE"
echo "  control: the same identity on :2040, which arms no shared bucket, is"
echo "  served — so it was the VIP that refused t1, not anything about t1."
qreq 2040 "Authorization: Bearer $TOK_t1"
chk_code     "QOS-VIP-004 t1 is served where no shared bucket stands" 200 "$QR"
chk_receipt  "QOS-VIP-004 t1's request there reached the backend" 1 "$QR_NONCE"

echo ""
echo "   The token rungs. Every echoed answer settles exactly 12 tokens, so a"
echo "   budget of 10 is decided in two requests: the first is admitted"
echo "   against a clean bucket, its settle puts the bucket in debt, and the"
echo "   next request is refused at admission. That is the same shape the"
echo "   keyless N block uses, applied to the credentialed rungs."
echo "   All five token rungs answer with the SAME code, token_quota_exceeded,"
echo "   so no case here can be decided by the error string alone: each one"
echo "   is paired with a sibling that must still be served."

echo ""
echo "QOS-TPM-001: a user's aggregate token budget refuses their next request"
echo "             once the answer has been charged, and deleting the row"
echo "             lifts the rung even though the bucket is still in debt"
qos_cfg POST /config/ai/user/ratelimit \
  "{\"tenant_id\":\"$QOS_T\",\"user_id\":\"$SUB_q9\",\"tokens_per_min\":10}"
qos_cfg_ok   "QOS-TPM-001 a token-only row for q9 accepted"
qreq 2040 "Authorization: Bearer $TOK_q9"
chk_code     "QOS-TPM-001 q9's first request admitted" 200 "$QR"
chk_receipt  "QOS-TPM-001 q9's first request reached the backend" 1 "$QR_NONCE"
sleep $QOS_SETTLE_WAIT
qreq 2040 "Authorization: Bearer $TOK_q9"
chk_code     "QOS-TPM-001 q9's next request refused by its token budget" 429 "$QR"
chk_has      "QOS-TPM-001 the refusal names the token quota" "token_quota_exceeded" "$QR"
chk_receipt  "QOS-TPM-001 the refused request never reached the backend" 0 "$QR_NONCE"
qos_cfg DELETE "/config/ai/user/ratelimit/$QOS_T/$SUB_q9"
qos_cfg_ok   "QOS-TPM-001 the user's token row is deleted"
qreq 2040 "Authorization: Bearer $TOK_q9"
chk_code     "QOS-TPM-001 q9 is served again once the rung is gone" 200 "$QR"
chk_receipt  "QOS-TPM-001 q9's request reaches the backend again" 1 "$QR_NONCE"

echo ""
echo "QOS-TPM-002: a per-model budget refuses only the model it names, and"
echo "             stops refusing once it is removed"
echo "             The removal half is the one that matters: the row can be"
echo "             read back as gone while the gate goes on refusing against"
echo "             it, because the gate's read is cache-first and the config"
echo "             read is not."
qos_cfg POST /config/ai/user/ratelimit \
  "{\"tenant_id\":\"$QOS_T\",\"user_id\":\"$SUB_q10\",\"model_limits\":[{\"model\":\"llama-70b\",\"tokens_per_min\":10}]}"
qos_cfg_ok   "QOS-TPM-002 a llama-only token row for q10 accepted"
qreq 2040 "Authorization: Bearer $TOK_q10"
chk_code     "QOS-TPM-002 q10's first llama request admitted" 200 "$QR"
chk_receipt  "QOS-TPM-002 q10's first llama request reached the backend" 1 "$QR_NONCE"
sleep $QOS_SETTLE_WAIT
qreq 2040 "Authorization: Bearer $TOK_q10"
chk_code     "QOS-TPM-002 q10's next llama request refused" 429 "$QR"
chk_has      "QOS-TPM-002 the refusal names the token quota" "token_quota_exceeded" "$QR"
chk_receipt  "QOS-TPM-002 the refused llama request never reached the backend" 0 "$QR_NONCE"
echo "  the same user's other model carries no budget and must still be served"
qreq 2040 "Authorization: Bearer $TOK_q10" "$body_mistral"
chk_code     "QOS-TPM-002 q10's mistral request is still served" 200 "$QR"
chk_receipt  "QOS-TPM-002 q10's mistral request reached the backend" 1 "$QR_NONCE"
qos_cfg DELETE "/config/ai/user/ratelimit/$QOS_T/$SUB_q10"
qos_cfg_ok   "QOS-TPM-002 the row carrying the model budget is deleted"
qreq 2040 "Authorization: Bearer $TOK_q10"
chk_code     "QOS-TPM-002 the removed model budget stops refusing" 200 "$QR"
chk_receipt  "QOS-TPM-002 the llama request reaches the backend again" 1 "$QR_NONCE"

echo ""
echo "QOS-TPM-003: a tenant's token budget caps the SUM of its users"
echo "             m1 and m2 have no rows of their own, so a refusal of m2"
echo "             after m1 spent the budget can only be the tenant bucket."
echo "             tenant-qm is touched nowhere else in this suite, so these"
echo "             two requests are the ONLY drive its aggregate quota"
echo "             gauges ever get - which is what lets them be scored here"
echo "             from an absent bucket rather than from a running total."
echo "             The limit gauge is published by the bucket's own SPEND,"
echo "             not by the row that configured it: a config-time reading"
echo "             would make an unused quota indistinguishable from a"
echo "             spent one, and a 0 that never moves is the reading a"
echo "             dead writer gives."
qos_cfg POST /config/ai/tenant/ratelimit \
  '{"tenant_id":"tenant-qm","tokens_per_min":10}'
qos_cfg_ok   "QOS-TPM-003 tenant tokens_per_min=10 for tenant-qm accepted"
TQM_LIM0=$(metric_labeled loxilb_ai_token_quota_limit_tokens 'tenant="tenant-qm"')
TQM_DEN0=$(metric_labeled loxilb_ai_token_quota_denied_total 'tenant="tenant-qm"')
TQM_LEX0=$(metric_labeled loxilb_ai_rate_limit_hits_total 'tenant="tenant-qm"' 'reason="token_quota_exceeded"')
TQM_WEX0=$(metric_labeled loxilb_ai_rate_limit_hits_total 'tenant="tenant-qm"' 'reason="token_quota_would_exceed"')
chk_num      "QOS-TPM-003 the accepted row alone published no limit gauge" 0 "$TQM_LIM0"
qreq 2040 "Authorization: Bearer $TOK_m1"
chk_code     "QOS-TPM-003 m1's request admitted" 200 "$QR"
chk_receipt  "QOS-TPM-003 m1's request reached the backend" 1 "$QR_NONCE"
sleep $QOS_SETTLE_WAIT
echo "  the same reading, after the spend: absent -> 10 is the charge"
echo "  arriving. The pair is what makes the line above an assertion - on"
echo "  its own, a 0 taken before the action is also what a broken scrape,"
echo "  a renamed family and a dead collector all produce."
TQM_LIM1=$(metric_labeled loxilb_ai_token_quota_limit_tokens 'tenant="tenant-qm"')
TQM_UTL1=$(metric_labeled_f loxilb_ai_token_quota_utilization 'tenant="tenant-qm"')
chk_num      "QOS-TPM-003 m1's spend published the tenant's limit gauge" 10 "$TQM_LIM1"
chk_fgt      "QOS-TPM-003 and the tenant's bucket reads spent, not idle" 0.5 "$TQM_UTL1"
qreq 2040 "Authorization: Bearer $TOK_m2"
chk_code     "QOS-TPM-003 m2 is refused by what m1 spent" 429 "$QR"
chk_has      "QOS-TPM-003 the refusal names the token quota" "token_quota_exceeded" "$QR"
chk_receipt  "QOS-TPM-003 m2 never reached the backend" 0 "$QR_NONCE"
echo "  and the refusal is counted once, against the tenant that was"
echo "  refused. This counter has TWO increment sites - the gate's post-hoc"
echo "  latch here, and the pre-admission reservation refusal QOS-RES-001"
echo "  drives - so a delta of one names a FAMILY and not a writer. The"
echo "  reason label on the rate-limit hits counter is the byproduct that"
echo "  separates them, and it is asserted on both arms: the latch code"
echo "  moves here and the would-exceed code must not."
TQM_DEN1=$(metric_labeled loxilb_ai_token_quota_denied_total 'tenant="tenant-qm"')
TQM_LEX1=$(metric_labeled loxilb_ai_rate_limit_hits_total 'tenant="tenant-qm"' 'reason="token_quota_exceeded"')
TQM_WEX1=$(metric_labeled loxilb_ai_rate_limit_hits_total 'tenant="tenant-qm"' 'reason="token_quota_would_exceed"')
chk_metric_delta "QOS-TPM-003 the latched refusal was counted once against the tenant" 1 "$TQM_DEN0" "$TQM_DEN1"
chk_metric_delta "QOS-TPM-003 and the reason label names the gate's latch" 1 "$TQM_LEX0" "$TQM_LEX1"
chk_metric_delta "QOS-TPM-003 while the reservation site's code never appeared" 0 "$TQM_WEX0" "$TQM_WEX1"

echo ""
echo "QOS-TPM-004: a tenant|model budget leaves the tenant's other models"
echo "             with headroom"
echo "             tenant-qn carries no aggregate budget, so the only rung"
echo "             that can refuse the llama request is the model's own."
echo "             That also makes this the one place in the suite where a"
echo "             bucket is charged on the tenant|model series and NOWHERE"
echo "             else, so the model gauges can be scored against a"
echo "             tenant-aggregate series that has to stay absent. That"
echo "             control is the point: the defect these two series exist"
echo "             to undo published a bucket that was not a tenant under a"
echo "             tenant label, where it moved a saturation alert by"
echo "             exactly as much as a real tenant would have."
qos_cfg POST /config/ai/tenant/ratelimit \
  '{"tenant_id":"tenant-qn","model_limits":[{"model":"llama-70b","tokens_per_min":10}]}'
qos_cfg_ok   "QOS-TPM-004 a llama-only tenant budget for tenant-qn accepted"
TQN_MLIM0=$(metric_labeled loxilb_ai_token_quota_model_limit_tokens 'tenant="tenant-qn"' 'model="llama-70b"')
chk_num      "QOS-TPM-004 the accepted row alone published no model limit gauge" 0 "$TQN_MLIM0"
qreq 2040 "Authorization: Bearer $TOK_n1"
chk_code     "QOS-TPM-004 n1's first llama request admitted" 200 "$QR"
chk_receipt  "QOS-TPM-004 n1's first llama request reached the backend" 1 "$QR_NONCE"
sleep $QOS_SETTLE_WAIT
TQN_MLIM1=$(metric_labeled loxilb_ai_token_quota_model_limit_tokens 'tenant="tenant-qn"' 'model="llama-70b"')
TQN_MUTL1=$(metric_labeled_f loxilb_ai_token_quota_model_utilization 'tenant="tenant-qn"' 'model="llama-70b"')
chk_num      "QOS-TPM-004 n1's spend published the model's limit gauge" 10 "$TQN_MLIM1"
chk_fgt      "QOS-TPM-004 and the model's bucket reads spent, not idle" 0.5 "$TQN_MUTL1"
echo "  label control: the SAME spend must not also appear on the"
echo "  tenant-aggregate series. tenant-qn has no aggregate budget and the"
echo "  settle's fallback charge against it carries a limit of zero, so any"
echo "  number there is a per-model bucket wearing a tenant label."
echo "  The aggregate family is read for tenant-qm in the same breath: its"
echo "  child is still standing from the case above, so tenant-qn reading"
echo "  nothing is an absent CHILD and not a family that stopped existing."
TQN_ALIM1=$(metric_labeled loxilb_ai_token_quota_limit_tokens 'tenant="tenant-qn"')
TQN_AUTL1=$(metric_labeled_f loxilb_ai_token_quota_utilization 'tenant="tenant-qn"')
TQM_LIM2=$(metric_labeled loxilb_ai_token_quota_limit_tokens 'tenant="tenant-qm"')
chk_num      "QOS-TPM-004 the aggregate family is alive here, carrying the previous case's tenant" 10 "$TQM_LIM2"
chk_num      "QOS-TPM-004 the model bucket published no tenant-aggregate limit" 0 "$TQN_ALIM1"
chk_fzero    "QOS-TPM-004 and no tenant-aggregate utilization" "$TQN_AUTL1"
qreq 2040 "Authorization: Bearer $TOK_n1"
chk_code     "QOS-TPM-004 n1's next llama request refused" 429 "$QR"
chk_has      "QOS-TPM-004 the refusal names the token quota" "token_quota_exceeded" "$QR"
chk_receipt  "QOS-TPM-004 the refused llama request never reached the backend" 0 "$QR_NONCE"
qreq 2040 "Authorization: Bearer $TOK_n1" "$body_mistral"
chk_code     "QOS-TPM-004 the tenant's other model retains headroom" 200 "$QR"
chk_receipt  "QOS-TPM-004 the mistral request reached the backend" 1 "$QR_NONCE"
echo "  per-child control: the mistral answer settled too and carries no"
echo "  model budget, so it must leave NO child of its own on the model"
echo "  series. A family-level total cannot see a child appearing under the"
echo "  wrong label - only naming the child that has to stay absent can,"
echo "  and only while the sibling that has to be present is re-read."
sleep $QOS_SETTLE_WAIT
TQN_XLIM=$(metric_labeled loxilb_ai_token_quota_model_limit_tokens 'tenant="tenant-qn"' 'model="mistral-7b"')
TQN_MLIM2=$(metric_labeled loxilb_ai_token_quota_model_limit_tokens 'tenant="tenant-qn"' 'model="llama-70b"')
chk_num      "QOS-TPM-004 the unbudgeted model left no child on the model series" 0 "$TQN_XLIM"
chk_num      "QOS-TPM-004 while the budgeted model's child still stands at its limit" 10 "$TQN_MLIM2"
echo "  decay: the ratio is computed at SCRAPE time from the bucket's own"
echo "  drain time, so a bucket nothing has charged since must read strictly"
echo "  lower on a later scrape. A gauge written on the charge path would be"
echo "  frozen at its last written value and this would never move - which"
echo "  is the failure the scrape-time collector exists to avoid, and the"
echo "  only assertion here that can tell the two implementations apart."
TQN_MUTL2=$(wait_lower loxilb_ai_token_quota_model_utilization 'tenant="tenant-qn"' 'model="llama-70b"' "$TQN_MUTL1" 20)
chk_flt      "QOS-TPM-004 the model bucket's ratio decayed after its last charge" "$TQN_MUTL1" "$TQN_MUTL2"
chk_fgt      "QOS-TPM-004 and it decayed rather than vanished" 0 "$TQN_MUTL2"

echo ""
echo "QOS-TPM-005: a key's stored tokens_per_min is actually enforced"
echo "             The key's request-rate limit is lifted in the same PATCH,"
echo "             so the rung under test is the only one that can refuse -"
echo "             and the rate rung's own code must be absent from the answer."
qos_cfg PATCH "/config/ai/apikey/$QOS_KEY_ID" '{"rate_limit_rps":0,"tokens_per_min":10}'
qos_cfg_ok   "QOS-TPM-005 the key's rate limit is lifted and a token budget set"
qreq 2041 "X-Api-Key: $QOS_RAW_KEY"
chk_code     "QOS-TPM-005 the key's first request admitted" 200 "$QR"
chk_receipt  "QOS-TPM-005 the key's first request reached the backend" 1 "$QR_NONCE"
sleep $QOS_SETTLE_WAIT
qreq 2041 "X-Api-Key: $QOS_RAW_KEY"
chk_code     "QOS-TPM-005 the key's next request refused by its token budget" 429 "$QR"
chk_has      "QOS-TPM-005 the refusal names the token quota" "token_quota_exceeded" "$QR"
chk_not_has  "QOS-TPM-005 it was the token rung, not the request-rate rung" "rate_limit_exceeded" "$QR"
chk_receipt  "QOS-TPM-005 the refused request never reached the backend" 0 "$QR_NONCE"

echo ""
echo "QOS-TPM-006: lifting a TENANT token quota releases the tenant, exactly"
echo "             as lifting a USER's does (QOS-TPM-001's second half)."
echo "             The tenant surface has no DELETE, so tokens_per_min=0 is"
echo "             the only lift there is: if it does not take effect, the"
echo "             quota cannot be removed at all. The budget is 8 rather"
echo "             than 10 on purpose — an answer of 12 leaves the bucket"
echo "             far enough in debt that the drain cannot be mistaken for"
echo "             the release, which at 10 is only a few seconds away."
echo "             The re-arm at the end is what makes this measure the"
echo "             GUARD: deleting the tenant rung outright would satisfy"
echo "             every assertion above it and none of the last one."
qos_cfg POST /config/ai/tenant/ratelimit \
  '{"tenant_id":"tenant-qt","tokens_per_min":8}'
qos_cfg_ok   "QOS-TPM-006 tenant tokens_per_min=8 for tenant-qt accepted"
qreq 2040 "Authorization: Bearer $TOK_t1"
chk_code     "QOS-TPM-006 t1's request admitted" 200 "$QR"
chk_receipt  "QOS-TPM-006 t1's request reached the backend" 1 "$QR_NONCE"
sleep $QOS_SETTLE_WAIT
qreq 2040 "Authorization: Bearer $TOK_t2"
chk_code     "QOS-TPM-006 t2 is refused by what t1 spent" 429 "$QR"
chk_has      "QOS-TPM-006 the refusal names the token quota" "token_quota_exceeded" "$QR"
chk_not_has  "QOS-TPM-006 it was the token rung, not the tenant's rate rung" "tenant_quota_exceeded" "$QR"
chk_receipt  "QOS-TPM-006 the refused request never reached the backend" 0 "$QR_NONCE"
qos_cfg POST /config/ai/tenant/ratelimit \
  '{"tenant_id":"tenant-qt","tokens_per_min":0}'
qos_cfg_ok   "QOS-TPM-006 the tenant's token quota is lifted"
qreq 2040 "Authorization: Bearer $TOK_t2"
chk_code     "QOS-TPM-006 t2 is served again once the rung is gone" 200 "$QR"
chk_receipt  "QOS-TPM-006 t2's request reaches the backend again" 1 "$QR_NONCE"
echo "  and the lift removed the RUNG, not the spend: re-arming the same"
echo "  budget brings back the debt that is still sitting in the bucket."
qos_cfg POST /config/ai/tenant/ratelimit \
  '{"tenant_id":"tenant-qt","tokens_per_min":8}'
qos_cfg_ok   "QOS-TPM-006 the tenant's token quota is re-armed"
qreq 2040 "Authorization: Bearer $TOK_t2"
chk_code     "QOS-TPM-006 the undrained debt refuses t2 again" 429 "$QR"
chk_has      "QOS-TPM-006 the re-armed refusal names the token quota" "token_quota_exceeded" "$QR"
chk_receipt  "QOS-TPM-006 the re-refused request never reached the backend" 0 "$QR_NONCE"


echo ""
echo "== QOS fault injection: the arms that have to BREAK something =="
echo "   QOS-RES-001..003, QOS-OUT-001..004, QOS-ID-001/002. A different"
echo "   shape of case from everything above: those configured a limit and"
echo "   drove traffic, these take the store away, abort a request that is"
echo "   still holding a claim, or hand the gateway an identity the bucket"
echo "   keyspace cannot represent -- and watch what the gate does."

# ---------------------------------------------------------------------------
# The store-outage levers. There are two, and they fail differently.
#
# Revoking the data-plane role's USAGE on the schema (QOS-OUT) makes every
# statement against aigw.* fail at planning time, including on connections
# that are already open, so there is nothing to wait for; the container and
# its data directory are untouched, so the GRANT restores service without a
# gateway restart -- which is exactly what QOS-OUT-004 has to show. Measured
# on the bed before this was written: 179ms to the error. A server-side
# error is an ANSWER: it is reported as the outage code but it does not open
# the data path's store-health circuit, which counts only round trips the
# store never answered.
#
# `docker pause pg-jwtauth` (QOS-STALL) is the other failure: the kernel
# keeps the TCP connections open and acknowledging, and the server answers
# nothing. Before the store round trips carried deadlines this case could not
# be driven here -- the request hung until curl's --max-time killed it and
# scored http_code=000, a lost measurement, not a gateway answer. Every round
# trip is now bounded (LLB_AI_KEY_LOOKUP_TIMEOUT_MS on the data path,
# LLB_AI_STORE_OP_TIMEOUT_MS on the management plane, LLB_AI_STORE_PING_TIMEOUT_MS
# for readiness), so a stall is an answer with a shape, and QOS-STALL-001..003
# measure that shape: the refusal code, the time it took, what a cached
# identity sees, what readiness and the objective read say, what the write
# answered 504 leaves behind, and how a retried create converges.
pg_admin_sql() { docker exec "$PG_NAME" psql -U "$PG_OWNER" -d "$PG_DB" -Atc "$1" 2>&1; }

# pg_dp_read -- one read as the DATA-PLANE role, with a hard timeout. The
# timeout is the point: a lever that hangs and a lever that errors are the
# same thing to an assertion that only looks at the exit status, and the
# whole reason the paused-container lever was rejected is that it hangs.
pg_dp_read() {
  timeout 5 docker exec -e PGPASSWORD="$PG_DP_PW" "$PG_NAME" \
    psql -U "$PG_DP_USER" -h 127.0.0.1 -d "$PG_DB" -Atc \
    "SELECT count(*) FROM ${PG_SCHEMA}.rate_limit_defaults" 2>&1
}

store_outage_on()  { pg_admin_sql "REVOKE USAGE ON SCHEMA ${PG_SCHEMA} FROM ${PG_DP_USER}"; }
store_outage_off() { pg_admin_sql "GRANT USAGE ON SCHEMA ${PG_SCHEMA} TO ${PG_DP_USER}"; }

# store_lever_ok <name> errors|serves -- the lever really is in the state the
# arms below assume, and it got there by ERRORING rather than by hanging.
# Asserted rather than assumed: every QOS-OUT verdict is a claim about what
# the gateway does when a read fails, and a lever that silently stopped
# working would turn all four of them into readings of a healthy store.
store_lever_ok() {
  local name=$1 want=$2 t0 t1 out ms
  note_case "$name"
  t0=$(date +%s%N); out=$(pg_dp_read); t1=$(date +%s%N)
  ms=$(( (t1 - t0) / 1000000 ))
  case "$want" in
    errors)
      case "$out" in
        *"permission denied"*)
          if [ "$ms" -lt 4000 ]; then
            echo "  [PASS] $name (errored in ${ms}ms, not a hang)"; PASS=$((PASS + 1))
          else
            echo "  [FAIL] $name - the read errored but took ${ms}ms; at that latency a"
            echo "         request would score http_code=000 and measure curl, not the gate"
            FAIL=$((FAIL + 1))
          fi ;;
        *) echo "  [FAIL] $name - the data-plane read did NOT fail with the outage in place"
           echo "         (${ms}ms): $(echo "$out" | tr '\n' ' ' | head -c 160)"
           FAIL=$((FAIL + 1)) ;;
      esac ;;
    serves)
      case "$out" in
        ''|*[!0-9]*) echo "  [FAIL] $name - the store did not answer a plain read (${ms}ms): $(echo "$out" | tr '\n' ' ' | head -c 160)"
                     FAIL=$((FAIL + 1)) ;;
        *) echo "  [PASS] $name (answered $out in ${ms}ms)"; PASS=$((PASS + 1)) ;;
      esac ;;
  esac
}

# ---- the reservation arms' drive shape -----------------------------------
#
# A reservation orphaned by an aborted or re-configured request is expired by
# the epoch advance -- currentQuotaEpoch is wall-clock minute-aligned
# (now.Unix()/60 in pkg/ratelimit), so the whole window in which a leak is
# OBSERVABLE is the remainder of the current minute. A sequence that straddles
# a minute boundary measures the epoch reset instead of the release path and
# would report a leaking build as clean.
#
# qos_epoch_fresh waits for the start of a minute so the sequence has room,
# and qos_epoch_ok asserts afterwards that it did not straddle one anyway.
qos_epoch_fresh() {
  local s
  s=$(( $(date +%s) % 60 ))
  if [ "$s" -gt 20 ]; then sleep $(( 61 - s )); fi
  QOS_EPOCH0=$(( $(date +%s) / 60 ))
}
qos_epoch_ok() {
  note_case "$1"
  local now; now=$(( $(date +%s) / 60 ))
  if [ -z "$QOS_EPOCH0" ]; then
    echo "  [FAIL] $1 - no epoch was recorded; the sequence never ran"
    FAIL=$((FAIL + 1)); return
  fi
  if [ "$now" = "$QOS_EPOCH0" ]; then
    echo "  [PASS] $1 (one quota epoch throughout)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 - the sequence straddled a quota-epoch boundary"
    echo "         ($QOS_EPOCH0 -> $now): the epoch advance zeroes every outstanding"
    echo "         reservation, so this run measured the reset and not the release"
    FAIL=$((FAIL + 1))
  fi
}

# rreq <port> <token> <model-body> <max_tokens> [extra curl args...]
# One reservation-arm request. max_tokens is what sizes the claim: the
# admission reservation is prompt-estimate + declared max_tokens, so it is the
# knob that decides whether a bucket can cover the request.
rreq() {
  local port=$1 tok=$2 model=$3 maxt=$4; shift 4
  RR=$(req "$port" "{\"model\":\"$model\",\"max_tokens\":$maxt,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}" \
        -H "Authorization: Bearer $tok" "$@")
  RR_NONCE=$(last_nonce)
}

QOS_FI_T=tenant-qr
QOS_OUT_T=tenant-qf

echo ""
echo "-- QOS-RES: the pre-admission reservation --"
echo "   Admission claims the request's worst case (prompt estimate +"
echo "   declared max_tokens) against every bucket in the ladder BEFORE the"
echo "   request is dispatched, and settlement releases the claim. Both"
echo "   halves are invisible in a healthy request: what makes them testable"
echo "   is a claim that is taken and then must come back -- rolled back by a"
echo "   later bucket's refusal, released by an aborted request, or released"
echo "   by a request whose configuration vanished under it."
echo "   Bucket capacity is 100% of tokens_per_min by default, so a tenant"
echo "   at tokens_per_min=1000 can hold at most 1000 tokens of claim."

qos_cfg POST /config/ai/tenant/ratelimit \
  "{\"tenant_id\":\"$QOS_FI_T\",\"tokens_per_min\":1000,\"model_limits\":[{\"model\":\"mistral-7b\",\"tokens_per_min\":100}]}"
qos_cfg_ok   "QOS-RES-001 tenant-qr armed: aggregate 1000, mistral-7b 100"

echo ""
echo "QOS-RES-001: a LATER bucket's refusal gives back every claim an EARLIER"
echo "             bucket already granted."
echo "             The ladder is [tenant 1000, tenant|mistral 100] and the"
echo "             request asks for ~600: the tenant bucket can cover it, the"
echo "             model bucket cannot. The refusal is not the interesting"
echo "             part -- what matters is the tenant bucket afterwards, and"
echo "             the only way to read that is to send it a request the"
echo "             model bucket has no say in."
qos_epoch_fresh
RES_DEN0=$(metric_labeled loxilb_ai_token_quota_denied_total 'tenant="')
RES_WEX0=$(metric_labeled loxilb_ai_rate_limit_hits_total "tenant=\"$QOS_FI_T\"" 'reason="token_quota_would_exceed"')
RES_LEX0=$(metric_labeled loxilb_ai_rate_limit_hits_total "tenant=\"$QOS_FI_T\"" 'reason="token_quota_exceeded"')
rreq 2065 "$TOK_r1" mistral-7b 600
chk_code     "QOS-RES-001 the over-model request is refused" 429 "$RR"
chk_has      "QOS-RES-001 refused at ADMISSION, as a claim the model bucket can never hold" "token_reservation_too_large" "$RR"
chk_not_has  "QOS-RES-001 and not by the latched code" "\"token_quota_exceeded\"" "$RR"
chk_receipt  "QOS-RES-001 the refused request never reached the backend" 0 "$RR_NONCE"
echo "  the deny counter has TWO writers, and this is the second one. The"
echo "  post-hoc latch charges it at the gate; this pre-admission refusal"
echo "  charges it from the reservation path, under a DIFFERENT error code."
echo "  One counter over two conditions that are not the same condition:"
echo "  the latch means the tenant is out of budget, while this arm means"
echo "  only that THIS request did not fit the headroom left - a smaller"
echo "  one from the same tenant is still admitted, and the bucket is not"
echo "  put in debt. Both are asserted, each against the reason label that"
echo "  says which site wrote it, because a shared counter moving by one"
echo "  cannot on its own name the writer that moved it."
RES_DEN1=$(metric_labeled loxilb_ai_token_quota_denied_total 'tenant="')
RES_WEX1=$(metric_labeled loxilb_ai_rate_limit_hits_total "tenant=\"$QOS_FI_T\"" 'reason="token_quota_would_exceed"')
RES_LEX1=$(metric_labeled loxilb_ai_rate_limit_hits_total "tenant=\"$QOS_FI_T\"" 'reason="token_quota_exceeded"')
chk_fgt          "QOS-RES-001 the deny counter is live at this point in the run" 0 "$RES_DEN0"
chk_metric_delta "QOS-RES-001 the pre-admission refusal charged the deny counter as well" 1 "$RES_DEN0" "$RES_DEN1"
chk_metric_delta "QOS-RES-001 and the reason label names the reservation site" 1 "$RES_WEX0" "$RES_WEX1"
chk_metric_delta "QOS-RES-001 while the latch reason stayed flat for this tenant" 0 "$RES_LEX0" "$RES_LEX1"
rreq 2065 "$TOK_r1" llama-70b 600
chk_code     "QOS-RES-001 a same-size request on a model the tenant bucket alone gates is admitted" 200 "$RR"
chk_receipt  "QOS-RES-001 and it reached the backend" 1 "$RR_NONCE"
qos_epoch_ok "QOS-RES-001 the pair stayed inside one quota epoch"

echo ""
echo "QOS-RES-002: a request aborted IN FLIGHT releases its claim, and is"
echo "             charged nothing."
echo "             The backend is held for 5s and the client is cut off after"
echo "             1s, so there is no response to extract usage from and the"
echo "             only thing settlement can do is release. The backend"
echo "             receipt is the drive-shape oracle: without it, a request"
echo "             the gateway refused outright would produce the same clean"
echo "             bucket and the case would pass having tested nothing."
qos_epoch_fresh
RCONS0=$(metric_labeled loxilb_ai_tokens_consumed_total "tenant=\"$QOS_FI_T\"")
rreq 2065 "$TOK_r2" llama-70b 600 -H "X-Test-Delay-Ms: 5000" --max-time 1
chk_aborted  "QOS-RES-002 the client really did abort" "$RR"
chk_receipt  "QOS-RES-002 the request HAD reached the backend, so a claim existed" 1 "$RR_NONCE"
sleep 8
rreq 2065 "$TOK_r2" llama-70b 600
chk_code     "QOS-RES-002 a full-size request is admitted afterwards - the claim came back" 200 "$RR"
chk_has      "QOS-RES-002 and not refused at admission" "server-llama" "$RR"
chk_receipt  "QOS-RES-002 and it reached the backend" 1 "$RR_NONCE"
qos_epoch_ok "QOS-RES-002 the abort and the probe stayed inside one quota epoch"
RCONS1=$(metric_labeled loxilb_ai_tokens_consumed_total "tenant=\"$QOS_FI_T\"")
if [ "$RCONS0" = "unreadable" ] || [ "$RCONS1" = "unreadable" ]; then
  note_case "QOS-RES-002"
  echo "  [FAIL] QOS-RES-002 the consumed-token metric is unreadable - a phantom charge cannot be ruled out"
  FAIL=$((FAIL + 1))
else
  # 12 is the echo's fixed usage for the ONE answered request above. The
  # aborted request must add nothing: it produced no response and no usage.
  chk_num "QOS-RES-002 the aborted request was charged nothing (only the probe's 12 landed)" 12 $((RCONS1 - RCONS0))
fi

echo ""
echo "QOS-RES-003: a bucket whose CONFIGURATION vanishes while a request is"
echo "             holding its claim still gets the claim back."
echo "             Settlement re-resolves the ladder from the store, so a"
echo "             bucket that stopped resolving between admission and"
echo "             settlement is a bucket nothing releases. The claim then"
echo "             sits on the live bucket until the epoch expires it, and"
echo "             the limit is re-created on top of it -- so the next"
echo "             request is refused against headroom that is not actually"
echo "             spent."
# llama-70b, NOT mistral: :2065's rule serves llama-70b only, and a mistral
# request there is answered 503 model_unavailable by the ROUTER, long after
# admission. QOS-RES-001 can use mistral precisely because its request never
# gets past admission; this one has to reach the backend and come back.
qos_cfg POST /config/ai/tenant/ratelimit \
  "{\"tenant_id\":\"$QOS_FI_T\",\"tokens_per_min\":1000,\"model_limits\":[{\"model\":\"llama-70b\",\"tokens_per_min\":1000}]}"
qos_cfg_ok   "QOS-RES-003 tenant|llama-70b armed at 1000 so it admits the claim"
qos_epoch_fresh
# Called directly and then CONSUMED, never inside $( ): new_nonce publishes
# through a global and a file, and a subshell would leave the ".last" file
# behind for an unrelated assertion to pick up.
new_nonce
RES3_NONCE=$(last_nonce)
( $hexec l3h1 curl -s -o /dev/null --max-time 20 -X POST \
    -H "Content-Type: application/json" \
    -H "X-Test-Nonce: $RES3_NONCE" \
    -H "X-Test-Delay-Ms: 4000" \
    -H "Authorization: Bearer $TOK_r2" \
    -d '{"model":"llama-70b","max_tokens":600,"messages":[{"role":"user","content":"hi"}]}' \
    "http://$VIP:2065/v1/chat/completions" ) > /dev/null 2>&1 &
RES3_BG=$!
sleep 2
chk_receipt  "QOS-RES-003 the in-flight request reached the backend and is holding its claim" 1 "$RES3_NONCE"
qos_cfg POST /config/ai/tenant/ratelimit \
  "{\"tenant_id\":\"$QOS_FI_T\",\"tokens_per_min\":1000,\"model_limits\":[{\"model\":\"llama-70b\",\"tokens_per_min\":0}]}"
qos_cfg_ok   "QOS-RES-003 the tenant|llama-70b limit is removed while the request is in flight"
wait $RES3_BG 2>/dev/null
sleep "$QOS_SETTLE_WAIT"
qos_cfg POST /config/ai/tenant/ratelimit \
  "{\"tenant_id\":\"$QOS_FI_T\",\"tokens_per_min\":1000,\"model_limits\":[{\"model\":\"llama-70b\",\"tokens_per_min\":1000}]}"
qos_cfg_ok   "QOS-RES-003 the tenant|llama-70b limit is put back"
rreq 2065 "$TOK_r2" llama-70b 600
chk_code     "QOS-RES-003 a fresh request on the re-created bucket is admitted" 200 "$RR"
chk_not_has  "QOS-RES-003 it was not refused against a claim nobody released" "token_quota_would_exceed" "$RR"
chk_receipt  "QOS-RES-003 and it reached the backend" 1 "$RR_NONCE"
qos_epoch_ok "QOS-RES-003 the whole sequence stayed inside one quota epoch"

echo ""
echo "-- QOS-OUT: the policy store goes away --"
echo "   The posture the ladder is supposed to hold: a keyed identity whose"
echo "   limits are UNKNOWABLE fails closed with policy_store_unavailable and"
echo "   a 503 -- never a 429, which tells the client to slow down when the"
echo "   truth is that the gateway cannot tell. An identity the store HAS"
echo "   answered for keeps being served from the last known answer. And the"
echo "   opt-in keyless bucket, alone, fails open."
echo ""
echo "   Warming first, while the store is healthy. Which identities are"
echo "   cached and which are not IS the variable every case below turns on,"
echo "   so it is established deliberately rather than inherited:"
echo "     f1  driven now, then given an rps=1 row      -> enforced in outage"
echo "     f2  given a row and then DELETED             -> last-known says"
echo "         'no row', and the TTL entry is dropped by the delete, so"
echo "         serving f2 during the outage can ONLY have come from the"
echo "         last-known map"
echo "     f3  never driven, never configured           -> unknowable"
echo "     f4  never driven, and kept for the recovery  -> unknowable"
store_lever_ok "QOS-OUT-001 the store answers the data-plane role before the outage" serves
qreq 2063 "Authorization: Bearer $TOK_f1"
chk_code     "QOS-OUT-001 f1 is served while the store is healthy" 200 "$QR"
qos_cfg POST /config/ai/user/ratelimit \
  "{\"tenant_id\":\"$QOS_OUT_T\",\"user_id\":\"$SUB_f1\",\"rps\":1}"
qos_cfg_ok   "QOS-OUT-001 f1 is given an explicit rps=1 row"
# f2 is driven FIRST. Every rung the ladder consults is a separate store
# read with its own cache entry -- the user row, and the user|model row that
# stage 3 reads next to it -- and only a read the store has ANSWERED leaves a
# last-known value behind. Setting f2's row without driving f2 leaves its
# user|model read unknowable, and the outage then refuses f2 for a rung this
# case is not about, which is exactly what the first run of this arm did.
qreq 2063 "Authorization: Bearer $TOK_f2"
chk_code     "QOS-OUT-001 f2 is served while the store is healthy" 200 "$QR"
qos_cfg POST /config/ai/user/ratelimit \
  "{\"tenant_id\":\"$QOS_OUT_T\",\"user_id\":\"$SUB_f2\",\"rps\":1}"
qos_cfg_ok   "QOS-OUT-001 f2 is given a row"
qos_cfg DELETE "/config/ai/user/ratelimit/$QOS_OUT_T/$SUB_f2"
qos_cfg_ok   "QOS-OUT-001 f2's row is deleted again - a store-CONFIRMED 'no row'"

PSU0=$(metric_value loxilb_ai_policy_store_unavailable_total)
store_outage_on >/dev/null
store_lever_ok "QOS-OUT-001 the outage lever errors the data-plane role's reads" errors

echo ""
echo "QOS-OUT-001: rows the store already answered for go on being enforced."
qos_pair 2063 "Authorization: Bearer $TOK_f1" "Authorization: Bearer $TOK_f1"
qos_gap_ok   "QOS-OUT-001 the pair decided inside one refill"
chk_code     "QOS-OUT-001 f1's first request is still served during the outage" 200 "$QP1"
chk_code     "QOS-OUT-001 f1's second request is still REFUSED by the cached row" 429 "$QP2"
chk_has      "QOS-OUT-001 and the refusal is the user rung, not the outage" "user_rate_limit_exceeded" "$QP2"
chk_not_has  "QOS-OUT-001 the outage did not switch the rung off" "policy_store_unavailable" "$QP2"
echo "  and the last-known map, specifically: f2's TTL entry was dropped by the"
echo "  DELETE, so a build that only kept a TTL cache would have nothing to"
echo "  answer from and would refuse f2 with the outage's code."
qreq 2063 "Authorization: Bearer $TOK_f2"
chk_code     "QOS-OUT-001 f2 is served from the store-confirmed 'no row'" 200 "$QR"
chk_receipt  "QOS-OUT-001 and f2's request reached the backend" 1 "$QR_NONCE"

echo ""
echo "QOS-OUT-002: an identity the store has NEVER answered for is refused,"
echo "             with the outage's own code."
qreq 2063 "Authorization: Bearer $TOK_f3"
chk_code     "QOS-OUT-002 f3 is refused" 503 "$QR"
chk_has      "QOS-OUT-002 with the store's code" "policy_store_unavailable" "$QR"
chk_not_has  "QOS-OUT-002 and NOT as a rate decision" "rate_limit_exceeded" "$QR"
chk_not_has  "QOS-OUT-002 and not as a token decision" "token_quota_exceeded" "$QR"
chk_receipt  "QOS-OUT-002 the refused request never reached the backend" 0 "$QR_NONCE"
PSU1=$(metric_value loxilb_ai_policy_store_unavailable_total)
if [ "$PSU0" = "unreadable" ] || [ "$PSU1" = "unreadable" ]; then
  note_case "QOS-OUT-002"
  echo "  [FAIL] QOS-OUT-002 policy_store_unavailable_total is unreadable - the outage has no counter"
  FAIL=$((FAIL + 1))
elif [ "$PSU1" -gt "$PSU0" ]; then
  note_case "QOS-OUT-002"
  echo "  [PASS] QOS-OUT-002 the outage counter moved ($PSU0 -> $PSU1) - reported as an outage, not a throttle"
  PASS=$((PASS + 1))
else
  note_case "QOS-OUT-002"
  echo "  [FAIL] QOS-OUT-002 policy_store_unavailable_total did not move ($PSU0 -> $PSU1):"
  echo "         a store outage that reports as a rate-limit spike sends the operator"
  echo "         looking at the tenant instead of at the store"
  FAIL=$((FAIL + 1))
fi

echo ""
echo "QOS-OUT-003: the opt-in keyless bucket is the ONE arm that fails open."
echo "             :2064 and :2066 have never been driven, so neither has a"
echo "             rule-scope defaults row the store has answered for. The"
echo "             same unreadable read reaches both. The only difference"
echo "             between the two requests is a credential -- which is"
echo "             exactly the line the posture draws."
PSU2=$(metric_value loxilb_ai_policy_store_unavailable_total)
QR=$(req 2064 "$body_llama"); QR_NONCE=$(last_nonce)
chk_code     "QOS-OUT-003 the keyless request is SERVED with its defaults unreadable" 200 "$QR"
chk_receipt  "QOS-OUT-003 and it reached the backend" 1 "$QR_NONCE"
chk_not_has  "QOS-OUT-003 it was not refused with the outage's code" "policy_store_unavailable" "$QR"
qreq 2066 "Authorization: Bearer $TOK_f4"
chk_code     "QOS-OUT-003 the CREDENTIALED request on the same unreadable row is refused" 503 "$QR"
chk_has      "QOS-OUT-003 with the store's code" "policy_store_unavailable" "$QR"
chk_receipt  "QOS-OUT-003 and it never reached the backend" 0 "$QR_NONCE"
PSU3=$(metric_value loxilb_ai_policy_store_unavailable_total)
if [ "$PSU2" = "unreadable" ] || [ "$PSU3" = "unreadable" ]; then
  note_case "QOS-OUT-003"
  echo "  [FAIL] QOS-OUT-003 the outage counter is unreadable - the fail-open cannot be told from the fail-closed"
  FAIL=$((FAIL + 1))
else
  chk_num "QOS-OUT-003 exactly one of the two requests was reported as an outage" 1 $((PSU3 - PSU2))
fi

echo ""
echo "QOS-OUT-004: the store comes back and enforcement comes back with it,"
echo "             with no gateway restart."
GW_START0=$(docker inspect -f '{{.State.StartedAt}}' llb1 2>/dev/null)
store_outage_off >/dev/null
store_lever_ok "QOS-OUT-004 the store answers the data-plane role again" serves
sleep 1
qreq 2066 "Authorization: Bearer $TOK_f4"
chk_code     "QOS-OUT-004 f4 - refused moments ago - is served now" 200 "$QR"
chk_receipt  "QOS-OUT-004 and it reached the backend" 1 "$QR_NONCE"
qreq 2063 "Authorization: Bearer $TOK_f3"
chk_code     "QOS-OUT-004 f3 is served too" 200 "$QR"
echo "  and recovery is not amnesia: f1's row must still bind."
qos_pair 2063 "Authorization: Bearer $TOK_f1" "Authorization: Bearer $TOK_f1"
qos_gap_ok   "QOS-OUT-004 the pair decided inside one refill"
chk_code     "QOS-OUT-004 f1's first request admitted" 200 "$QP1"
chk_code     "QOS-OUT-004 f1's second request still refused by its row" 429 "$QP2"
chk_has      "QOS-OUT-004 by the user rung" "user_rate_limit_exceeded" "$QP2"
GW_START1=$(docker inspect -f '{{.State.StartedAt}}' llb1 2>/dev/null)
note_case "QOS-OUT-004"
if [ -z "$GW_START0" ] || [ -z "$GW_START1" ]; then
  echo "  [FAIL] QOS-OUT-004 the gateway's start time is unreadable - 'without a restart' is unproven"
  FAIL=$((FAIL + 1))
elif [ "$GW_START0" = "$GW_START1" ]; then
  echo "  [PASS] QOS-OUT-004 the gateway never restarted ($GW_START1)"
  PASS=$((PASS + 1))
else
  echo "  [FAIL] QOS-OUT-004 the gateway restarted during the outage ($GW_START0 -> $GW_START1):"
  echo "         recovery through a restart is not the property this case claims"
  FAIL=$((FAIL + 1))
fi

echo ""
echo "-- QOS-STALL: the store stalls -- TCP open, nothing answered --"
echo "   docker pause freezes the server; the kernel keeps acknowledging. A"
echo "   gateway that waited for an answer hung here. Every round trip now"
echo "   carries a budget, so each surface answers inside it and these cases"
echo "   measure the answer, the time it took, and what the stall left behind."

# ---- helpers for the stall cases ------------------------------------------
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
pg_pause()   { docker pause   "$PG_NAME" >/dev/null; }
pg_unpause() { docker unpause "$PG_NAME" >/dev/null; }
# mgmt_call <method> <path> [body] -- one management call from inside llb1,
# timed. Publishes MGMT_BODY (with the http_code= trailer chk_code reads),
# MGMT_CODE and MGMT_MS. --max-time 20 is far above every budget asserted
# below, so a measurement of 000 means the gateway really did not answer.
mgmt_call() {
  local method=$1 path=$2 body=${3:-} t0 out
  t0=$(date +%s%N)
  if [ -n "$body" ]; then
    out=$($hexec llb1 curl -s --max-time 20 -w '\nhttp_code=%{http_code}' -X "$method" \
      "$QOS_MGMT$path" -H "Content-Type: application/json" -d "$body" 2>/dev/null)
  else
    out=$($hexec llb1 curl -s --max-time 20 -w '\nhttp_code=%{http_code}' -X "$method" \
      "$QOS_MGMT$path" 2>/dev/null)
  fi
  MGMT_MS=$(ms_since "$t0"); MGMT_BODY="$out"; MGMT_CODE=$(http_code_of "$out")
}
mgmt_json() { printf '%s\n' "$MGMT_BODY" | sed '$d' | jq -r "$1" 2>/dev/null; }
# chk_within <name> <took-ms> <bound-ms> -- the budget held. The bound is
# the budget plus the docker-exec + curl overhead measured on the bed, never
# a value a hang could satisfy (curl's own --max-time is 20 s).
chk_within() {
  note_case "$1"
  case "$2" in ''|*[!0-9]*) echo "  [FAIL] $1 - elapsed '$2' unreadable"; FAIL=$((FAIL + 1)); return ;; esac
  if [ "$2" -le "$3" ]; then
    echo "  [PASS] $1 (${2}ms <= ${3}ms)"; PASS=$((PASS + 1))
  else
    echo "  [FAIL] $1 - took ${2}ms, bound ${3}ms: the budget did not hold"; FAIL=$((FAIL + 1))
  fi
}
pg_conns() { pg_admin_sql "SELECT count(*) FROM pg_stat_activity WHERE usename = '${PG_DP_USER}'"; }
# wait_data_path_recovered -- unknown keys until the store itself refuses one
# (a 4xx is the store's "no such key"; 503 is still the outage or the
# circuit's cool-down; 000 is a hang). Up to 20 s.
wait_data_path_recovered() {
  local i r c
  for i in $(seq 1 40); do
    r=$(req 2041 "$body_llama" -H "X-Api-Key: lxb_nosuch_recover_${RANDOM}${RANDOM}")
    last_nonce >/dev/null
    c=$(http_code_of "$r")
    case "$c" in 4*) RECOVER_CODE=$c; return 0 ;; esac
    sleep 0.5
  done
  RECOVER_CODE=$c
  return 1
}

echo ""
echo "QOS-STALL-001: a warm, idle pool, then the store is paused. Every"
echo "               surface answers inside its budget: the management write"
echo "               504, the cache miss 503, the cached identity 200,"
echo "               readiness 503, the objective read 200 with"
echo "               store_reachable=false; and the counter names the write."
sleep 1.2 # f1 carries rps=1 from QOS-OUT; one refill since its last request
qreq 2063 "Authorization: Bearer $TOK_f1"
chk_code     "QOS-STALL-001 the cached identity is served before the stall" 200 "$QR"
STALL_CONNS0=$(pg_conns)
STALL_WOU0=$(metric_value loxilb_ai_store_write_outcome_unknown_total)
STALL_OP="stall-$(date +%s)-$$"
STALL_BODY="{\"tenant_id\":\"$QOS_OUT_T\",\"name\":\"stall-create\",\"client_op_id\":\"$STALL_OP\"}"
# Two management reads, then the pause, then the write, with nothing in
# between: the pooled connection the write will use has then been reused
# at least once and less than a second ago. The driver pings a connection on
# its first reuse and again after a second idle, and a ping against a stall
# absorbs the whole budget -- the statement is never sent and the answer is
# 503, which is the OTHER contract (the first run of this case put a metric
# scrape and a sleep here and measured exactly that).
mgmt_call GET "/config/ai/apikey?tenant_id=$QOS_OUT_T"
mgmt_call GET "/config/ai/apikey?tenant_id=$QOS_OUT_T"
chk_code     "QOS-STALL-001 the management plane reads before the stall" 200 "$MGMT_BODY"
pg_pause
mgmt_call POST /config/ai/apikey "$STALL_BODY"
chk_code     "QOS-STALL-001 a management write under the stall is answered 504" 504 "$MGMT_BODY"
chk_has      "QOS-STALL-001 with the outcome-unknown code" "ai_key_store_outcome_unknown" "$MGMT_BODY"
chk_not_has  "QOS-STALL-001 and not as 'nothing was written'" "ai_key_store_unavailable" "$MGMT_BODY"
chk_within   "QOS-STALL-001 inside the operation budget (3 s) plus margin" "$MGMT_MS" 4500
t0=$(date +%s%N)
qreq 2041 "X-Api-Key: lxb_nosuch_stall_${RANDOM}${RANDOM}"
STALL_MISS_MS=$(ms_since "$t0"); STALL_MISS_NONCE=$QR_NONCE
chk_code     "QOS-STALL-001 an unknown key is refused during the stall" 503 "$QR"
chk_has      "QOS-STALL-001 with the store's code" "policy_store_unavailable" "$QR"
chk_within   "QOS-STALL-001 inside the lookup budget (300 ms) plus margin" "$STALL_MISS_MS" 1500
chk_receipt  "QOS-STALL-001 and it never reached the backend" 0 "$STALL_MISS_NONCE"
sleep 1.2
qreq 2063 "Authorization: Bearer $TOK_f1"
STALL_HIT_NONCE=$QR_NONCE
chk_code     "QOS-STALL-001 the cached identity is still served during the stall" 200 "$QR"
chk_receipt  "QOS-STALL-001 and reached the backend exactly once" 1 "$STALL_HIT_NONCE"
mgmt_call GET /status/ready
chk_code     "QOS-STALL-001 /status/ready answers 503 during the stall" 503 "$MGMT_BODY"
chk_within   "QOS-STALL-001 inside the ping budget (1 s) plus margin" "$MGMT_MS" 2500
# The refresher reads every LLB_AI_OBJECTIVE_REFRESH_SEC (10 s) under its own
# 3 s budget; one interval plus one budget is the bound on the flip.
flipped=0
for i in $(seq 1 16); do
  mgmt_call GET /config/ai/objective
  if [ "$MGMT_CODE" = 200 ] && [ "$(mgmt_json '.store_reachable')" = "false" ]; then flipped=1; break; fi
  sleep 1
done
chk_num      "QOS-STALL-001 GET /config/ai/objective keeps answering 200 and reports store_reachable=false within one refresh interval" 1 "$flipped"
chk_has      "QOS-STALL-001 from the snapshot the gateway applies" '"objectiveAttr"' "$MGMT_BODY"
STALL_WOU1=$(metric_value loxilb_ai_store_write_outcome_unknown_total)
chk_metric_delta "QOS-STALL-001 loxilb_ai_store_write_outcome_unknown_total counts the one write answered 504" 1 "$STALL_WOU0" "$STALL_WOU1"
pg_unpause
note_case "QOS-STALL-001"
if wait_data_path_recovered; then
  echo "  [PASS] QOS-STALL-001 the data path answers from the store again after the pause ends (unknown key -> $RECOVER_CODE)"; PASS=$((PASS + 1))
else
  echo "  [FAIL] QOS-STALL-001 the data path did not recover within 20 s of the pause ending (last code $RECOVER_CODE)"; FAIL=$((FAIL + 1))
fi
chk_receipt  "QOS-STALL-001 the cached request's receipt did not grow after recovery" 1 "$STALL_HIT_NONCE"
chk_receipt  "QOS-STALL-001 the refused request did not reach the backend late" 0 "$STALL_MISS_NONCE"
# What the 504 left behind is read back, as the contract says, and printed:
# the create runs as one transaction, and a stall that swallows its BEGIN
# leaves nothing, while one that swallows a later statement may leave the
# row. Either is consistent with "outcome unknown"; QOS-STALL-002 asserts
# that the retry converges whichever it was.
mgmt_call GET "/config/ai/apikey?tenant_id=$QOS_OUT_T"
STALL_LANDED=$(mgmt_json "[.[] | select(.client_op_id==\"$STALL_OP\")] | length")
echo "  the write answered 504 $(case "$STALL_LANDED" in 1) echo 'LANDED: the key exists';; 0) echo 'did not land: no key';; *) echo "is unreadable ($STALL_LANDED)";; esac) once the store resumed"
# The data-plane role's server-side connection count is printed, not
# scored: the recovery drive above legitimately opens fresh connections, and
# the one that stalled is only discarded at its next checkout, so the count
# can read higher here on a healthy gateway. The leak oracle that holds is
# the pool's own cap, which database/sql never exceeds.
STALL_CONNS1=$(pg_conns)
echo "  data-plane connections at the store: $STALL_CONNS0 before the stall, $STALL_CONNS1 after recovery (the pool is capped at 10)"

echo ""
echo "QOS-STALL-002: the retry of the create answered 504 converges on one"
echo "               key: same client_op_id, same key_id if the first landed,"
echo "               one row either way, a secret that works, and a further"
echo "               retry refused once that secret has authenticated."
mgmt_call POST /config/ai/apikey "$STALL_BODY"
chk_code     "QOS-STALL-002 the retry is answered 201" 201 "$MGMT_BODY"
STALL_KEY_ID=$(mgmt_json '.key_id'); STALL_RAW=$(mgmt_json '.raw_key'); STALL_REUSED=$(mgmt_json '.reused')
case "$STALL_LANDED" in
  1) chk_num "QOS-STALL-002 reused=true: the retry converged on the row the first create left" 1 "$([ "$STALL_REUSED" = true ] && echo 1 || echo 0)" ;;
  0) chk_num "QOS-STALL-002 reused=false: nothing had landed, so the retry created the key" 1 "$([ "$STALL_REUSED" = false ] && echo 1 || echo 0)" ;;
esac
mgmt_call GET "/config/ai/apikey?tenant_id=$QOS_OUT_T"
chk_num      "QOS-STALL-002 exactly one key carries the operation id" 1 "$(mgmt_json "[.[] | select(.client_op_id==\"$STALL_OP\")] | length")"
chk_num      "QOS-STALL-002 and it is the key the retry answered with" 1 "$(mgmt_json "[.[] | select(.client_op_id==\"$STALL_OP\" and .key_id==\"$STALL_KEY_ID\")] | length")"
qreq 2041 "X-Api-Key: $STALL_RAW"
chk_code     "QOS-STALL-002 the secret the retry delivered authenticates" 200 "$QR"
chk_receipt  "QOS-STALL-002 and the request reached the backend" 1 "$QR_NONCE"
# The first use is recorded off the proxy worker; the refusal follows within
# a few hundred milliseconds, polled rather than assumed.
STALL_RETRY_CODE=""
for i in $(seq 1 12); do
  mgmt_call POST /config/ai/apikey "$STALL_BODY"
  STALL_RETRY_CODE=$MGMT_CODE
  [ "$STALL_RETRY_CODE" = 409 ] && break
  sleep 0.25
done
chk_code     "QOS-STALL-002 a retry after the key has authenticated is refused" 409 "$MGMT_BODY"
chk_has      "QOS-STALL-002 with the already-delivered code" "api_key_already_delivered" "$MGMT_BODY"
chk_has      "QOS-STALL-002 naming the key to read back" "$STALL_KEY_ID" "$MGMT_BODY"
chk_not_has  "QOS-STALL-002 and never the secret" "$STALL_RAW" "$MGMT_BODY"
sleep 1.2
qreq 2041 "X-Api-Key: $STALL_RAW"
chk_code     "QOS-STALL-002 the refused retry did not rotate the secret in use" 200 "$QR"
mgmt_call GET "/config/ai/apikey?tenant_id=$QOS_OUT_T"
chk_num      "QOS-STALL-002 still exactly one key for the operation" 1 "$(mgmt_json "[.[] | select(.client_op_id==\"$STALL_OP\")] | length")"
mgmt_call DELETE "/config/ai/apikey/$STALL_KEY_ID"
chk_code     "QOS-STALL-002 the key is removed again" 204 "$MGMT_BODY"

echo ""
echo "QOS-STALL-003: the stall arrives mid-statement. An ACCESS EXCLUSIVE lock"
echo "               on api_keys is held by another session, so a lookup that"
echo "               reaches the server waits inside the statement; the lookup"
echo "               budget bounds that wait too."
docker exec "$PG_NAME" psql -U "$PG_OWNER" -d "$PG_DB" -Atc \
  "BEGIN; LOCK TABLE ${PG_SCHEMA}.api_keys IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(6); COMMIT;" >/dev/null 2>&1 &
STALL_LOCK_PID=$!
sleep 0.7
t0=$(date +%s%N)
qreq 2041 "X-Api-Key: lxb_nosuch_lock_${RANDOM}${RANDOM}"
STALL_LOCK_MS=$(ms_since "$t0"); STALL_LOCK_NONCE=$QR_NONCE
chk_code     "QOS-STALL-003 an unknown key is refused while its statement waits on the lock" 503 "$QR"
chk_has      "QOS-STALL-003 with the store's code" "policy_store_unavailable" "$QR"
chk_within   "QOS-STALL-003 inside the lookup budget (300 ms) plus margin" "$STALL_LOCK_MS" 1500
chk_receipt  "QOS-STALL-003 and it never reached the backend" 0 "$STALL_LOCK_NONCE"
sleep 1.2
qreq 2063 "Authorization: Bearer $TOK_f1"
chk_code     "QOS-STALL-003 the cached identity is served meanwhile" 200 "$QR"
wait $STALL_LOCK_PID 2>/dev/null
note_case "QOS-STALL-003"
if wait_data_path_recovered; then
  echo "  [PASS] QOS-STALL-003 the data path answers from the store again once the lock is released (unknown key -> $RECOVER_CODE)"; PASS=$((PASS + 1))
else
  echo "  [FAIL] QOS-STALL-003 the data path did not recover within 20 s of the lock's release (last code $RECOVER_CODE)"; FAIL=$((FAIL + 1))
fi
echo "  (the cold outage -- a store that refuses the connection -- is the path the REVOKE cases"
echo "   and ai-authsep DP-16 already drive; a stopped container would change the store's"
echo "   address under the running gateway and is not used here)"

echo ""
echo "-- QOS-ID: identities the bucket keyspace cannot represent --"
echo "   The quota keys are composed by concatenation: the tenant aggregate"
echo "   bucket is the BARE tenant id, tenant|model joins with '|', and the"
echo "   user, key and VIP scopes carry a reserved prefix that the peer-sync"
echo "   wire reads as the scope. So a tenant literally named 'a|b' IS tenant"
echo "   a's model-b bucket, and one named 'uq:a|b' IS a user bucket on the"
echo "   wire. Two identities, one quota."

echo ""
echo "QOS-ID-001: an unsafe identity arriving FROM THE IDP is refused"
echo "            admission, and nothing is delivered."
echo "            x1 and x2 are ordinary Keycloak users whose tenant_id"
echo "            attribute happens to be unrepresentable. A signature does"
echo "            not make a claim safe -- it proves the IdP minted it, and"
echo "            IdPs mint what their directories hold."
echo "            The client body is NOT the oracle here. The 401 surface is"
echo "            deliberately coarse -- every 401-class refusal collapses to"
echo "            invalid_token so the gate cannot be used to probe what an"
echo "            IdP holds -- and the validation metric labels that same"
echo "            coarse code. The reason reaches the gateway log and nowhere"
echo "            else, so the log is what gets read, and the count is taken"
echo "            as a DELTA so an earlier run's lines cannot supply it."
echo "            x1 and x2 exercise DIFFERENT guards: x1's tenant carries the"
echo "            composite-key delimiter, x2's carries a reserved scope"
echo "            prefix and no delimiter at all -- so a build that checked"
echo "            only for '|' would refuse x1 and admit x2."
IDLOG0=$(gw_log_count "unsafe_identity")
IDDEL0=$(gw_log_count "control characters and")
IDPFX0=$(gw_log_count "reserved rate-limit scope prefix")
qreq 2040 "Authorization: Bearer $TOK_x1"
chk_code     "QOS-ID-001 the pipe-bearing tenant claim is refused" 401 "$QR"
chk_receipt  "QOS-ID-001 nothing was delivered" 0 "$QR_NONCE"
qreq 2040 "Authorization: Bearer $TOK_x2"
chk_code     "QOS-ID-001 the reserved-prefix tenant claim is refused" 401 "$QR"
chk_receipt  "QOS-ID-001 nothing was delivered" 0 "$QR_NONCE"
IDLOG1=$(gw_log_count "unsafe_identity")
IDDEL1=$(gw_log_count "control characters and")
IDPFX1=$(gw_log_count "reserved rate-limit scope prefix")
chk_num      "QOS-ID-001 both refusals are attributed to the identity, not to a bad token" 2 $((IDLOG1 - IDLOG0))
chk_num      "QOS-ID-001 exactly one was the delimiter guard" 1 $((IDDEL1 - IDDEL0))
chk_num      "QOS-ID-001 and exactly one was the reserved-prefix guard" 1 $((IDPFX1 - IDPFX0))
echo "  Non-vacuity: a SAFE identity on the same port, in the same moment, is served."
qreq 2040 "Authorization: Bearer $TOK_z"
chk_code     "QOS-ID-001 a safe neighbour identity is still admitted" 200 "$QR"
chk_receipt  "QOS-ID-001 and it reached the backend" 1 "$QR_NONCE"

echo ""
echo "QOS-ID-002: neighbour identities do not alias one another's quota, and"
echo "            the config surfaces refuse the names that would make them."
echo "            The IdP half is guarded above; these are the OPERATOR"
echo "            surfaces, which reach the same bucket keys by a different"
echo "            road."
qos_cfg POST /config/ai/tenant/ratelimit \
  "{\"tenant_id\":\"tenant-qi|llama-70b\",\"tokens_per_min\":100}"
chk_num      "QOS-ID-002 a tenant named like a tenant|model key is refused" 1 \
             "$(case "$QOS_CFG_CODE" in 4*) echo 1;; *) echo 0;; esac)"
QOS_CFG_FRESH=0
qos_cfg POST /config/ai/tenant/ratelimit \
  "{\"tenant_id\":\"uq:tenant-qi|z\",\"tokens_per_min\":100}"
chk_num      "QOS-ID-002 a tenant carrying a reserved scope prefix is refused" 1 \
             "$(case "$QOS_CFG_CODE" in 4*) echo 1;; *) echo 0;; esac)"
QOS_CFG_FRESH=0
qos_cfg POST /config/ai/tenant/ratelimit \
  "{\"tenant_id\":\"tenant-qi\",\"tokens_per_min\":100,\"model_limits\":[{\"model\":\"llama|70b\",\"tokens_per_min\":10}]}"
chk_num      "QOS-ID-002 a MODEL name carrying the delimiter is refused" 1 \
             "$(case "$QOS_CFG_CODE" in 4*) echo 1;; *) echo 0;; esac)"
QOS_CFG_FRESH=0
qos_cfg POST /config/ai/apikey \
  "{\"tenant_id\":\"v:10.10.10.254:2040\",\"name\":\"alias-probe\",\"allowed_models\":[\"llama-70b\"]}"
chk_num      "QOS-ID-002 an API KEY minting such a tenant is refused too" 1 \
             "$(case "$QOS_CFG_CODE" in 4*) echo 1;; *) echo 0;; esac)"
QOS_CFG_FRESH=0
echo "  Non-vacuity: the same surfaces accept an ordinary name."
qos_cfg POST /config/ai/tenant/ratelimit "{\"tenant_id\":\"tenant-qi\",\"tokens_per_min\":100000}"
qos_cfg_ok   "QOS-ID-002 an ordinary tenant_id is still accepted"

echo "  And the runtime half: z and zz differ only by a repeated character,"
echo "  so a key built without a delimiter would put them in one bucket."
qos_cfg POST /config/ai/user/ratelimit \
  "{\"tenant_id\":\"tenant-qi\",\"user_id\":\"$SUB_z\",\"rps\":1}"
qos_cfg_ok   "QOS-ID-002 an explicit rps=1 row for z alone"
qos_pair 2063 "Authorization: Bearer $TOK_z" "Authorization: Bearer $TOK_z"
qos_gap_ok   "QOS-ID-002 z's pair decided inside one refill"
chk_code     "QOS-ID-002 z's first request admitted" 200 "$QP1"
chk_code     "QOS-ID-002 z's second request refused by its own row" 429 "$QP2"
chk_has      "QOS-ID-002 by the user rung" "user_rate_limit_exceeded" "$QP2"
qos_pair 2063 "Authorization: Bearer $TOK_zz" "Authorization: Bearer $TOK_zz"
qos_gap_ok   "QOS-ID-002 zz's pair decided inside one refill"
chk_code     "QOS-ID-002 zz's first request admitted" 200 "$QP1"
chk_code     "QOS-ID-002 zz's second request admitted - z's row did not reach it" 200 "$QP2"
chk_receipt  "QOS-ID-002 and zz's second request reached the backend" 1 "$QP2_NONCE"

# Fault-injection hygiene. Not asserted: the verdicts are already in, and a
# teardown failure must not be reported as a product verdict.
qos_cfg DELETE "/config/ai/user/ratelimit/$QOS_OUT_T/$SUB_f1"
qos_cfg DELETE "/config/ai/user/ratelimit/tenant-qi/$SUB_z"
qos_cfg POST /config/ai/tenant/ratelimit \
  "{\"tenant_id\":\"$QOS_FI_T\",\"tokens_per_min\":0,\"model_limits\":[{\"model\":\"mistral-7b\",\"tokens_per_min\":0},{\"model\":\"llama-70b\",\"tokens_per_min\":0}]}"
qos_cfg POST /config/ai/tenant/ratelimit '{"tenant_id":"tenant-qi","tokens_per_min":0}'
QOS_CFG_FRESH=0

# Hygiene: the rule-scope rows outlive the cases that needed them, and the
# next thing to run on :2059/:2060 would inherit limits it never asked for.
# Not asserted - the cases that matter have already been decided, and a
# teardown failure here must not be reported as a product verdict.
qos_cfg DELETE "/config/ai/ratelimit/defaults/rule?rule_ident=10.10.10.254:2059"
qos_cfg DELETE "/config/ai/ratelimit/defaults/rule?rule_ident=10.10.10.254:2060"
qos_cfg DELETE "/config/ai/user/ratelimit/$QOS_T/$SUB_q1"
qos_cfg POST /config/ai/tenant/ratelimit '{"tenant_id":"tenant-qt","tokens_per_min":0}'
QOS_CFG_FRESH=0

echo ""
echo "== H2-LIFE: the HTTP/2 connection and stream lifecycle =="
echo "   Everything above that aborts a request aborts an HTTP/1.1 one, and"
echo "   HTTP/2 does not settle where HTTP/1.1 settles. An H/1.1 connection"
echo "   releases an unspent claim from the teardown path in proxy_pdestroy;"
echo "   an H/2 stream settles either at its OWN close (nghttp2's stream-close"
echo "   callback) or, if the connection dies with streams still in flight,"
echo "   from a deferred sweep of the session. Those are two recorders, and"
echo "   the same suite already learned the hard way that a sibling recorder"
echo "   proves nothing about its twin -- :2055 said nothing about :2056."
echo ""
echo "   So each case below names WHICH teardown it drives, and proves it"
echo "   drove it: the driver reports whether the stream was really still in"
echo "   flight when it was cancelled, and a case whose stream had already"
echo "   been answered is measuring an ordinary served response."
echo ""
echo "   Per the plan's rule for this phase, the verdict is reservation state"
echo "   and metric receipts, not traffic success: an aborted request has no"
echo "   client-visible outcome to assert, and every one of these paths"
echo "   degrades gracefully enough that traffic alone would stay green."

# tenant-hl is armed wide enough that three concurrent claims fit inside it
# with room to spare, and the probe that follows is sized so that exactly one
# unreleased claim is enough to refuse it. Sizing it any tighter would make
# the verdict turn on the prompt-token ESTIMATE, which is not the thing under
# test; sizing it looser would let a leak hide.
#   bucket                 4000
#   each in-flight claim   ~1030  (max_tokens 1000 + the prompt estimate)
#   the probe              ~3530  (max_tokens 3500)
# All three claims released -> 4000 available -> the probe is admitted.
# One claim stranded        -> 2970 available -> the probe is refused.
H2L_T=tenant-hl
qos_cfg POST /config/ai/tenant/ratelimit \
  "{\"tenant_id\":\"$H2L_T\",\"tokens_per_min\":4000}"
qos_cfg_ok   "H2-LIFE-001 tenant-hl armed at 4000 tokens/min"

# h2life <mode> <port> <token> [extra args...] -- one lifecycle drive.
# Publishes H2L_OUT (every line) and H2L_SUM (the summary line), because the
# summary is what says whether the case drove the shape it claims. Run
# directly and NOT inside $( ) by the callers that need a nonce, for the
# reason new_nonce documents.
h2life() {
  local mode=$1 port=$2 tok=$3; shift 3
  printf '%s' "$tok" > .tok_h2life
  H2L_OUT=$($hexec l3h1 python3 ./h2_life.py "$mode" "$VIP" "$port" \
              --token-file "$(pwd)/.tok_h2life" "$@" 2>/dev/null)
  rm -f .tok_h2life
  H2L_SUM=$(echo "$H2L_OUT" | grep '"summary"')
}

# h2l_mint <user> -> a fresh access token, or "".
# h2l_tokens <case-id> -- refresh every identity this block drives.
#
# 🚨 Not optional, and not a nicety. The realm's accessTokenLifespan is 300s
# and config.sh mints every credential the suite uses at setup time. The
# blocks above spend most of that window; THIS block then adds three
# quota-epoch alignments, each of which can sleep up to a minute. The last
# case ran with a token that had expired 90s earlier, and what it reported was
# a 401 -- the bearer gate refusing an expired credential, which is CORRECT
# behaviour -- dressed up as a broken HTTP/2 lifecycle path. Minting per case
# keeps the credential out of the variables under test.
h2l_mint() {
  curl -s --max-time 10 -X POST     -d "client_id=aigw-client" -d "username=$1" -d "password=${1}pw"     -d "grant_type=password"     "$KC_ISSUER/protocol/openid-connect/token" |
    python3 -c "import sys,json; print(json.load(sys.stdin).get('access_token',''))" 2>/dev/null
}
h2l_tokens() {
  local case=$1
  TOK_hl1=$(h2l_mint hl1)
  TOK_hl2=$(h2l_mint hl2)
  TOK_ALICE=$(h2l_mint alice)
  # An empty token is not a small problem: every request below would be
  # refused 401 and every case would report the product as broken. Named here
  # so the run says "the harness could not get a credential" instead.
  if [ -z "$TOK_hl1" ] || [ -z "$TOK_hl2" ] || [ -z "$TOK_ALICE" ]; then
    note_case "$case"
    echo "  [FAIL] $case - could not mint fresh credentials from the IdP; every"
    echo "         assertion below would read a 401 and blame the gateway"
    FAIL=$((FAIL + 1))
  fi
}

# gw_rss_kb -- the gateway's resident set, from the kernel rather than from
# anything the binary reports about itself.
gw_pid() {
  docker exec llb1 sh -c \
    'for p in /proc/[0-9]*; do
       case "$(cat $p/comm 2>/dev/null)" in loxilb) echo ${p#/proc/}; break;; esac
     done' 2>/dev/null | head -1
}

gw_rss_kb() {
  local pid; pid=$(gw_pid)
  [ -n "$pid" ] || { echo unreadable; return; }
  docker exec llb1 sh -c "awk '/VmRSS/{print \$2}' /proc/$pid/status" 2>/dev/null |
    tr -dc '0-9'
}

# gw_vmdata_kb -- the process's DATA segment, which is where a malloc leak has
# to end up and the only one of these numbers that behaves like a measurement.
#
# VmRSS counts resident PAGES, so it answers a different question than "how
# much has this process allocated and not given back":
#
#   * it includes ~52 MB of file-backed text and rodata, nothing to do with
#     the heap;
#   * the Go runtime scavenger returns pages on its own schedule, so RSS falls
#     by megabytes between two samples with no allocation involved;
#   * and a leak served from glibc chunks that are ALREADY resident does not
#     move it at all -- pages the kernel has counted once get reused.
#
# VmData only moves when the allocator has to extend, and is never scavenged
# back. Measured on the bed against a deliberate 1 kB-per-stream leak compiled
# into this very deny path, driven in blocks of 1500 streams:
#
#   leaked build   VmData +1544 +1548 +1552 +1544 kB per 1500 streams
#                  = 1.03 kB/stream recovered against 1.00 kB/stream injected
#   stock build    VmData +28 kB TOTAL over 15000 streams
#
# A 550x separation, and the instrument recovers the leak RATE to within 3%.
# Over the same traffic VmRSS on the leaked build read +3840, then +3076, then
# +5544 kB -- it moves, but neither monotonically nor proportionally, which is
# why no threshold over it was going to be both sensitive and stable.
gw_vmdata_kb() {
  local pid; pid=$(gw_pid)
  [ -n "$pid" ] || { echo unreadable; return; }
  docker exec llb1 sh -c "awk '/VmData/{print \$2}' /proc/$pid/status" 2>/dev/null |
    tr -dc '0-9'
}

# gw_threads -- the process's OS thread count, straight from the kernel. The Go
# runtime starts a thread whenever a P is handed off during a blocking cgo
# call or syscall, and never retires one, so the count only ever steps up --
# and each step costs the DATA segment one thread stack (sized from the
# container's soft stack limit) plus the 128 KiB top-pad arena glibc opens on
# that thread's first malloc. That is not per-stream state. It is observed
# here directly rather than inferred from the size of a jump.
gw_threads() {
  local pid; pid=$(gw_pid)
  [ -n "$pid" ] || { echo unreadable; return; }
  docker exec llb1 sh -c "awk '/^Threads:/{print \$2}' /proc/$pid/status" 2>/dev/null |
    tr -dc '0-9'
}

# gw_stack_limit_kb -- the soft stack limit a new thread's stack is sized from,
# printed beside a thread event so the arithmetic of its VmData step is visible.
gw_stack_limit_kb() {
  local pid; pid=$(gw_pid)
  [ -n "$pid" ] || { echo unreadable; return; }
  docker exec llb1 sh -c "awk '/^Max stack size/{ if (\$4 == \"unlimited\") print \$4; else print int(\$4 / 1024) }' /proc/$pid/limits" 2>/dev/null |
    tr -dc '0-9a-z'
}

# gw_tasks -- "tid comm" per thread, sorted, so a thread event can name what
# arrived: the Go runtime's threads carry the process name, a thread the C side
# started carries whatever it was given.
gw_tasks() {
  local pid; pid=$(gw_pid)
  [ -n "$pid" ] || return
  docker exec llb1 sh -c 'for t in /proc/'"$pid"'/task/*; do printf "%s %s\n" "${t##*/}" "$(cat $t/comm 2>/dev/null)"; done' 2>/dev/null | sort
}

# gw_go_bookkeeping_kb -- what the Go runtime has taken from the OS for its
# own bookkeeping, from its own accounting on the metrics endpoint: span and
# cache descriptors, GC metadata, profiling buckets and the immortal-metadata
# chunks behind them (mspan_sys, mcache_sys, gc_sys, buck_hash_sys,
# other_sys). It grows in 256 KiB chunks at moments the runtime chooses and is
# never returned; it is not stream state, and the runtime reports it exactly
# when it maps it, so it is READ here, not inferred from a jump. The heap
# (heap_sys) and goroutine stacks (stack_sys) are not in this sum. H2-LIFE-003
# no longer scores with it: it is printed as the previous formula's figure,
# and the score subtracts the runtime's total instead (see the case's header
# for what that means for a Go-side leak: below a large rate, it is not seen).
gw_go_bookkeeping_kb() {
  local body
  body=$($hexec l3h1 curl -s --max-time 8 "http://$VIP:11111/netlox/v1/metrics" 2>/dev/null)
  case "$body" in
    *go_memstats_other_sys_bytes*) ;;
    *) echo unreadable; return ;;
  esac
  printf '%s\n' "$body" | awk '
    /^go_memstats_(mspan|mcache|gc|buck_hash|other)_sys_bytes / { sum += $2 + 0 }
    END { printf "%d", sum / 1024 }'
}
# gw_go_heap_kb -- heap_sys, printed beside the verdict so a Go-side leak is
# visible as such; it stays inside the scored number.
gw_go_heap_kb() {
  local body
  body=$($hexec l3h1 curl -s --max-time 8 "http://$VIP:11111/netlox/v1/metrics" 2>/dev/null)
  case "$body" in
    *go_memstats_heap_sys_bytes*) ;;
    *) echo unreadable; return ;;
  esac
  printf '%s\n' "$body" | awk '/^go_memstats_heap_sys_bytes / { printf "%d", ($2 + 0) / 1024 }'
}
# gw_go_pageheap_sys_kb -- two numbers from ONE scrape, "<page heap> <sys>":
#
#   * the page heap, heap_sys + stack_sys + gc_sys: everything the runtime
#     carves from its page heap, so it grows only when the runtime maps more.
#     heap_sys alone is not that: the runtime computes it as the page heap
#     MINUS in-use stack spans and GC work buffers, so it falls and rises
#     again as goroutine stacks and GC work buffers are taken from the heap
#     and returned, without a byte being mapped;
#   * sys (go_memstats_sys_bytes): the runtime's own total of everything it
#     has mapped from the OS, heap, stacks and bookkeeping alike.
#
# H2-LIFE-003 reads this around every data-segment read: the page heap tells
# a round in which the runtime grew its heap, and sys at the window's two ends
# is what the score subtracts. One scrape for both, so the case scrapes the
# endpoint exactly as often as before. Either number that cannot be read is
# printed as "unreadable".
gw_go_pageheap_sys_kb() {
  local body
  body=$($hexec l3h1 curl -s --max-time 8 "http://$VIP:11111/netlox/v1/metrics" 2>/dev/null)
  case "$body" in
    *go_memstats_heap_sys_bytes*) ;;
    *) echo "unreadable unreadable"; return ;;
  esac
  printf '%s\n' "$body" | awk '
    /^go_memstats_(heap|stack|gc)_sys_bytes / { sum += $2 + 0; n++ }
    /^go_memstats_sys_bytes /                 { sys = $2 + 0; s = 1 }
    END {
      if (n == 3) printf "%d ", sum / 1024; else printf "unreadable "
      if (s)      printf "%d", sys / 1024;  else printf "unreadable"
    }'
}

# gw_maps_snapshot -- one line per private writable mapping of the gateway
# process, "start-end size_kB name", so two snapshots can say WHICH mapping a
# data-segment jump landed in: the brk heap ([heap]), the Go arenas (the
# 0xc000000000 range), or an anonymous glibc arena. Diagnostic only; a
# VmData verdict that cannot say where the bytes went has been argued over
# before, and this is the line that ends the argument.
gw_maps_snapshot() { # gw_maps_snapshot <file>
  local pid; pid=$(gw_pid)
  [ -n "$pid" ] || { : > "$1"; return; }
  docker exec llb1 sh -c "cat /proc/$pid/maps" 2>/dev/null | python3 -c '
import sys
prev_end, prev_guard = None, False
for line in sys.stdin:
    f = line.split()
    if len(f) < 5:
        continue
    lo, hi = f[0].split("-")
    name = f[5] if len(f) > 5 else "[anon]"
    # an inaccessible anonymous page directly below a writable mapping is the
    # guard glibc puts under every thread stack; remember it for the next line
    guarded = prev_guard and prev_end == lo
    prev_end, prev_guard = hi, (f[1] == "---p" and name == "[anon]")
    if not f[1].startswith("rw") or not name.startswith("["):
        continue                      # file-backed data: not the heap
    print(lo, hi, (int(hi, 16) - int(lo, 16)) // 1024, name,
          "guarded" if guarded else "-")' > "$1"
}
# Keyed by START address: a glibc arena or the brk heap grows at its end, so a
# grown mapping must read as "grew from", not as a brand-new one of its full size.
gw_maps_growth() { # gw_maps_growth <before> <after>  -- mappings that grew or appeared
  python3 -c '
import sys
def load(path):
    d = {}
    for line in open(path):
        f = line.split()
        if len(f) == 5:
            d[f[0]] = (f[1], int(f[2]), f[3], f[4])
    return d
before, after = load(sys.argv[1]), load(sys.argv[2])
grown = []
for lo, (hi, kb, name, guard) in after.items():
    was = before[lo][1] if lo in before else 0
    if kb > was:
        grown.append((kb - was, lo, hi, name, was, guard))
for d, lo, hi, name, was, guard in sorted(grown, reverse=True)[:6]:
    how = "new" if was == 0 else "grew from %d kB" % was
    shape = ", above a guard page: thread-stack shape" if guard == "guarded" else ""
    print("%s-%s +%d kB %s (%s%s)" % (lo, hi, d, name, how, shape))' "$1" "$2"
}

# h2l_sample -- the two families every case here reads, sampled together so
# a case cannot accidentally compare a request count from one moment with a
# token count from another.
h2l_sample() {
  H2L_REQ=$(metric_labeled loxilb_ai_requests_total "tenant=\"$H2L_T\"" 'outcome="completed"')
  H2L_TOK=$(metric_labeled loxilb_ai_tokens_consumed_total "tenant=\"$H2L_T\"")
}
h2l_delta_ok() { # h2l_delta_ok <name> <want-requests> <want-tokens> <req0> <tok0>
  local name=$1 wr=$2 wt=$3 r0=$4 t0=$5
  if [ "$r0" = "unreadable" ] || [ "$H2L_REQ" = "unreadable" ] ||
     [ "$t0" = "unreadable" ] || [ "$H2L_TOK" = "unreadable" ]; then
    note_case "$name"
    echo "  [FAIL] $name - the metric scrape failed; neither a phantom record nor a"
    echo "         phantom charge can be ruled out from an unreadable family"
    FAIL=$((FAIL + 1)); return
  fi
  chk_num "$name completed-request records" "$wr" $((H2L_REQ - r0))
  chk_num "$name tokens charged"            "$wt" $((H2L_TOK - t0))
}

echo ""
echo "H2-LIFE-001: a client RST_STREAM on a stream that is still in flight"
echo "             releases its reservation and does NOT fabricate a"
echo "             completed request."
echo "             The backend is held for 5s and the stream is cancelled"
echo "             after 1.5s, so no backend status was ever seen for it."
echo "             The CONNECTION is then closed cleanly, which is what"
echo "             isolates this case: the stream settles through nghttp2's"
echo "             own stream-close callback, not through the"
echo "             connection-teardown sweep that H2-LIFE-002 drives."
echo "             Two things must be true afterwards, and they are"
echo "             independent: the claim is back (so the next full-size"
echo "             request is admitted), and loxilb_ai_requests_total gained"
echo "             NOTHING for the cancelled stream -- a request that never"
echo "             received a status did not complete, and counting it as a"
echo "             200 both invents served traffic and drags the served"
echo "             latency histogram toward the abort."
h2l_tokens "H2-LIFE-001"
qos_epoch_fresh
h2l_sample; H2L_REQ0=$H2L_REQ; H2L_TOK0=$H2L_TOK
new_nonce; H2L_N1=$(last_nonce)
h2life rst 2067 "$TOK_hl1" --nonce "$H2L_N1" --max-tokens 3000 \
       --delay-ms 5000 --wait-ms 1500
chk_has      "H2-LIFE-001 the stream really was cancelled in flight" '"reset": true' "$H2L_SUM"
chk_has      "H2-LIFE-001 and it had NOT already been answered" '"answered_before_reset": false' "$H2L_SUM"
h2_receipt_at l3ep1 "H2-LIFE-001 the cancelled request HAD reached the backend, so a claim existed" 1 "$H2L_N1"
sleep 8
rreq 2067 "$TOK_hl1" llama-70b 3000 --http2-prior-knowledge
chk_code     "H2-LIFE-001 a full-size request is admitted afterwards - the claim came back" 200 "$RR"
chk_has      "H2-LIFE-001 and it was answered by the h2 pool" "server-h2-llama" "$RR"
chk_not_has  "H2-LIFE-001 it was not refused against a claim nobody released" "token_quota_would_exceed" "$RR"
h2_receipt_at l3ep1 "H2-LIFE-001 and it reached the backend" 1 "$RR_NONCE"
qos_epoch_ok "H2-LIFE-001 the cancel and the probe stayed inside one quota epoch"
sleep "$QOS_SETTLE_WAIT"
h2l_sample
# One record and one charge, both from the PROBE. The cancelled stream saw no
# status and carried no usage, so it owes neither.
h2l_delta_ok "H2-LIFE-001 only the probe was recorded and charged;" 1 12 "$H2L_REQ0" "$H2L_TOK0"

echo ""
echo "H2-LIFE-002: a response whose usage the gateway HAS, on a connection the"
echo "             client destroys before the exchange finishes, is settled"
echo "             exactly once."
echo "             The client dies the instant the response status arrives,"
echo "             with the socket reset rather than closed. Which recorder"
echo "             wins is a race by construction -- the stream's own close"
echo "             may run first, or the connection-teardown sweep may find"
echo "             it still in flight -- and that is precisely the assertion:"
echo "             the answer must be the same either way. Exactly one"
echo "             completed-request record and exactly one charge of 12."
echo "             Two would mean the two recorders both settled the stream;"
echo "             zero would mean neither did and the usage was dropped."
h2l_tokens "H2-LIFE-002"
h2l_sample; H2L_REQ0=$H2L_REQ; H2L_TOK0=$H2L_TOK
new_nonce; H2L_N2=$(last_nonce)
h2life hdrkill 2067 "$TOK_hl1" --nonce "$H2L_N2" --max-tokens 100 \
       --wait-ms 8000 --linger-ms 700
chk_has      "H2-LIFE-002 the response status reached the client before it died" '"saw_headers": true' "$H2L_SUM"
h2_receipt_at l3ep1 "H2-LIFE-002 the request reached the backend" 1 "$H2L_N2"
sleep 8
h2l_sample
h2l_delta_ok "H2-LIFE-002 settled exactly once;" 1 12 "$H2L_REQ0" "$H2L_TOK0"

echo ""
echo "H2-LIFE-003: a stream reset before the gateway's own deny body is"
echo "             drained does not accumulate."
echo "             An H/2 denial is answered by the gateway itself: HEADERS"
echo "             plus a DATA body served from a per-stream provider. A"
echo "             client that resets the stream the moment the headers land"
echo "             leaves that body queued and never read, which is the"
echo "             allocation under test. The client holds its flow-control"
echo "             window at ZERO so the body cannot leave the gateway at"
echo "             all: a denial otherwise arrives as HEADERS+DATA+END_STREAM"
echo "             in one burst, and a stream that has already ended cannot"
echo "             be reset -- the case would silently become a no-op."
echo "             150 of them on ONE connection, so"
echo "             what accumulates is per-STREAM state. The process is driven"
echo "             until its resident set SETTLES, and only then is the slope"
echo "             measured -- warm-up is not the subject and must not be"
echo "             scored as one."
echo "             Verdict: every denial was actually produced, the gateway"
echo "             is still serving afterwards, and the resident set is not"
echo "             climbing with the stream count."
# The budget, and what it can actually see.
#
# 🚨 THIS CASE USED TO SCORE WARM-UP AS A LEAK. Recorded because the shape of
# the mistake matters more than the number that replaced it.
#
# It ran three fixed rounds and required +1024 kB total / +512 kB in the last
# round, calibrated on ONE bed sample that read "+4 kB total, +0 kB last
# round". That sample was taken with the process already warm -- ~500
# assertions of this same suite run before this case -- so the warm-up landed
# outside the measured window by luck of ordering, not by design. First CI
# exposure reported +1684 kB and failed.
#
# Measured afterwards on the bed, same image, same pin (llbigw-2, 4 cores):
#
#   a WARM process:  settles in 2 rounds; slope +4 kB over 900 streams
#   a COLD process:  settles in 13 rounds (1950 streams), with lumps of
#                    +1020 kB as late as round 10; slope +80 kB over 900
#                    streams once settled
#   two identical cold runs disagreed by 45x over the same "settled" window
#   (+28 kB vs +1272 kB / 900 streams) when settledness was ASSUMED
#
# So resident-set growth on this process is lumpy and irreproducible at the
# hundreds-of-kB scale while it warms, and flat afterwards. A fixed round
# count cannot tell those apart in either direction: tightening the ceiling
# flakes, loosening it passes everything. The fix is not a bigger number, it
# is to stop assuming the precondition and start PROVING it -- drive until two
# consecutive rounds are quiet, then measure.
#
# 🚨 AND THEN IT SCORED THE WRONG NUMBER. Proving the process had SETTLED
# was the right fix to the version above, but the reading taken afterwards was
# still VmRSS, and VmRSS cannot answer this question at all -- see
# gw_vmdata_kb for the measurement that shows it. Nine hosted-runner samples
# of this case, every one on a settled process and none on a branch that
# touched the datapath:
#
#   passed  +52  +68  +152  +220  +264  +292 kB / 900 streams
#   failed  +540  +636  +744 kB / 900 streams        ceiling 384
#
# The ceiling sat INSIDE its own noise band, so the verdict was decided by
# whether a lump landed in the window. Three pull requests were turned red by
# it. Raising the number would only have moved the coin-flip.
#
# The instrument is now the DATA segment, because it does not move for reasons
# that have nothing to do with allocation. In the same run where VmRSS moved
# -916 kB, VmData moved +4. That is what fixes the flake, and it fixes it on
# principle rather than by widening a band.
#
# 🚨 WHAT THIS CASE STILL CANNOT DO, MEASURED RATHER THAN ASSUMED.
#
# A 1 kB-per-stream leak was compiled into this deny path -- malloc + memset,
# the pointer published to a volatile sink so the optimiser could not drop it,
# the symbol verified present in the shipped binary -- and the suite run:
#
#   1200 denied streams = 1.2 MB leaked   VmData moved +4 kB.  The case PASSED.
#
# It is not the instrument. Driven against a FRESHLY configured gateway the
# very same build separates cleanly:
#
#   leaked build   VmData +1544 +1548 +1552 +1544 kB per 1500 streams
#                  = 1.03 kB/stream recovered against 1.00 kB/stream injected
#   stock build    VmData +28 kB TOTAL over 15000 streams
#
# The difference is WHERE in the suite this case runs. By the time it executes,
# ~500 assertions have built a multi-megabyte free pool inside the allocator,
# and a leak of about a megabyte is served from chunks that are already mapped.
# Nothing extends, so nothing moves -- and that absorption applies to VmRSS and
# VmData alike. The old "+1024 kB catches a 2 kB/stream structure" arithmetic
# never held at this position either; it was arithmetic, not a measurement.
#
# So what this case actually holds down is: every stream really was refused and
# reset with its body still queued, the gateway still serves HTTP/2 afterwards,
# and the data segment is not growing at the MEGABYTE scale. That is worth
# having and it is stated here rather than dressed up as leak detection.
#
# Catching the kilobyte-per-stream class needs one of two things, both of which
# are decisions rather than a threshold:
#   * allocator IN-USE bytes (mallinfo2 / malloc_info on a debug endpoint),
#     which is immune to the free pool and is a product change; or
#   * a drive long enough to exhaust that pool -- tens of thousands of streams,
#     which is minutes of runtime and belongs behind an opt-in flag.
#
# The per-round series is printed on pass and on fail -- without it neither
# verdict was interpretable, which is why nobody could say whether any of
# those CI failures was a leak. VmRSS is printed beside it as a diagnostic and
# is deliberately NOT scored.
#
# The deny BODY alone is a couple of hundred bytes; the body release stays
# covered by the drive-shape assertion -- every stream really was refused and
# reset with its body still queued -- and by the gateway still serving after.
#
# 🚨 A THREAD IS NOT A LEAK, AND IT IS COUNTED, NOT GUESSED AT.
#
# On main this case went red four times in five runs with the same signature:
# ONE scored round moved the data segment by exactly 16516 kB (twice by
# 33032 = 2 x 16516), the other five rounds by 0-4 kB, and the growth landed
# in one new 16384 kB anonymous mapping in the mmap area -- not the Go arenas
# at 0xc000000000, not [heap] -- plus one new 132 kB mapping at a 64 MiB
# aligned address. That is the cost of one new OS thread: a stack sized from
# the container's soft stack limit, and the 128 KiB top-pad arena glibc opens
# on the thread's first malloc. No C request of that size exists (a malloc
# interposer on the bed saw none outside start-up), every C-side thread is
# started at initialisation (the proxy's workers, the notifier pool, the
# datapath rings and monitor), and the deny decision itself crosses into Go:
# the bearer arm is a cgo export called from the proxy thread, so the Go
# runtime is on this path with every stream. It starts a thread whenever a P
# is handed off during a blocking cgo call or syscall, never retires it, and
# does so at a moment of its own choosing -- which is why the lump fell in a
# random round and never twice in the same one.
#
# So the thread count (/proc/<pid>/status Threads:) is now part of what
# "settled" means: warm-up needs two quiet rounds on a constant count, and the
# scored window must run on a constant count too. A thread arriving inside the
# window is PRINTED with its VmData step and the window restarts from warm-up;
# nothing is subtracted, estimated, or silently dropped. The oracle over the
# window is unchanged. A build that starts a thread every round never settles
# and fails on that, and a per-stream leak moves the data segment every round
# exactly as before.
#
# Measured on the bed (container soft stack limit 8192 kB). The stock build
# did it on its own during warm-up: threads 32 -> 35, three new tids carrying
# the process name, VmData +24976 kB = 3 x (8192 + 132) + 4. A build that
# starts one thread on the 750th denial: the old loop read 0 0 8324 0 4 0 and
# failed on +8328 kB; this loop printed "round 5: threads 35 -> 36, VmData
# +8324 kB", restarted the window and passed on +4 kB over 900 streams. A
# build that keeps 64 KiB per denial, and one that starts a thread every 150
# denials, both never settle under this loop and fail.
#
# 🚨 THE RUNTIME'S OWN BOOKKEEPING IS READ FROM THE RUNTIME, NOT GUESSED AT.
#
# With threads accounted for, the next red on a clean branch was smaller and
# a different shape: scored rounds 0 0 256 0 0 0 on a constant thread count,
# the whole of it in one new 256 kB anonymous mapping, page-aligned only, no
# guard page below it, outside the Go arenas and outside [heap]. That is the
# Go runtime's immortal-metadata chunk (256 KiB exactly): span and cache
# descriptors, GC metadata and profiling buckets are carved from it, it is
# mapped when the runtime decides, and it is never returned. The runtime
# charges every such chunk to its own counters the moment it maps it, and
# those counters are on the metrics endpoint this suite already reads. So the
# window now also records mspan_sys + mcache_sys + gc_sys + buck_hash_sys +
# other_sys before and after, and scores VmData growth MINUS that delta. The
# heap (heap_sys) and goroutine stacks (stack_sys) are left inside the scored
# number on purpose: a Go-side leak lands there, and heap_sys is printed
# beside the verdict so it reads as what it is. Unreadable accounting
# attributes nothing. The ceiling itself is unchanged. The counters are read
# after the data segment when the window opens and before it when the window
# closes, so a chunk mapped between the two reads is scored, never subtracted.
#
# On a build that plants 20k finalizer specials on one bearer call, the
# window read 16 0 1028 0 0 0 with the runtime reporting +1024 kB (four
# 256 KiB chunks) and +20 kB left unaccounted, where the previous logic
# scored 0 4 1024 0 0 0 as a +1028 kB failure. A build that keeps 64 KiB
# of Go heap per denial still moves +8192/+12288 kB every round and never
# settles, and a C-side leak of 64 KiB per denial moves 9600 kB every round
# and never settles: neither is subtracted, both still fail.
#
# 🚨 A GO HEAP STEP IS AN EVENT, AND IT IS COUNTED, NOT GUESSED AT.
#
# Next, main and unrelated branches went red about half the time with one
# more signature: a single scored round moved the data segment by 4096 kB
# (twice by 8192), the other rounds by 0-4 kB, on a constant thread count,
# and the growth landed in the one 172-180 MiB anonymous mapping that is the
# Go heap (hosted runners build with a toolchain that places the heap at a
# random base, so it is not at 0xc000000000 there). 4 MiB is the unit in
# which the runtime maps new heap: its page allocator grows by whole 4 MiB
# chunks, at a moment its GC pacer chooses, and never unmaps them. Four of the
# six reds showed heap_sys moving by the same 4096/8192 kB. The other two
# showed heap_sys moving 0 and 128 kB -- and in both the step fell at an edge
# of the window, between a VmData read and the heap_sys read beside it: once
# in the round that closes the window (heap read first, then VmData) and once
# in the round that opens it (VmData first, then heap), where the map
# snapshot taken after the heap read also missed it. This suite's own metrics
# scrapes allocate Go heap, so they are one of the things that can tip the
# pacer at exactly that moment.
#
# Nothing here is subtracted for it. The runtime's page heap is now read on
# both sides of every VmData read, which pins any heap step to the round whose
# VmData step contains it, edges included, and such a round is handled exactly
# like a thread event: printed with its page-heap and VmData steps, the
# warm-up streak reset, and a scored window in progress restarted. The scored
# window therefore runs on a constant thread count AND a constant page heap,
# so its VmData growth is C-side state and the runtime's other bookkeeping,
# as before, and the oracle and ceiling over it are unchanged. A Go-side leak
# that grows the heap every round never gets six quiet rounds, never
# settles, and fails on that (a smaller one can pass: see "A GO-SIDE LEAK IS
# NOT SEEN HERE" below); a C-side leak still moves VmData on a
# constant heap and fails as before. A page-heap reading that is not a
# number is handled like a step: it restarts the window, never subtracts one.
#
# The page heap is read as heap_sys + stack_sys + gc_sys, not heap_sys. The
# runtime computes heap_sys as the page heap minus in-use stack spans and GC
# work buffers, so heap_sys alone falls and rises as those are borrowed and
# given back, with nothing mapped. Keyed on heap_sys, a stock gateway on the
# bed reported +32, +224, +352 and +608 kB "heap growth" on rounds whose
# VmData moved 0-76 kB, and heap_sys over the scored window read -192 kB.
# The sum is immune to that shuffle but carries gc_sys's own metadata, which
# grows by 2-64 kB on most rounds (nine of twelve on the bed). That is the
# bookkeeping the window already subtracts, not a heap step, and the runtime
# draws the line itself: mheap.grow maps whole 4 MiB chunks (npage rounded
# up to pallocChunkPages), never less. So a round is a heap event only when
# the page heap grew by at least 4096 kB.
#
# 🚨 THE SUBTRACTION IS READ ON BOTH SIDES OF THE READING IT CORRECTS.
#
# The bookkeeping above was read on ONE side of each end's VmData read: after
# it at the open, before it at the close, on the argument that a chunk mapped
# in between could then only be scored, never subtracted. That made the case
# strict in exactly the wrong place. On a stock build the runtime maps 64 KiB
# pieces of its own (heap metadata and the like) at moments it chooses, and
# the metrics scrape this case makes between the two reads is one of the
# things that triggers them. Measured with an mmap ledger on the bed, every
# map attributed to its caller:
#
#   closing gap  two 64 KiB runtime maps between the bookkeeping read and the
#                VmData read; VmData +128, bookkeeping +0: scored +132, RED
#                (two runs of ten); the runtime's total moved the same +128
#   opening gap  three 64 KiB runtime maps between the VmData read and the
#                bookkeeping read: scored +216 (a 24-round window), RED;
#                the total moved +384, the bookkeeping +192
#
# Every VmData step of 64 kB or more in those runs was the runtime's own and
# inside its total. So the window now subtracts the runtime's TOTAL
# (go_memstats_sys_bytes: heap, stacks and bookkeeping alike), read in the
# same two scrapes that already bracket every VmData read: the smaller of the
# pair at the open, the larger at the close. Whatever the runtime maps around
# either read is then the runtime's on both edges. Re-scored from the saved
# readings, all seventeen instrumented runs are green (ten six-round windows,
# the largest +24 kB; seven 24-round windows, the largest +56 kB). The
# previous formula is still printed beside the score.
#
# What the wider subtraction does not give away: a heap step restarts the
# window (above), and so does a round whose page heap could not be read on
# both sides, so a completed window has no heap growth to subtract. What
# remains scored is what C and glibc map, which is what this case is for.
# Its price, at both edges: a runtime map
# that lands between the scrape before the opening VmData read and that read
# is already inside the opening VmData yet counted in the runtime's growth,
# and one that lands after the closing VmData read but before the scrape that
# follows it is counted although VmData never saw it. Either way the score can
# be low by what the runtime mapped in that gap (64 KiB pieces; three of
# them, 192 kB, in the opening gap measured above). And the limit stated earlier stands: growth INSIDE
# memory already mapped -- a kilobyte-scale leak served from the allocator's
# free pool -- does not move VmData and is not seen here at all.
#
# 🚨 A GO-SIDE LEAK IS NOT SEEN HERE, EVEN AT MEGABYTE SCALE.
#
# Measured on a throwaway build that keeps 16 KiB of Go heap per refusal
# (2.4 MB per 150-stream round, on this case's own drive). The page heap
# grew in bursts, +4 to +16 MiB in rounds 7-8 and 16-19, and not at all in
# between: the GC pacer raises its heap goal in steps, and the leak then
# fills pages the runtime has already mapped. Eight quiet rounds (about
# 19 MB of leak) passed without a step, the window opened and closed inside
# them, and the case PASSED at +0 kB; the previous formula read +0 kB too.
# A leak four times that size (64 KiB per refusal, above) stepped the heap
# every round and never settled. So the heap-step restart catches a Go-side
# leak only while it outruns the pacer's headroom in every eight rounds;
# below that, nothing in this suite sees a Go-side leak on this path, and
# the Go unit tests have no leak check on the refusal path either. This case
# guards C and glibc growth; it is not a Go leak check.
#
# An UNSETTLED run is a failed MEASUREMENT, not a detected leak, and says so.
# So is a round that could not be read, and a series shorter than the rounds
# actually driven: an oracle that cannot obtain its reading has shown nothing.
h2l_tokens "H2-LIFE-003"
H2L_SETTLE_KB=64        # a round this quiet counts as settled
H2L_SETTLE_NEED=2       # consecutive quiet rounds required
H2L_WARM_CAP=30         # warm-up budget in rounds (cold bed needed 13)
H2L_MEAS_ROUNDS=6       # scored rounds = 900 streams
H2L_DATA_KB=128         # ceiling on VmData growth over those 900 streams
H2L_HEAP_STEP_KB=4096   # the unit the runtime grows its page heap by
H2L_ROUND_CAP=$(( H2L_WARM_CAP + 2 * H2L_MEAS_ROUNDS ))  # every round, restarts included
H2L_DENY_OK=1
H2L_DENY_WHY=""
H2L_ROUNDS=0

# Every round -- warm-up included -- re-asserts the full drive shape. A round
# that stopped denying or stopped resetting would otherwise quietly warm the
# process with the wrong traffic and still be counted toward settling.
h2l_round_drive() {
  h2life denyrst 2048 "" --streams 150 --max-tokens 10
  for h2l_want in '"denied": 150' '"reset": 150' '"undrained": 150' '"statuses": ["401"]'; do
    case "$H2L_SUM" in
      *"$h2l_want"*) ;;
      *) H2L_DENY_OK=0; H2L_DENY_WHY="round $H2L_ROUNDS wanted $h2l_want: $H2L_SUM" ;;
    esac
  done
}

# One loop, two phases. Warm-up drives until the process is quiet: two
# consecutive rounds that moved the data segment by at most 64 kB and left the
# thread count where it was. Growth there is NOT scored; the point is only to
# reach a state where growth means something. The scored rounds then run on
# that constant thread count. A thread that comes up inside the window is
# reported with its VmData step and the window restarts from warm-up: that
# jump is the thread's stack and first arena, not stream state. A round in
# which the Go heap grew is handled the same way (see the header). Every event
# is printed with the verdict, and a process that keeps starting threads or
# growing its heap never settles and fails on exactly that.
H2L_PHASE=warm
H2L_STREAK=0
H2L_WINDOW=0            # scored rounds completed in the current window
H2L_RESTARTS=0
H2L_DONE=0
H2L_READ_OK=1
H2L_DELTAS=""           # the scored window's per-round VmData steps
H2L_ALL_DELTAS=""       # every round's, for an unsettled verdict
H2L_THREADS_SERIES=""
H2L_THREAD_EVENTS=""
H2L_SETTLED_AT=0
H2L_HEAP_EVENTS=""
H2L_HEAP_RESTARTS=0
h2l_num() { case "$1" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac; }
read -r H2L_HA_PREV H2L_SA <<< "$(gw_go_pageheap_sys_kb)"
H2L_PREV=$(gw_vmdata_kb)
read -r H2L_HB_PREV H2L_SB <<< "$(gw_go_pageheap_sys_kb)"
H2L_THR_PREV=$(gw_threads)
H2L_TASKS_PREV=$(gw_tasks)
while [ "$H2L_ROUNDS" -lt "$H2L_ROUND_CAP" ]; do
  H2L_ROUNDS=$((H2L_ROUNDS + 1))
  h2l_round_drive
  # The previous formula's bookkeeping reading, kept as a printed diagnostic
  # only (see the header): at the close it is read BEFORE the data segment and
  # at the open AFTER it, so a runtime chunk mapped in between lands in the
  # growth and not in the subtraction. That ordering is what made this case
  # flake; the score now uses the runtime's total read on BOTH sides of the
  # data-segment read, below.
  if [ "$H2L_PHASE" = measure ] && [ $((H2L_WINDOW + 1)) -ge "$H2L_MEAS_ROUNDS" ]; then
    H2L_BOOK3=$(gw_go_bookkeeping_kb)
    H2L_HEAP3=$(gw_go_heap_kb)
  fi
  # The page heap and the runtime's total bracket every data-segment read:
  # once before (A), once after (B), from the same two scrapes.
  read -r H2L_HA H2L_SA <<< "$(gw_go_pageheap_sys_kb)"
  H2L_NOW=$(gw_vmdata_kb)
  read -r H2L_HB H2L_SB <<< "$(gw_go_pageheap_sys_kb)"
  H2L_THR=$(gw_threads)
  H2L_TASKS_NOW=$(gw_tasks)
  # Did the runtime map memory inside the interval this round's VmData step covers,
  # (previous VmData read, this VmData read]? A step after the previous
  # round's closing read shows as B moving since that read; a step between
  # the previous VmData read and that closing read shows as the previous
  # round's own pair disagreeing. The two cover the interval with no
  # gap. A page-heap reading that is not a number cannot rule a step out,
  # and the window subtracts the runtime's total, which would contain one: so
  # a round without both of its own readings and both of the previous round's
  # is handled like a heap step (H2L_HUNREAD), never counted as quiet.
  H2L_HUNREAD=0
  if ! h2l_num "$H2L_HA" || ! h2l_num "$H2L_HB" || ! h2l_num "$H2L_HA_PREV" || ! h2l_num "$H2L_HB_PREV"; then
    H2L_HUNREAD=1
  fi
  H2L_HGROW=0
  if h2l_num "$H2L_HB" && h2l_num "$H2L_HB_PREV" && [ "$H2L_HB" -gt "$H2L_HB_PREV" ]; then
    H2L_HGROW=$(( H2L_HB - H2L_HB_PREV ))
  fi
  if h2l_num "$H2L_HB_PREV" && h2l_num "$H2L_HA_PREV" && [ "$H2L_HB_PREV" -gt "$H2L_HA_PREV" ]; then
    H2L_HGROW=$(( H2L_HGROW + H2L_HB_PREV - H2L_HA_PREV ))
  fi
  H2L_HA_PREV=$H2L_HA
  H2L_HB_PREV=$H2L_HB
  # Below one whole chunk the page heap did not grow: that is GC metadata
  # (gc_sys), which the window's subtraction of the runtime's total covers.
  [ "$H2L_HGROW" -lt "$H2L_HEAP_STEP_KB" ] && H2L_HGROW=0
  if [ "$H2L_PREV" = unreadable ] || [ -z "$H2L_NOW" ] || [ -z "$H2L_THR" ] ||
     [ "$H2L_THR_PREV" = unreadable ] || [ "$H2L_THR" = unreadable ]; then
    # an oracle that cannot obtain its reading has shown nothing
    H2L_READ_OK=0
    break
  fi
  H2L_D=$(( H2L_NOW - H2L_PREV ))
  H2L_PREV=$H2L_NOW
  H2L_ALL_DELTAS="$H2L_ALL_DELTAS $H2L_D"
  H2L_THREADS_SERIES="$H2L_THREADS_SERIES $H2L_THR"
  if [ "$H2L_THR" != "$H2L_THR_PREV" ]; then
    h2l_new=$(comm -13 <(printf '%s\n' "$H2L_TASKS_PREV") <(printf '%s\n' "$H2L_TASKS_NOW") | tr '\n' ',' | sed 's/,$//')
    h2l_gone=$(comm -23 <(printf '%s\n' "$H2L_TASKS_PREV") <(printf '%s\n' "$H2L_TASKS_NOW") | tr '\n' ',' | sed 's/,$//')
    H2L_THREAD_EVENTS="$H2L_THREAD_EVENTS round $H2L_ROUNDS: threads $H2L_THR_PREV -> $H2L_THR (new tid/comm: ${h2l_new:-none}; gone: ${h2l_gone:-none}), VmData +$H2L_D kB, Go page heap +$H2L_HGROW kB;"
    H2L_THR_PREV=$H2L_THR
    H2L_TASKS_PREV=$H2L_TASKS_NOW
    if [ "$H2L_PHASE" = measure ]; then
      H2L_RESTARTS=$((H2L_RESTARTS + 1))
      H2L_PHASE=warm
      H2L_DELTAS=""
      H2L_WINDOW=0
    fi
    H2L_STREAK=0
    continue
  fi
  H2L_TASKS_PREV=$H2L_TASKS_NOW
  if [ "$H2L_HGROW" -gt 0 ] || [ "$H2L_HUNREAD" = 1 ]; then
    if [ "$H2L_HUNREAD" = 1 ]; then
      H2L_HEAP_EVENTS="$H2L_HEAP_EVENTS round $H2L_ROUNDS: Go page heap unreadable, VmData +$H2L_D kB;"
    else
      H2L_HEAP_EVENTS="$H2L_HEAP_EVENTS round $H2L_ROUNDS: Go page heap +$H2L_HGROW kB, VmData +$H2L_D kB;"
    fi
    if [ "$H2L_PHASE" = measure ]; then
      H2L_HEAP_RESTARTS=$((H2L_HEAP_RESTARTS + 1))
      H2L_PHASE=warm
      H2L_DELTAS=""
      H2L_WINDOW=0
    fi
    H2L_STREAK=0
    continue
  fi
  if [ "$H2L_PHASE" = warm ]; then
    if [ "$H2L_D" -le "$H2L_SETTLE_KB" ]; then
      H2L_STREAK=$((H2L_STREAK + 1))
    else
      H2L_STREAK=0
    fi
    if [ "$H2L_STREAK" -ge "$H2L_SETTLE_NEED" ]; then
      # settled: the scored window opens on this reading
      H2L_PHASE=measure
      H2L_SETTLED_AT=$H2L_ROUNDS
      H2L_DATA0=$H2L_NOW
      H2L_RSS0=$(gw_rss_kb)
      H2L_THR0=$H2L_THR
      # the runtime's total at the open: the SMALLER of the two readings
      # bracketing this data-segment read, so anything the runtime mapped
      # around the read counts as the runtime's, never as unexplained growth
      H2L_SYS0=unreadable
      if h2l_num "$H2L_SA" && h2l_num "$H2L_SB"; then
        H2L_SYS0=$H2L_SA; [ "$H2L_SB" -lt "$H2L_SYS0" ] && H2L_SYS0=$H2L_SB
      fi
      H2L_BOOK0=$(gw_go_bookkeeping_kb)
      H2L_HEAP0=$(gw_go_heap_kb)
      gw_maps_snapshot .h2l_maps_before
    fi
    continue
  fi
  H2L_DELTAS="$H2L_DELTAS $H2L_D"
  H2L_WINDOW=$((H2L_WINDOW + 1))
  if [ "$H2L_WINDOW" -ge "$H2L_MEAS_ROUNDS" ]; then
    H2L_DONE=1
    H2L_DATA3=$H2L_NOW
    # and at the close: the LARGER of the two bracketing readings
    H2L_SYS3=unreadable
    if h2l_num "$H2L_SA" && h2l_num "$H2L_SB"; then
      H2L_SYS3=$H2L_SA; [ "$H2L_SB" -gt "$H2L_SYS3" ] && H2L_SYS3=$H2L_SB
    fi
    H2L_THR3=$H2L_THR
    break
  fi
done
H2L_RSS3=$(gw_rss_kb)
gw_maps_snapshot .h2l_maps_after

# A series shorter than the rounds actually scored is a different claim --
# silently a weaker one -- and an empty one sums to zero and reads as flat.
H2L_NDELTA=$(printf '%s\n' $H2L_DELTAS | awk '$0 != "" { n++ } END { printf "%d", n + 0 }')
if [ "$H2L_DONE" = 1 ] && [ "$H2L_NDELTA" -ne "$H2L_MEAS_ROUNDS" ]; then H2L_READ_OK=0; fi
H2L_STREAMS=$(( H2L_ROUNDS * 150 ))
note_case "H2-LIFE-003"
if [ "$H2L_DENY_OK" = 1 ]; then
  echo "  [PASS] H2-LIFE-003 all $H2L_STREAMS streams were refused 401 and reset with their body still queued"
  PASS=$((PASS + 1))
else
  echo "  [FAIL] H2-LIFE-003 - a round did not deny-and-reset all 150 streams, so the"
  echo "         deny-body path was not exercised the number of times this case claims"
  echo "         ($H2L_DENY_WHY)"
  FAIL=$((FAIL + 1))
fi
echo "         per-round gateway threads:$H2L_THREADS_SERIES"
echo "         per-round VmData steps, every round (warm-up included):$H2L_ALL_DELTAS"
if [ -n "$H2L_THREAD_EVENTS" ]; then
  echo "         thread events (soft stack limit $(gw_stack_limit_kb) kB):$H2L_THREAD_EVENTS"
  echo "         a new thread's stack and first malloc arena land in VmData and are not"
  echo "         per-stream state; the scored window was restarted $H2L_RESTARTS time(s) on it"
fi
if [ -n "$H2L_HEAP_EVENTS" ]; then
  echo "         Go page heap growth events (heap_sys + stack_sys + gc_sys):$H2L_HEAP_EVENTS"
  echo "         the runtime maps its heap in 4 MiB chunks when its pacer decides; the"
  echo "         scored window was restarted $H2L_HEAP_RESTARTS time(s) on it. A heap that grows"
  echo "         every round never settles and fails below"
fi
note_case "H2-LIFE-003"
if [ "$H2L_READ_OK" != 1 ]; then
  echo "  [FAIL] H2-LIFE-003 - the data segment or thread count could not be read in round"
  echo "         $H2L_ROUNDS, so growth was never measured over the traffic this case claims"
  echo "         to have driven. That is not evidence of a flat one"
  FAIL=$((FAIL + 1))
elif [ "$H2L_DONE" != 1 ]; then
  # Not a leak verdict. The oracle never reached the state in which its
  # reading means anything, so it has nothing to report about flatness.
  echo "         per-round VmData growth (kB, 150 streams each):$H2L_ALL_DELTAS"
  echo "  [FAIL] H2-LIFE-003 - the data segment never settled: $H2L_ROUNDS rounds"
  echo "         ($H2L_STREAMS streams) without $H2L_SETTLE_NEED consecutive rounds under ${H2L_SETTLE_KB} kB on a"
  echo "         constant thread count and Go heap followed by $H2L_MEAS_ROUNDS scored rounds on both."
  echo "         That is a failed MEASUREMENT, not a detected leak -- the growth above was"
  echo "         never measured on a quiet process"
  FAIL=$((FAIL + 1))
else
  H2L_GROW=$(( H2L_DATA3 - H2L_DATA0 ))
  H2L_RSSGROW=$(( ${H2L_RSS3:-0} - ${H2L_RSS0:-0} ))
  H2L_MEAS_STREAMS=$(( H2L_MEAS_ROUNDS * 150 ))
  echo "         per-round VmData growth (kB, 150 streams each):$H2L_DELTAS"
  echo "         VmData +${H2L_GROW} kB over $H2L_MEAS_STREAMS streams; VmRSS moved ${H2L_RSSGROW} kB (diagnostic, not scored)"
  # The Go runtime's own bookkeeping over the window, from its own accounting.
  # Unreadable accounting attributes nothing: the whole growth stays scored.
  H2L_BOOK=0
  H2L_HEAP="unreadable"
  if [ "${H2L_BOOK0:-unreadable}" != unreadable ] && [ "${H2L_BOOK3:-unreadable}" != unreadable ] &&
     [ -n "$H2L_BOOK0" ] && [ -n "$H2L_BOOK3" ]; then
    H2L_BOOK=$(( H2L_BOOK3 - H2L_BOOK0 ))
    [ "$H2L_BOOK" -lt 0 ] && H2L_BOOK=0
  fi
  if [ "${H2L_HEAP0:-unreadable}" != unreadable ] && [ "${H2L_HEAP3:-unreadable}" != unreadable ] &&
     [ -n "$H2L_HEAP0" ] && [ -n "$H2L_HEAP3" ]; then
    H2L_HEAP=$(( H2L_HEAP3 - H2L_HEAP0 ))
  fi
  # The previous formula, printed beside the score and NOT scored.
  H2L_OLDNET=$(( H2L_GROW - H2L_BOOK ))
  [ "$H2L_OLDNET" -lt 0 ] && H2L_OLDNET=0
  # The score: VmData growth minus what the runtime itself mapped over the
  # window, its total (sys) read on both sides of each end's data-segment read.
  # Unreadable accounting attributes nothing: the whole growth stays scored.
  H2L_RT=0
  if h2l_num "${H2L_SYS0:-}" && h2l_num "${H2L_SYS3:-}"; then
    H2L_RT=$(( H2L_SYS3 - H2L_SYS0 ))
    [ "$H2L_RT" -lt 0 ] && H2L_RT=0
    echo "         of which the Go runtime mapped (go_memstats_sys_bytes, read before and after each end's VmData read): +${H2L_RT} kB"
  else
    echo "         Go runtime total unreadable on the metrics endpoint: nothing attributed, the whole growth is scored"
  fi
  H2L_NET=$(( H2L_GROW - H2L_RT ))
  [ "$H2L_NET" -lt 0 ] && H2L_NET=0
  if [ "$H2L_BOOK0" = unreadable ] || [ "$H2L_BOOK3" = unreadable ] || [ -z "$H2L_BOOK0" ] || [ -z "$H2L_BOOK3" ]; then
    echo "         previous formula (bookkeeping read on one side of each end): unreadable (diagnostic, not scored)"
  else
    echo "         previous formula (mspan/mcache/gc/buckhash/other sys +${H2L_BOOK} kB, read on one side of each end): +${H2L_OLDNET} kB (diagnostic, not scored)"
  fi
  echo "         Go heap sys moved ${H2L_HEAP} kB (diagnostic)"
  echo "         unaccounted growth: +${H2L_NET} kB (ceiling ${H2L_DATA_KB} kB)"
  if [ "$H2L_NET" -le "$H2L_DATA_KB" ]; then
    echo "  [PASS] H2-LIFE-003 data segment flat across $H2L_MEAS_STREAMS reset streams on a settled"
    echo "         process (+${H2L_NET} kB unaccounted of +${H2L_GROW} kB, ceiling ${H2L_DATA_KB} kB; settled after $H2L_SETTLED_AT rounds, $H2L_THR0 threads and no Go heap step throughout)."
    echo "         NOTE: bounds MEGABYTE-scale growth only -- the allocator free pool this"
    echo "         late in the suite absorbs a kilobyte-per-stream leak; see the header"
    PASS=$((PASS + 1))
  else
    echo "  [FAIL] H2-LIFE-003 - the data segment grew +${H2L_NET} kB beyond what the Go runtime"
    echo "         itself mapped over $H2L_MEAS_STREAMS reset streams on a settled process with a constant"
    echo "         thread count ($H2L_THR0 -> $H2L_THR3; ceiling ${H2L_DATA_KB} kB; about $(( H2L_NET * 1000 / H2L_MEAS_STREAMS )) bytes per stream). VmData is never"
    echo "         scavenged back, so this is memory allocated and not returned, not"
    echo "         resident-page noise"
    FAIL=$((FAIL + 1))
    echo "         where the growth landed (mappings that grew or appeared, largest first):"
    gw_maps_growth .h2l_maps_before .h2l_maps_after | sed 's/^/           /'
  fi
fi
# The drive above sends no credential at all (that is what it denies), so it
# does not care about token age; this one request does. At the round cap the
# loop runs close to the realm's 300 s access-token lifespan, and a credential
# that expired during it would read as the gateway no longer serving. Mint
# again so the check below sees the product, not the clock.
h2l_tokens "H2-LIFE-003"
r=$(bearer_req 2048 "$body_llama" "$TOK_ALICE" --http2-prior-knowledge)
chk_code "H2-LIFE-003 the gateway still serves HTTP/2 after $H2L_STREAMS reset streams" 200 "$r"
h2_receipt_at l3ep1 "H2-LIFE-003 and that request reached the backend" 1 "$(last_nonce)"

echo ""
echo "H2-LIFE-004: a GOAWAY with several streams in flight leaves EVERY"
echo "             stream's reservation released, not just one."
echo "             Three streams are held at the backend and the session is"
echo "             then told to end with none of them answered. The probe"
echo "             afterwards is sized so that a SINGLE stranded claim"
echo "             refuses it: three claims of ~1030 against a 4000 bucket"
echo "             leave 3530 free only if all three came back."
echo "             Measured, not assumed: a client GOAWAY does NOT make"
echo "             nghttp2 close the streams here, so these three settle"
echo "             through the connection-teardown SWEEP rather than the"
echo "             per-stream close. That is why this case is green on a"
echo "             build where H2-LIFE-001 is red -- the sweep already"
echo "             guards its record on a real status. The record assertion"
echo "             stays as the regression guard for the sweep's own half;"
echo "             H2-LIFE-001, which keeps its connection open, is the one"
echo "             that isolates the per-stream recorder."
h2l_tokens "H2-LIFE-004"
qos_epoch_fresh
h2l_sample; H2L_REQ0=$H2L_REQ; H2L_TOK0=$H2L_TOK
new_nonce; H2L_G1=$(last_nonce)
new_nonce; H2L_G2=$(last_nonce)
new_nonce; H2L_G3=$(last_nonce)
h2life goaway 2067 "$TOK_hl1" --streams 3 \
       --nonce "$H2L_G1" --nonce "$H2L_G2" --nonce "$H2L_G3" \
       --max-tokens 1000 --delay-ms 6000 --wait-ms 2000
chk_has "H2-LIFE-004 the GOAWAY really was sent with the streams live" '"sent": true' "$H2L_SUM"
chk_has "H2-LIFE-004 and none of them had been answered first" '"answered_before_goaway": 0' "$H2L_SUM"
h2_receipt_at l3ep1 "H2-LIFE-004 stream 1 reached the backend, so it held a claim" 1 "$H2L_G1"
h2_receipt_at l3ep1 "H2-LIFE-004 stream 2 reached the backend, so it held a claim" 1 "$H2L_G2"
h2_receipt_at l3ep1 "H2-LIFE-004 stream 3 reached the backend, so it held a claim" 1 "$H2L_G3"
sleep 9
rreq 2067 "$TOK_hl1" llama-70b 3500 --http2-prior-knowledge
chk_code     "H2-LIFE-004 a probe that only fits if ALL THREE claims came back is admitted" 200 "$RR"
chk_not_has  "H2-LIFE-004 and it was not refused against a stranded claim" "token_quota_would_exceed" "$RR"
h2_receipt_at l3ep1 "H2-LIFE-004 and the probe reached the backend" 1 "$RR_NONCE"
qos_epoch_ok "H2-LIFE-004 the GOAWAY and the probe stayed inside one quota epoch"
sleep "$QOS_SETTLE_WAIT"
h2l_sample
h2l_delta_ok "H2-LIFE-004 only the probe was recorded and charged;" 1 12 "$H2L_REQ0" "$H2L_TOK0"

echo ""
echo "H2-LIFE-005: deleting a rule while HTTP/2 streams are running on it"
echo "             does not take the gateway with it."
echo "             The rule is created here rather than by config.sh: this"
echo "             case destroys it, and a service the suite deletes cannot"
echo "             be one a later re-run expects to find. Two streams are"
echo "             held at its backend and the rule is removed under them."
echo "             The verdict is that the gateway is still answering on an"
echo "             unrelated service afterwards and that the deletion really"
echo "             happened -- not that the doomed streams succeeded, which"
echo "             they are entitled not to."
h2l_tokens "H2-LIFE-005"
r=$($hexec l3h1 curl -s --max-time 8 -X POST \
  "http://$VIP:11111/netlox/v1/config/loadbalancer" \
  -H "Content-Type: application/json" \
  -d '{
    "serviceArguments": {
      "externalIP": "10.10.10.254", "port": 2069, "protocol": "tcp",
      "sel": 0, "mode": 4, "host": "10.10.10.254",
      "path_prefix": "/", "path_match_mode": "prefix",
      "model_name": "llama-70b",
      "api_key_auth": "jwt", "jwt_auth_profile": "kc",
      "inactiveTimeOut": 30
    },
    "endpoints": [{"endpointIP": "31.31.31.1", "targetPort": 8090, "weight": 1}]
  }')
chk_has "H2-LIFE-005 the doomed rule was created" "Success" "$r"
sleep 2
new_nonce; H2L_D1=$(last_nonce)
new_nonce; H2L_D2=$(last_nonce)
printf '%s' "$TOK_hl2" > .tok_h2life_hold
( $hexec l3h1 python3 ./h2_life.py hold "$VIP" 2069 \
    --token-file "$(pwd)/.tok_h2life_hold" \
    --nonce "$H2L_D1" --nonce "$H2L_D2" --streams 2 \
    --max-tokens 100 --delay-ms 9000 --wait-ms 15000 ) > .h2life_hold.out 2>&1 &
H2L_HOLD_BG=$!
sleep 3
h2_receipt_at l3ep1 "H2-LIFE-005 stream 1 is in flight on the doomed rule" 1 "$H2L_D1"
h2_receipt_at l3ep1 "H2-LIFE-005 stream 2 is in flight on the doomed rule" 1 "$H2L_D2"
# The full key: a rule carrying a host and a model_name is not reachable by
# the short delete path, which answers 404 and reads exactly like "already
# gone" while the rule keeps serving.
r=$($hexec l3h1 curl -s --max-time 8 -w ' http_code=%{http_code}' -X DELETE \
  "http://$VIP:11111/netlox/v1/config/loadbalancer/hosturl/10.10.10.254/externalipaddress/10.10.10.254/port/2069/protocol/tcp?path_prefix=/&path_match_mode=prefix&model_name=llama-70b")
H2L_DEL_CODE=$(http_code_of "$r")
note_case "H2-LIFE-005"
case "$H2L_DEL_CODE" in
  2*) echo "  [PASS] H2-LIFE-005 the rule was deleted under the live streams (HTTP $H2L_DEL_CODE)"
      PASS=$((PASS + 1)) ;;
  404) echo "  [FAIL] H2-LIFE-005 - the delete answered 404. A rule carrying a host and a"
       echo "         model_name is not reachable by the short path, and a 404 there reads"
       echo "         exactly like 'already gone' while the rule keeps serving. The rule was"
       echo "         NOT removed, so nothing below measures a deletion"
       FAIL=$((FAIL + 1)) ;;
  *) echo "  [FAIL] H2-LIFE-005 - the delete answered ${H2L_DEL_CODE:-none}; the rule is still there"
     FAIL=$((FAIL + 1)) ;;
esac
wait "$H2L_HOLD_BG" 2>/dev/null
rm -f .tok_h2life_hold
sleep 3
# Responsive, and responsive on the DATA plane rather than only on the API:
# a gateway whose proxy thread died would still answer the management port.
r=$(bearer_req 2067 "$body_llama" "$TOK_hl1" --http2-prior-knowledge)
chk_code "H2-LIFE-005 the gateway still serves HTTP/2 on an unrelated service" 200 "$r"
h2_receipt_at l3ep1 "H2-LIFE-005 and that request reached the backend" 1 "$(last_nonce)"
r=$($hexec l3h1 curl -s --max-time 8 -o /dev/null -w '%{http_code}' \
      "http://$VIP:11111/netlox/v1/config/loadbalancer/all")
chk_num "H2-LIFE-005 and the management API still answers" 200 "$r"
# The deletion is read back rather than trusted: a 2xx on the delete says the
# API accepted it, not that the listener went away, and a service that still
# answers would mean the streams above were never torn down by anything.
r=$($hexec l3h1 curl -s -o /dev/null --max-time 6 --http2-prior-knowledge \
      -w '%{http_code}' -X POST -H "Content-Type: application/json" \
      -H "Authorization: Bearer $TOK_hl2" -d "$body_llama" \
      "http://$VIP:2069/v1/chat/completions" 2>/dev/null)
note_case "H2-LIFE-005"
if [ "$r" = "200" ]; then
  echo "  [FAIL] H2-LIFE-005 - :2069 still serves after the delete; the rule was not removed"
  FAIL=$((FAIL + 1))
else
  echo "  [PASS] H2-LIFE-005 the deleted service no longer serves (curl reported ${r:-none})"
  PASS=$((PASS + 1))
fi

echo ""
echo "H2-LIFE-006: a long-lived HTTP/2 connection survives other connections"
echo "             being opened and recycled underneath it."
echo "             One connection makes a request, sixty short connections"
echo "             are then opened and destroyed against the same service,"
echo "             and the FIRST connection makes a second request. A"
echo "             backend descriptor closed by one of the recycled"
echo "             connections and still referenced by the surviving"
echo "             session shows up here and nowhere else: every leg above"
echo "             uses one connection for one request."
h2l_tokens "H2-LIFE-006"
h2life control 2048 "$TOK_ALICE" --churn 60 --max-tokens 10
chk_has "H2-LIFE-006 the churn completed without a connection failing" '"churn_failures": 0' "$H2L_SUM"
H2L_C1=$(echo "$H2L_OUT" | grep '"stream"' | head -1)
H2L_C2=$(echo "$H2L_OUT" | grep '"stream"' | tail -1)
chk_has "H2-LIFE-006 the control connection's first request was served" '"status": "200"' "$H2L_C1"
chk_has "H2-LIFE-006 and its SECOND request, after the churn, was served too" '"status": "200"' "$H2L_C2"
chk_has "H2-LIFE-006 by the real pool, not a synthetic answer" "server-h2-llama" "$H2L_C2"

echo ""
echo "H2-LIFE-007: a backend connection that cannot be created releases the"
echo "             claim the admission gate already took, and leaves nothing"
echo "             behind that the next request can trip over."
echo "             :2068's endpoint is a port nothing listens on, so every"
echo "             dispatch is refused at connect(). The request was admitted"
echo "             -- the gate ran and reserved -- and then never reached a"
echo "             backend, so: no receipt, and the claim must come back."
echo "             The 503 the gateway writes for it IS recorded, as every"
echo "             answer the client received is (F-20): outcome completed,"
echo "             status 503, nothing charged. A run that records the three"
echo "             as anything else, or charges them, is a different defect."
echo "             Three attempts rather than one, because a single stale"
echo "             session is only dangerous to the request that follows it."
h2l_tokens "H2-LIFE-007"
qos_epoch_fresh
h2l_sample; H2L_REQ0=$H2L_REQ; H2L_TOK0=$H2L_TOK
H2L_503_0=$(metric_labeled loxilb_ai_requests_total "tenant=\"$H2L_T\"" 'status="503"')
H2L_CONN_ERR0=$(gw_log_count "connect 31.31.31.1:8099")
new_nonce; H2L_F1=$(last_nonce)
new_nonce; H2L_F2=$(last_nonce)
new_nonce; H2L_F3=$(last_nonce)
h2life hold 2068 "$TOK_hl1" --streams 3 \
       --nonce "$H2L_F1" --nonce "$H2L_F2" --nonce "$H2L_F3" \
       --max-tokens 1000 --wait-ms 8000
# All three, not just the first: a run where one attempt failed and two were
# quietly answered by something else is a different case from the one this
# block claims to drive.
H2L_F_503=$(echo "$H2L_OUT" | grep -cF '"status": "503"')
chk_num      "H2-LIFE-007 all three dead-backend requests are answered 503" 3 "$H2L_F_503"
h2_receipt_at l3ep1 "H2-LIFE-007 and nothing reached a backend" 0 "$H2L_F1"
# The datapath's own receipt, and the reason this case can claim to drive a
# CONNECTION-creation failure rather than a routing refusal: a service whose
# endpoint is merely marked unhealthy answers 503 too, and from the client
# side the two are identical. This line only exists because connect() was
# actually called and actually failed.
H2L_CONN_ERR1=$(gw_log_count "connect 31.31.31.1:8099")
if [ "$H2L_CONN_ERR1" -gt "$H2L_CONN_ERR0" ]; then
  note_case "H2-LIFE-007"
  echo "  [PASS] H2-LIFE-007 the datapath really did fail to CREATE the backend connection"
  echo "         (connect 31.31.31.1:8099 errored $((H2L_CONN_ERR1 - H2L_CONN_ERR0)) more time(s))"
  PASS=$((PASS + 1))
else
  note_case "H2-LIFE-007"
  echo "  [FAIL] H2-LIFE-007 - the datapath logged no connect failure for 31.31.31.1:8099."
  echo "         The 503 came from somewhere earlier than the backend connection, so this"
  echo "         case did not drive the failure it names"
  FAIL=$((FAIL + 1))
fi
sleep 9
rreq 2067 "$TOK_hl1" llama-70b 3500 --http2-prior-knowledge
chk_code     "H2-LIFE-007 a probe that only fits if all three claims came back is admitted" 200 "$RR"
chk_not_has  "H2-LIFE-007 and it was not refused against a stranded claim" "token_quota_would_exceed" "$RR"
h2_receipt_at l3ep1 "H2-LIFE-007 and the probe reached the backend, so the good service is intact" 1 "$RR_NONCE"
qos_epoch_ok "H2-LIFE-007 the failures and the probe stayed inside one quota epoch"
sleep "$QOS_SETTLE_WAIT"
h2l_sample
# Four records, not one: the probe's 200 and the three 503s the gateway wrote
# when connect() failed. An answer the client received is recorded whoever
# wrote it (F-20, loxilb-ebpf-inference-gateway#125); before it these three
# left no record. Only the probe is charged: a refusal has no usage.
h2l_delta_ok "H2-LIFE-007 the probe and the three 503s were recorded, only the probe charged;" 4 12 "$H2L_REQ0" "$H2L_TOK0"
H2L_503_1=$(metric_labeled loxilb_ai_requests_total "tenant=\"$H2L_T\"" 'status="503"')
if [ "$H2L_503_0" = "unreadable" ] || [ "$H2L_503_1" = "unreadable" ]; then
  note_case "H2-LIFE-007"
  echo "  [FAIL] H2-LIFE-007 - the metric scrape failed; the three extra records cannot be"
  echo "         told apart from a phantom record"
  FAIL=$((FAIL + 1))
else
  chk_num "H2-LIFE-007 and the three extra records are the gateway's 503s" 3 $((H2L_503_1 - H2L_503_0))
fi

echo ""
echo "== H2-LOAD: bounded-load units on an HTTP/2 connection are per STREAM =="
echo "   CHWBL keeps one load unit per unit of work it routed and spills a hash"
echo "   to another endpoint once the hashed one carries more than its bounded"
echo "   share. On HTTP/1.1 the unit is the connection. On HTTP/2 it has to be"
echo "   the stream: many requests share one connection, and a unit taken per"
echo "   stream but handed back per CONNECTION leaves one phantom unit behind"
echo "   for every stream but the last -- for the life of the process. The"
echo "   symptom is not a crash. The hashed endpoint looks busy, later streams"
echo "   of that hash are pushed onto another endpoint, and the cache affinity"
echo "   the selector exists for is gone."
echo "   Driven with ONE stream in flight at a time, so the hashed endpoint's"
echo "   true load never exceeds 1 and a spill can only come from units nobody"
echo "   holds. :2070 is a CHWBL pool over BOTH h2c echoes, so a pushed stream"
echo "   has somewhere to land and the push is visible in the reply's label."
h2l_tokens "H2-LOAD-001"
H2LD_UF0=$(gw_log_count "underflow protection")
H2LD_SYS="bounded-load-probe"

# Summary fields of a `pin` run. Read through python: the labels are a JSON
# object and a shell pattern cannot count its keys.
h2ld_field() { # h2ld_field <summary-json> <field>
  printf '%s' "$1" | python3 -c '
import json, sys
d = json.load(sys.stdin)
v = d.get(sys.argv[1], "")
if isinstance(v, dict):
    print(" ".join("%s=%d" % (k, v[k]) for k in sorted(v)))
else:
    print(v)' "$2" 2>/dev/null
}
h2ld_only_label() { # the single label of a labels field, "" if not exactly one
  case "$1" in
    *" "*|"") echo "" ;;
    *) printf '%s' "${1%%=*}" ;;
  esac
}

echo ""
echo "H2-LOAD-001: 40 sequential streams on one connection, one hash, all"
echo "             answered by the endpoint the hash chose."
echo "             The hash is the system prompt; every stream carries the same"
echo "             one. With at most one stream in flight the bounded share is"
echo "             never exceeded, so a second label in the reply set means the"
echo "             selector saw load on the hashed endpoint that no stream held."
h2life pin 2070 "$TOK_hl1" --streams 40 --max-tokens 10 --system "$H2LD_SYS"
H2LD_DONE=$(h2ld_field "$H2L_SUM" completed)
H2LD_LABELS=$(h2ld_field "$H2L_SUM" labels)
H2LD_PIN=$(h2ld_only_label "$H2LD_LABELS")
note_case "H2-LOAD-001"
if [ "$H2LD_DONE" = "40" ]; then
  echo "  [PASS] H2-LOAD-001 all 40 streams completed with a 200"
  PASS=$((PASS + 1))
else
  echo "  [FAIL] H2-LOAD-001 - only ${H2LD_DONE:-0} of 40 streams completed with a 200"
  echo "         ($H2L_SUM)"
  FAIL=$((FAIL + 1))
fi
note_case "H2-LOAD-001"
case "$H2LD_PIN" in
  server-h2-llama|server-h2-mistral)
    echo "  [PASS] H2-LOAD-001 every stream was answered by the one endpoint its hash chose ($H2LD_PIN)"
    PASS=$((PASS + 1)) ;;
  *)
    echo "  [FAIL] H2-LOAD-001 - the replies came from more than one endpoint or from"
    echo "         none ($H2LD_LABELS): streams of ONE hash, driven one at a time,"
    echo "         were pushed off their endpoint by load that no stream was holding"
    FAIL=$((FAIL + 1)) ;;
esac

echo ""
echo "H2-LOAD-002: the closed connection left nothing behind. A fresh"
echo "             connection drives the same hash and must land on the same"
echo "             endpoint: units released per stream leave the endpoint at"
echo "             load 0 once the connection is gone, units released per"
echo "             connection would leave 39 of them there."
h2life pin 2070 "$TOK_hl1" --streams 3 --max-tokens 10 --system "$H2LD_SYS"
H2LD_DONE2=$(h2ld_field "$H2L_SUM" completed)
H2LD_LABELS2=$(h2ld_field "$H2L_SUM" labels)
H2LD_PIN2=$(h2ld_only_label "$H2LD_LABELS2")
note_case "H2-LOAD-002"
if [ "$H2LD_DONE2" = "3" ] && [ -n "$H2LD_PIN" ] && [ "$H2LD_PIN2" = "$H2LD_PIN" ]; then
  echo "  [PASS] H2-LOAD-002 a fresh connection on the same hash still lands on $H2LD_PIN (3/3)"
  PASS=$((PASS + 1))
else
  echo "  [FAIL] H2-LOAD-002 - after the 40-stream connection closed, the same hash"
  echo "         answered from ($H2LD_LABELS2), ${H2LD_DONE2:-0}/3 completed; it was"
  echo "         pinned to ${H2LD_PIN:-nothing}. Load the closed connection never"
  echo "         handed back is still steering the hash"
  FAIL=$((FAIL + 1))
fi

echo ""
echo "H2-LOAD-003: nothing was released twice. A per-stream unit that is also"
echo "             handed back at connection teardown drives the endpoint's"
echo "             counter below zero, which the selector runtime refuses and"
echo "             logs as an underflow; the count of that line must not move."
H2LD_UF1=$(gw_log_count "underflow protection")
note_case "H2-LOAD-003"
if [ "$H2LD_UF1" = "$H2LD_UF0" ]; then
  echo "  [PASS] H2-LOAD-003 no bounded-load underflow was logged across the two connections"
  PASS=$((PASS + 1))
else
  echo "  [FAIL] H2-LOAD-003 - the bounded-load underflow line was logged $(( H2LD_UF1 - H2LD_UF0 )) time(s):"
  echo "         a unit was handed back more than once (per stream AND per connection)"
  FAIL=$((FAIL + 1))
fi

# Lifecycle hygiene. Not asserted: the verdicts are in, and a teardown
# failure must not be reported as a product verdict.
qos_cfg POST /config/ai/tenant/ratelimit "{\"tenant_id\":\"$H2L_T\",\"tokens_per_min\":0}"
QOS_CFG_FRESH=0
rm -f .h2life_hold.out .tok_h2life .tok_h2life_hold .h2l_maps_before .h2l_maps_after

echo ""
echo "== Z: the suite ran what it claims to run =="
echo "   A deleted, renamed, or skipped block stops being tested silently:"
echo "   the pass count simply gets smaller and the run still says OK. This"
echo "   compares the case IDs that actually asserted against the declared"
echo "   set, so coverage cannot shrink without turning the run RED."
EXPECTED_CASES="A1 A2 A3 A4 A5 A6 A7 A8 B1 B2 B3 C1 C2 C3 C4 C5 C6 D1 D2 D3 D4 D5 D6 E1 E2 F1 F2 F3 F4 L1 L2 L3 L4 K1 K2 K3 K4 K5 K6 K7 W1 W2 W3 W4 W5 X1 X2 M1 M2 M3 M4 N1 N2 N3 N4 G1 G2 H0 H1 H2 H3 H4 P1 P2 I0 I1 I2 I3 J1 T0 T1 T2 T3 T4 U1 U2 \
QOS-RPS-001 QOS-RPS-002 QOS-RPS-003 QOS-RPS-004 QOS-RPS-005 \
QOS-DEF-001 QOS-DEF-002 QOS-DEF-003 \
QOS-VIP-001 QOS-VIP-004 \
QOS-TPM-001 QOS-TPM-002 QOS-TPM-003 QOS-TPM-004 QOS-TPM-005 QOS-TPM-006 \
QOS-RES-001 QOS-RES-002 QOS-RES-003 \
QOS-OUT-001 QOS-OUT-002 QOS-OUT-003 QOS-OUT-004 \
QOS-ID-001 QOS-ID-002 \
H2-LIFE-001 H2-LIFE-002 H2-LIFE-003 H2-LIFE-004 H2-LIFE-005 H2-LIFE-006 H2-LIFE-007 \
H2-LOAD-001 H2-LOAD-002 H2-LOAD-003"
missing=""
for want in $EXPECTED_CASES; do
  case " $SEEN_CASES " in
    *" $want "*) ;;
    *) missing="$missing $want" ;;
  esac
done
extra=""
for got in $SEEN_CASES; do
  case " $EXPECTED_CASES " in
    *" $got "*) ;;
    *) extra="$extra $got" ;;
  esac
done
if [ -n "$missing" ]; then
  echo "  [FAIL] Z1 declared cases did not run:$missing"
  FAIL=$((FAIL + 1))
else
  echo "  [PASS] Z1 every declared case ran"
  PASS=$((PASS + 1))
fi
if [ -n "$extra" ]; then
  # Not a failure: a new case is good news. It has to be declared, though,
  # or the inventory stops being the thing that notices a deletion.
  echo "  [FAIL] Z2 cases ran that are not declared:$extra — add them to EXPECTED_CASES"
  FAIL=$((FAIL + 1))
else
  echo "  [PASS] Z2 no undeclared cases ran"
  PASS=$((PASS + 1))
fi

# The CLI half: loxicmd creates, reads and deletes a JWT auth profile with
# the REST list as the oracle (validate_cli.sh); gated by jwtauth_cli_preflight
# (CLI_TESTS), folded into the verdict.
echo ""
echo "Running CLI validation (validate_cli.sh)..."
cli_log=$(mktemp)
bash validate_cli.sh 2>&1 | tee "$cli_log"
cli_code=${PIPESTATUS[0]}
# 0 pass, 3 skipped by its preflight (never counted as a pass), anything
# else a failure.
case $cli_code in
  0) echo "  [PASS] CLI half (validate_cli.sh)" ;;
  3) echo "  [SKIPPED] CLI half (validate_cli.sh): $(grep -m1 -E 'SKIP: |CLI_TESTS=skip' "$cli_log" | sed 's/^ *//')" ;;
  *) echo "  [FAIL] CLI half (validate_cli.sh) exit $cli_code"
     FAIL=$((FAIL + 1)) ;;
esac
rm -f "$cli_log"

echo ""
if [ $FAIL -ne 0 ]; then
  echo "--- gateway log tail (diagnostics only; no assertion reads it) ---"
  docker logs --tail 120 llb1 2>&1 | grep -iE "aigateway|jwt|bearer" | tail -40
  echo "SCENARIO-ai-jwtauth [FAILED] ($PASS pass, $FAIL fail)"
  exit 1
fi
echo "SCENARIO-ai-jwtauth [OK] ($PASS pass)"
exit 0
