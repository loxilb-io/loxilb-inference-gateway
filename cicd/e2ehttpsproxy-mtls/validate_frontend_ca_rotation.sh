#!/bin/bash
# validate_frontend_ca_rotation.sh — a client CA named by certificate ID is
# reloaded when the certificate is replaced.
#
# Two rules share one listener and name their client CA by one certificate
# ID. Before the certificate is replaced, only clients of the first CA are
# served; after PUT /config/cert/{certId} puts the second CA under the ID,
# only clients of the second CA are, on both rules, and a connection made
# before the PUT keeps being answered. Each rule reads back the ID it names
# and, in frontend_tls_effective, what its listener runs. The ID cannot be
# deleted while the rules name it, nor named with another CA source.
#
# Called from validation.sh while the backends are still up.
# Sources ../common.sh for $hexec and $dexec.

source ../common.sh

API="http://localhost:11111/netlox/v1/config"
VIP="10.10.10.254"
PORT=2026
CA_ID=e2e-client-ca-rotation
ANSWER=/tmp/fe-ca-rotation-answer
HELD_IN=/tmp/fe-ca-rotation-held-in
HELD_OUT=/tmp/fe-ca-rotation-held-out
tcode=0

echo ""
echo "========================================="
echo " A client CA named by certificate ID follows the certificate"
echo "========================================="

pass() { echo "  ok: $1"; }
fail() { echo "  FAIL: $1"; tcode=1; }

EP='{"endpointIP":"31.31.31.1","targetPort":8443,"weight":1},{"endpointIP":"32.32.32.1","targetPort":8443,"weight":1}'
BY_ID=', "mtls_frontend": {"client_cert_mode": "required", "client_ca_cert_id": "'$CA_ID'"}'

post_rule() { # path, frontend members (leading comma)
  $dexec llb1 curl -s -o $ANSWER -w '%{http_code}' -X POST $API/loadbalancer \
    -H "Content-Type: application/json" -d '{
  "serviceArguments": { "externalIP": "'$VIP'", "port": '$PORT', "protocol": "tcp",
    "security": 2, "mode": 4, "name": "e2e-mtls-rotation'${1//\//-}'", "host": "'$VIP'",
    "path_prefix": "'$1'", "path_match_mode": "prefix",
    "mtls_backend": { "verify_server_cert": true },
    "backend_ca_cert_id": "e2e-backend-ca", "backend_client_cert_id": "e2e-backend-client"'"$2"' },
  "endpoints": [ '"$EP"' ]}'
}
del_rule() { # path
  $dexec llb1 curl -s -o /dev/null -w '%{http_code}' -X DELETE \
    "$API/loadbalancer/hosturl/$VIP/externalipaddress/$VIP/port/$PORT/protocol/tcp?path_prefix=$1&path_match_mode=prefix"
}
put_cert() { # CA bundle file
  python3 -c '
import json, sys
print(json.dumps({"certPem": open(sys.argv[1]).read(), "keyPem": ""}))' "$1" \
    | $dexec llb1 curl -s -o $ANSWER -w '%{http_code}' -X PUT "$API/cert/$CA_ID" \
      -H "Content-Type: application/json" -d @-
}
del_cert() {
  $dexec llb1 curl -s -o $ANSWER -w '%{http_code}' -X DELETE "$API/cert/$CA_ID"
}
answer() { $dexec llb1 cat $ANSWER 2>/dev/null; }
rule_json() { # path
  $dexec llb1 curl -s $API/loadbalancer/all | jq -c --argjson p $PORT --arg pp "$1" \
    '.lbAttr[] | select(.serviceArguments.port==$p and .serviceArguments.path_prefix==$pp) | .serviceArguments'
}
expect_effective() { # what, path, generation
  local sa eff
  sa=$(rule_json $2)
  [ "$(echo "$sa" | jq -r '.mtls_frontend.client_ca_cert_id // ""')" == "$CA_ID" ] \
    && pass "$1: $2 reads back client_ca_cert_id $CA_ID" \
    || fail "$1: $2 reads back mtls_frontend $(echo "$sa" | jq -c '.mtls_frontend')"
  eff=$(echo "$sa" | jq -c '.frontend_tls_effective')
  [ "$(echo "$eff" | jq -r '.status')" == "applied" ] && \
  [ "$(echo "$eff" | jq -r '.client_cert_mode')" == "required" ] && \
  [ "$(echo "$eff" | jq -r '.client_ca')" == "$CA_ID" ] && \
  [ "$(echo "$eff" | jq -r '.generation')" == "$3" ] \
    && pass "$1: $2 runs the CA under $CA_ID, generation $3" \
    || fail "$1: $2 frontend_tls_effective $eff, want applied, required, $CA_ID, generation $3"
}

# One request on a connection of its own. Sets P_EXIT (curl), P_CODE, P_BODY.
probe() { # path, client certificate directory
  local out
  out=$($hexec l3h1 curl -s --http1.1 --max-time 10 --cacert minica.pem \
        --cert "$2/cert.pem" --key "$2/key.pem" \
        -w '\n%{http_code}' "https://$VIP:$PORT$1" 2>/dev/null)
  P_EXIT=$?
  P_CODE=$(echo "$out" | tail -1)
  P_BODY=$(echo "$out" | head -1)
}
served() { [ "$P_EXIT" == "0" ] && [ "$P_CODE" == "200" ] && [[ "$P_BODY" =~ ^server[12]$ ]]; }
# Refused in the TLS handshake (see validate_takeover.sh).
refused() { [ "$P_CODE" == "000" ] && { [ "$P_EXIT" == "35" ] || [ "$P_EXIT" == "55" ] || [ "$P_EXIT" == "56" ]; }; }
expect_served() { # what, path, client
  probe $2 $3
  served && pass "$1: served ($P_BODY)" || fail "$1: expected 200 from a backend, got code=$P_CODE curl=$P_EXIT body='$P_BODY'"
}
expect_refused() { # what, path, client
  probe $2 $3
  refused && pass "$1: refused in the handshake (curl $P_EXIT)" \
    || fail "$1: expected a refused handshake, got code=$P_CODE curl=$P_EXIT body='$P_BODY'"
}
expect_rc() { # what, want, got
  [ "$3" == "$2" ] && pass "$1: answered $3" || fail "$1: answered $3, want $2: $(answer)"
}

# A connection held open across the PUT: one TLS session, requests written
# into it one at a time.
held_answers() { grep -c '^HTTP/1.1 200' $HELD_OUT 2>/dev/null; }
held_request() { # path, answers expected after it
  local i
  printf 'GET %s HTTP/1.1\r\nHost: %s:%s\r\n\r\n' "$1" $VIP $PORT >&7
  for i in $(seq 1 10); do [ "$(held_answers)" -ge "$2" ] && return 0; sleep 1; done
  return 1
}

FIRST=client1.internal.corp.com # signed by the scenario CA (minica.pem)
SECOND=rogue-client             # signed by rogue-ca/ca.pem
for f in $FIRST/cert.pem $SECOND/cert.pem rogue-ca/ca.pem minica.pem; do
  [ -f $f ] || { echo "  FAIL: fixture $f is missing"; exit 1; }
done

echo "Leg 1: the scenario CA under $CA_ID, named by two rules of one listener"
register_backend_cert llb1 $CA_ID ca minica.pem || { echo "  FAIL: $CA_ID not registered"; exit 1; }
rc=$(post_rule /a "$BY_ID"); echo "  POST /a -> $rc"
expect_rc "/a naming $CA_ID" 200 "$rc"
rc=$(post_rule /b "$BY_ID"); echo "  POST /b -> $rc"
expect_rc "/b naming $CA_ID beside /a" 200 "$rc"
sleep 3
for p in /a /b; do
  expect_served "$p with a client of the first CA" $p $FIRST
  expect_refused "$p with a client of the second CA" $p $SECOND
  expect_effective "before the PUT" $p 0
done

echo "Leg 2: the CA is named one way, and only by an ID that holds a CA"
rc=$(post_rule /c ', "mtls_frontend": {"client_cert_mode": "required", "client_ca_cert_id": "'$CA_ID'", "client_ca_path": "/opt/loxilb/cert/client_ca.crt"}')
expect_rc "/c naming the ID and a file" 400 "$rc"
answer | grep -q -F "client_ca_cert_id cannot be given with" && pass "the answer names client_ca_cert_id" \
  || fail "the answer does not name client_ca_cert_id: $(answer)"
rc=$(post_rule /c ', "mtls_frontend": {"client_cert_mode": "required", "client_ca_cert_id": "e2e-backend-client"}')
expect_rc "/c naming a client certificate as its CA" 400 "$rc"
answer | grep -q -F 'usage \"client\"' && pass "the answer names the usage under the ID" \
  || fail "the answer does not name the usage: $(answer)"
[ -z "$(rule_json /c)" ] && pass "no rule is stored for /c" || fail "a rule is stored for /c"

echo "Leg 3: a connection made before the PUT"
rm -f $HELD_IN $HELD_OUT
mkfifo $HELD_IN
exec 7<>$HELD_IN
$hexec l3h1 openssl s_client -quiet -connect $VIP:$PORT -CAfile minica.pem \
  -cert $FIRST/cert.pem -key $FIRST/key.pem <&7 >$HELD_OUT 2>/dev/null &
HELD=$!
held_request /a 1 && pass "the held connection is answered before the PUT" \
  || fail "the held connection was not answered before the PUT"

echo "Leg 4: the second CA replaces the first under $CA_ID"
rc=$(put_cert rogue-ca/ca.pem); echo "  PUT $CA_ID -> $rc"
expect_rc "PUT of the second CA" 200 "$rc"
held_request /b 2 && pass "the connection made before the PUT is still answered" \
  || fail "the connection made before the PUT was not answered after it ($(held_answers) answers)"
exec 7>&-
sudo kill $HELD 2>/dev/null
wait $HELD 2>/dev/null
rm -f $HELD_IN $HELD_OUT
for p in /a /b; do
  expect_refused "$p with a client of the first CA after the PUT" $p $FIRST
  expect_served "$p with a client of the second CA after the PUT" $p $SECOND
  expect_effective "after the PUT" $p 1
done

echo "Leg 5: the ID cannot leave while rules name it"
rc=$(del_cert); echo "  DELETE $CA_ID -> $rc"
expect_rc "DELETE of a CA the rules name" 400 "$rc"
answer | grep -q -F "for its client CA" && pass "the answer says what the rule uses it for" \
  || fail "the answer does not say what the rule uses it for: $(answer)"
expect_served "/a with a client of the second CA after the refused DELETE" /a $SECOND

echo "Leg 6: the rules leave, then the ID"
[ -n "$(rule_json /c)" ] && echo "  DELETE /c -> $(del_rule /c)"
echo "  DELETE /b -> $(del_rule /b)"
echo "  DELETE /a -> $(del_rule /a)"
rc=$(del_cert); echo "  DELETE $CA_ID -> $rc"
expect_rc "DELETE of a CA no rule names" 204 "$rc"

alive=$($dexec llb1 pidof loxilb | wc -w)
[ "$alive" == "1" ] && pass "the gateway process is alive" || fail "the gateway process is gone"

if [ $tcode == 0 ]; then
  echo " A client CA named by certificate ID follows the certificate [OK]"
else
  echo " A client CA named by certificate ID follows the certificate [FAILED]"
fi
exit $tcode
