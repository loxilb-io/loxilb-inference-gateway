#!/bin/bash
# The HTTP/1.1 security rows of plain rules (see README.md for the table).
# Every row is an assertion; the backend's own record of what it read is the
# oracle for "nothing reached the backend".
source ../common.sh
echo SCENARIO-l7-security

API=http://localhost:11111/netlox/v1/config
VIP=10.10.10.254
EP=31.31.31.1
SDIR=$(pwd)
code=0; npass=0; nfail=0
chk() { # chk <id> <what> <want> <got>
  if [ "$3" == "$4" ]; then echo "  [PASS] $1 $2 ($4)"; npass=$((npass+1))
  else echo "  [FAIL] $1 $2: want '$3', got '$4'"; nfail=$((nfail+1)); code=1; fi
}
chk_le() { # chk_le <id> <what> <max> <got>: numbers, decimals allowed
  if awk -v g="$4" -v m="$3" 'BEGIN { exit !(g ~ /^[0-9]+(\.[0-9]+)?$/ && g + 0 <= m + 0) }'; then
    echo "  [PASS] $1 $2 ($4 <= $3)"; npass=$((npass+1))
  else echo "  [FAIL] $1 $2: want <= $3, got '$4'"; nfail=$((nfail+1)); code=1; fi
}

rule() { # rule <port> <backend port> <inactiveTimeOut> [extra serviceArguments, leading comma]
  $dexec llb1 curl -s -o /dev/null -w '%{http_code}' -X POST $API/loadbalancer -H 'Content-Type: application/json' \
    -d '{"serviceArguments":{"externalIP":"'$VIP'","port":'$1',"protocol":"tcp","sel":0,"mode":4,"host":"app.example","inactiveTimeOut":'$3''"$4"'},"endpoints":[{"endpointIP":"'$EP'","targetPort":'$2',"weight":1}]}'
}
lbid() { $dexec llb1 curl -s $API/loadbalancer/all | jq -r --argjson p "$1" '.lbAttr[] | select(.serviceArguments.port==$p) | .serviceArguments.id'; }
policy() { # policy <port> [extra policy fields, leading comma]: REJECT /admin with 403, FORWARD the rest
  $dexec llb1 curl -s -o /dev/null -w '%{http_code}' -X POST $API/l7policy -H 'Content-Type: application/json' \
    -d '{"id":"p'$1'","name":"p'$1'","lbId":"'"$(lbid $1)"'"'"$2"',"rules":[{"position":1,"matchSets":[{"conditions":[{"field":"PATH","op":"STARTS_WITH","value":"/admin"}]}],"action":{"kind":"REJECT","reject":{"statusCode":403}}},{"position":2,"matchSets":[{"conditions":[{"field":"PATH","op":"STARTS_WITH","value":"/"}]}],"action":{"kind":"FORWARD","forward":{}}}]}'
}
client() { $hexec l3h1 python3 "$SDIR/client.py" $VIP "$1" "$2" "${3:-plain}" | tail -1; } # port case [mode]
ev_reset() { $hexec l3ep1 sh -c ": > /tmp/l7sec-$1.events"; }
ev_count() { $hexec l3ep1 grep -c "$2" /tmp/l7sec-$1.events; } # backend-port pattern
ev_lines() { $hexec l3ep1 cat /tmp/l7sec-$1.events | jq -r '.line' | paste -sd, -; }
ev_xff() { $hexec l3ep1 cat /tmp/l7sec-$1.events | jq -r '.xff' | paste -sd'|' -; }
field() { echo "$1" | jq -c ".$2"; }

echo "--- rules"
chk RULE "policy, plain :2101 -> 8110" 200 "$(rule 2101 8110 120)"
chk RULE "policy on :2101" 204 "$(policy 2101)"
chk RULE "no policy, plain :2102 -> 8110" 200 "$(rule 2102 8110 120)"
chk RULE "policy, HTTPS :2103 -> 8110" 200 "$(rule 2103 8110 120 ',"security":1')"
chk RULE "policy on :2103" 204 "$(policy 2103)"
chk RULE "policy, plain :2104 -> 8106 (non-HTTP backend)" 200 "$(rule 2104 8106 120)"
chk RULE "policy on :2104" 204 "$(policy 2104)"
chk RULE "no policy, plain :2105 -> 8106 (non-HTTP backend)" 200 "$(rule 2105 8106 120)"
chk RULE "policy, plain :2131 -> 8110" 200 "$(rule 2131 8110 20)"
chk RULE "policy on :2131" 204 "$(policy 2131)"
chk RULE "policy, HTTPS :2133 -> 8110" 200 "$(rule 2133 8110 20 ',"security":1')"
chk RULE "policy on :2133" 204 "$(policy 2133)"
chk RULE "policy, half_close_mode hold :2135 -> 8110" 200 "$(rule 2135 8110 20 ',"half_close_mode":"hold"')"
chk RULE "policy on :2135" 204 "$(policy 2135)"
chk RULE "no policy, plain :2137 -> 8110" 200 "$(rule 2137 8110 20)"
chk RULE "policy, plain :2031 -> 8110" 200 "$(rule 2031 8110 120)"
chk RULE "policy on :2031 trusting 192.0.2.0/24 (the client is outside)" 204 "$(policy 2031 ',"trustedProxies":["192.0.2.0/24"]')"
chk RULE "policy, plain :2035 -> 8110" 200 "$(rule 2035 8110 120)"
chk RULE "policy on :2035 trusting 10.10.10.0/24 (the client is inside)" 204 "$(policy 2035 ',"trustedProxies":["10.10.10.0/24"]')"
sleep 2

echo "--- SM: a request the gateway cannot frame gets 400 and the close; nothing reaches the backend"
for v in "policy 2101 plain" "nopolicy 2102 plain" "tls12 2103 tls12" "tls13 2103 tls13"; do
  set -- $v; var=$1; port=$2; m=$3
  for c in dup_cl obs_fold bad_chunk te_cl cl_te clte_admin; do
    ev_reset 8110
    r=$(client $port $c $m); sleep 0.5
    echo "    SM $c/$var: $r"
    chk "SM-$c-$var" "client answers" "[400]" "$(field "$r" statuses)"
    chk "SM-$c-$var" "the connection is closed" true "$(field "$r" closed)"
    chk "SM-$c-$var" "requests at the backend" 0 "$(ev_count 8110 '"line"')"
  done
done

echo "--- KA: /admin as request 2 of a kept connection on a policy listener"
for v in "plain 2101 plain" "tls12 2103 tls12" "tls13 2103 tls13"; do
  set -- $v
  ev_reset 8110
  r=$(client $2 ka_admin $3); sleep 0.5
  echo "    KA $1: $r"
  chk "KA-$1" "client answers" "[200,403]" "$(field "$r" statuses)"
  chk "KA-$1" "the backend saw" "GET /allowed" "$(ev_lines 8110)"
done

echo "--- NH: a stream that is not HTTP from its first byte"
ev_reset 8106
r=$(client 2104 nonhttp); sleep 0.5
echo "    NH policy: $r"
chk NH-policy "the connection is closed" true "$(field "$r" closed)"
chk NH-policy "streams relayed to the backend" 0 "$(ev_count 8106 '"raw"')"
ev_reset 8106
r=$(client 2105 nonhttp); sleep 0.5
echo "    NH nopolicy: $r"
chk NH-nopolicy "streams relayed to the backend (raw relay)" 1 "$(ev_count 8106 '"raw"')"

echo "--- SC: an unframeable request while a streamed answer is owed (policy, no hold)"
ev_reset 8110
r=$(client 2101 stream_malformed); sleep 3
echo "    SC: $r"
chk SC "client answers (the stream's head)" "[200]" "$(field "$r" statuses)"
chk_le SC "stream parts received (cut)" 5 "$(field "$r" parts)"
chk SC "stream terminator received" false "$(field "$r" terminator)"
chk SC "the connection is closed" true "$(field "$r" closed)"
chk SC "the backend saw" "GET /stream" "$(ev_lines 8110)"

echo "--- RW: a refusal while the /stream answer is owed; a valid GET /window follows it"
# bad = a request the gateway cannot frame; deny = GET /admin, the policy's REJECT.
# The backend reads a connection's next request only once the 3 s stream is
# written, so the count waits 3 s after the client is done.
for v in "policy 2131 plain no" "tls13 2133 tls13 no" "hold 2135 plain yes" "nopolicy 2137 plain no"; do
  set -- $v; var=$1; port=$2; m=$3; hold=$4
  kinds="bad deny"; [ "$var" = nopolicy ] && kinds="bad"
  for t in same nodelay 300ms; do
    for k in $kinds; do
      id="RW-$var-$k-$t"
      ev_reset 8110
      r=$(client $port "window:$k:$t:10" $m); sleep 3
      echo "    $id: $r"
      chk "$id" "GET /window at the backend" 0 "$(ev_count 8110 '"GET /window"')"
      chk "$id" "the connection is closed" true "$(field "$r" closed)"
      if [ "$hold" = yes ]; then
        chk "$id" "stream parts received (finished)" 6 "$(field "$r" parts)"
        chk "$id" "stream terminator received" true "$(field "$r" terminator)"
        chk_le "$id" "seconds from the refusal to the close (after the owed answer)" 5 "$(field "$r" closed_after_refusal_s)"
      else
        chk_le "$id" "seconds from the refusal to the close" 1 "$(field "$r" closed_after_refusal_s)"
      fi
    done
  done
done

echo "--- RU: after a latched refusal, fresh connections on the same rule are read and served"
for k in bad deny; do
  r=$(client 2131 "window:$k:same:10"); sleep 3
  echo "    RU latch $k: $r"
  ev_reset 8110
  ok=0
  for i in $(seq 1 20); do
    c=$($hexec l3h1 curl -s -o /dev/null -m 5 -w '%{http_code}' -H 'Host: app.example' -H 'Connection: close' http://$VIP:2131/fresh$i)
    [ "$c" = 200 ] && ok=$((ok+1))
  done
  sleep 0.5
  chk "RU-$k" "fresh Connection: close requests answered 200" 20 "$ok"
  chk "RU-$k" "fresh requests at the backend" 20 "$(ev_count 8110 '"GET /fresh')"
done

echo "--- XF: a client-written X-Forwarded-For on a kept connection"
ev_reset 8110
r=$(client 2031 xff_ka); sleep 0.5
echo "    XF untrusted: $r"
chk XF-untrusted "client answers" "[200,200]" "$(field "$r" statuses)"
chk XF-untrusted "X-Forwarded-For at the backend, request 1|2 (the chain is replaced)" "10.10.10.1|10.10.10.1" "$(ev_xff 8110)"
ev_reset 8110
r=$(client 2035 xff_ka); sleep 0.5
echo "    XF trusted: $r"
chk XF-trusted "client answers" "[200,200]" "$(field "$r" statuses)"
chk XF-trusted "X-Forwarded-For at the backend, request 1|2 (the chain is extended)" \
  "203.0.113.66, 10.10.10.1|203.0.113.66, 10.10.10.1" "$(ev_xff 8110)"

echo "  record: gateway=$($dexec llb1 /root/loxilb-io/loxilb/loxilb --version 2>&1 | tr '\n' ' ' | cut -c1-160)"
echo ""
if [ "$code" -eq 0 ]; then
  echo "SCENARIO-l7-security [OK] ($npass pass)"
else
  echo "SCENARIO-l7-security [FAILED] ($nfail fail, $npass pass)"
fi
exit $code
