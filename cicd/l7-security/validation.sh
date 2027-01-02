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
# rule0: as rule, without the host. A listener whose one rule has no host, path
# or model does not route each request, so a read that carries more than one
# request is served in order there. On a listener whose rules route each
# request (a host, as rule sets) such a read is refused 400.
rule0() { # rule0 <port> <backend port> <inactiveTimeOut> [extra serviceArguments, leading comma]
  $dexec llb1 curl -s -o /dev/null -w '%{http_code}' -X POST $API/loadbalancer -H 'Content-Type: application/json' \
    -d '{"serviceArguments":{"externalIP":"'$VIP'","port":'$1',"protocol":"tcp","sel":0,"mode":4,"inactiveTimeOut":'$3''"$4"'},"endpoints":[{"endpointIP":"'$EP'","targetPort":'$2',"weight":1}]}'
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

echo "--- AB: a complete request and one the gateway cannot frame, in one write: with a policy refused whole,"
echo "        without one the first is answered, then the 400 and the close"
for v in "policy 2101" "nopolicy 2102"; do
  set -- $v
  ev_reset 8110
  r=$(client $2 a_then_bad); sleep 0.5
  echo "    AB $1: $r"
  if [ "$1" = nopolicy ]; then
    chk "AB-$1" "client answers" "[200,400]" "$(field "$r" statuses)"
    chk "AB-$1" "the connection is closed" true "$(field "$r" closed)"
    chk "AB-$1" "requests at the backend" 1 "$(ev_count 8110 '"line"')"
    chk "AB-$1" "it is the complete one" "GET /allowed" "$(ev_lines 8110)"
  else
    chk "AB-$1" "client answers" "[400]" "$(field "$r" statuses)"
    chk "AB-$1" "the connection is closed" true "$(field "$r" closed)"
    chk "AB-$1" "requests at the backend (the first is not forwarded either)" 0 "$(ev_count 8110 '"line"')"
  fi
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
# written, so the count waits 3 s after the client is done. Without a policy
# the refusal waits for the owed answer: the stream ends whole, then the 400
# and the close. "From the refusal" is from just before the client writes it,
# 0.8 s into the 3 s stream.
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
      elif [ "$var" = nopolicy ]; then
        chk "$id" "stream parts received (finished)" 6 "$(field "$r" parts)"
        chk "$id" "stream terminator received" true "$(field "$r" terminator)"
        chk "$id" "client answers: the stream, then the refusal" "[200,400]" "$(field "$r" statuses)"
        chk_le "$id" "seconds from the refusal to the close (after the owed answer)" 5 "$(field "$r" closed_after_refusal_s)"
        chk_le "$id" "seconds from the arrival of the 400 to the close" 1 "$(field "$r" closed_after_400_s)"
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

echo "--- SP: every row's request head sent in two writes, cut at every byte offset: the answer and what the backend received equal the whole send's"
raw_rule() { $dexec llb1 curl -s -o /dev/null -w '%{http_code}' -X POST $API/loadbalancer -H 'Content-Type: application/json' -d "$1"; }
svc() { # svc <port> <backend port> <extra serviceArguments, leading comma>
  printf '{"serviceArguments":{"externalIP":"%s","port":%s,"protocol":"tcp","sel":0,"mode":4,"inactiveTimeOut":60%s},"endpoints":[{"endpointIP":"%s","targetPort":%s,"weight":1}]}' "$VIP" "$1" "$3" "$EP" "$2"; }
sp_policy() { # sp_policy <port> <rules json>
  $dexec llb1 curl -s -o /dev/null -w '%{http_code}' -X POST $API/l7policy -H 'Content-Type: application/json' \
    -d '{"id":"sp'$1'","name":"sp'$1'","lbId":"'"$(lbid $1)"'","rules":'"$2"'}'; }
rej() { printf '{"position":%s,"matchSets":[{"conditions":[%s]}],"action":{"kind":"REJECT","reject":{"statusCode":403}}}' "$1" "$2"; }
fwd() { printf '{"position":%s,"matchSets":[{"conditions":[{"field":"PATH","op":"STARTS_WITH","value":"/"}]}],"action":{"kind":"FORWARD","forward":{}}}' "$1"; }
SPR="[$(rej 1 '{"field":"PATH","op":"STARTS_WITH","value":"/admin"}'),$(rej 2 '{"field":"HEADER","key":"X-Smuggled","op":"EQUAL_TO","value":"admin"}'),$(rej 3 '{"field":"COOKIE","key":"role","op":"EQUAL_TO","value":"admin"}'),$(rej 4 '{"field":"QUERY","key":"role","op":"EQUAL_TO","value":"admin"}'),$(fwd 5)]"
HPR="[$(rej 1 '{"field":"HOST","op":"EQUAL_TO","value":"admin.example"}'),$(fwd 2)]"
HA=',"host":"app.example"'
chk RULE "SP policy, plain :2041" 200 "$(raw_rule "$(svc 2041 8110 "$HA")")"
chk RULE "SP policy on :2041 (PATH, HEADER, COOKIE, QUERY rejects)" 204 "$(sp_policy 2041 "$SPR")"
chk RULE "SP policy, HTTPS :2042" 200 "$(raw_rule "$(svc 2042 8110 "$HA,\"security\":1")")"
chk RULE "SP policy on :2042" 204 "$(sp_policy 2042 "$SPR")"
chk RULE "SP hostless, plain :2043" 200 "$(raw_rule "$(svc 2043 8110 '')")"
chk RULE "SP HOST reject on :2043" 204 "$(sp_policy 2043 "$HPR")"
chk RULE "SP hostless, HTTPS :2046" 200 "$(raw_rule "$(svc 2046 8110 ',"security":1')")"
chk RULE "SP HOST reject on :2046" 204 "$(sp_policy 2046 "$HPR")"
chk RULE "SP host app.example :2044 -> 8110" 200 "$(raw_rule "$(svc 2044 8110 "$HA")")"
chk RULE "SP host other.example :2044 -> 8113" 200 "$(raw_rule "$(svc 2044 8113 ',"host":"other.example"')")"
chk RULE "SP path / :2045 -> 8110" 200 "$(raw_rule "$(svc 2045 8110 "$HA,\"path_prefix\":\"/\",\"path_match_mode\":\"prefix\"")")"
chk RULE "SP path /admin :2045 -> 8113" 200 "$(raw_rule "$(svc 2045 8113 "$HA,\"path_prefix\":\"/admin\",\"path_match_mode\":\"prefix\"")")"
chk RULE "SP api_key_auth disabled :2047" 200 "$(raw_rule "$(svc 2047 8110 "$HA,\"api_key_auth\":\"disabled\"")")"
chk RULE "SP plain :2048" 200 "$(raw_rule "$(svc 2048 8110 "$HA")")"
chk RULE "SP forward_identity binding naming :2048" 200 "$($dexec llb1 curl -s -o /dev/null -w '%{http_code}' -X POST $API/ai/netidentity -H 'Content-Type: application/json' -d '{"name":"spnid","match":{"cidr":["10.10.10.0/24"]},"services":["'$VIP':2048"],"tenant":"t1","forward_identity":true}')"
sleep 2
EVS=/tmp/l7sec-8110.events,/tmp/l7sec-8113.events
for v in "hdr 2041 plain" "path 2041 plain" "cookie 2041 plain" "query 2041 plain" "hdr 2042 tls13" "path 2042 tls13" "cookie 2042 tls13" "query 2042 tls13" \
         "host 2043 plain" "host 2046 tls13" "hostroute 2044 plain" "pathroute 2045 plain" "xapikey 2047 plain" "identity 2048 plain" "xff 2031 plain"; do
  set -- $v
  r=$(client $2 "sweep:$1:$EVS" $3)
  echo "    SP $1/$3: $(echo "$r" | jq -c '{whole,whole_backend,offsets,status_differs_n,backend_differs_n,status_differs}')"
  chk "SP-$1-$3" "offsets whose answer differs from the whole send's" 0 "$(field "$r" status_differs_n)"
  chk "SP-$1-$3" "offsets whose backend record differs from the whole send's" 0 "$(field "$r" backend_differs_n)"
done

echo "--- PL: pipelining: a request and a trailing CRLF; request 2 split behind request 1; request 2 never completed; request 2's header deadline"
chk RULE "PL no policy, header deadline 3 s :2055" 200 "$(raw_rule "$(svc 2055 8110 "$HA,\"timeoutTcpInspect\":3000")")"
chk RULE "PL policy, header deadline 3 s :2056" 200 "$(raw_rule "$(svc 2056 8110 "$HA,\"timeoutTcpInspect\":3000")")"
chk RULE "PL FORWARD policy on :2056" 204 "$(sp_policy 2056 "[$(fwd 1)]")"
sleep 2
r=$(client 2041 pl_crlf plain); echo "    PL crlf: $r"
chk PL "a request and a trailing CRLF in one write: answered" "[200]" "$(echo "$r" | jq -c .statuses)"
chk PL "and at once (within 1 s)" true "$(echo "$r" | jq '.secs < 1')"
for m in plain tls13; do
  p=2042; [ $m = plain ] && p=2041
  r=$(client $p "plsweep:hdr:$EVS" $m)
  echo "    PL hdr-as-request-2/$m: $(echo "$r" | jq -c '{whole,whole_backend,offsets,status_differs_n,backend_differs_n,status_differs}')"
  chk "PL-hdr2-$m" "offsets whose answers differ from the single write's" 0 "$(field "$r" status_differs_n)"
  chk "PL-hdr2-$m" "offsets whose backend records differ from the single write's" 0 "$(field "$r" backend_differs_n)"
done
for v in "nopolicy 2055" "policy 2056"; do
  set -- $v
  r=$(client $2 pl_incomplete:6 plain); echo "    PL incomplete request 2, $1: $r (recorded: request 1's answer on main and on F)"
  r=$(client $2 deadline2:6 plain); echo "    PL deadline for request 2, $1: $r"
  chk "PL-deadline-$1" "the connection ends, at least 2.5 s after request 2's first byte (deadline 3 s, from that byte)" true \
    "$(echo "$r" | jq '.closed_after_req2_first_byte != null and .closed_after_req2_first_byte >= 2.5')"
done

echo "--- KR: a capacity refusal and the requests around it; a deadline per waiting head; the buffer bound"
chk RULE "KR plain :2078" 200 "$(raw_rule "$(svc 2078 8110 "$HA")")"
chk RULE "KR AI gateway, ceiling 1, no queue :2079" 200 "$(raw_rule "$(svc 2079 8110 "$HA,\"model_name\":\"rs-model\",\"sse_mode\":true,\"fc_mode\":\"enforce\",\"fc_max_outstanding\":1,\"fc_max_queue_depth\":0")")"
# :2080 and :2081 have no host, path or model. :2081's rule is no AI-gateway
# rule: what a read carries goes on together there. On the others the requests
# of a read are taken one at a time.
chk RULE "KR AI gateway, no host or model, ceiling 1, no queue :2080" 200 "$(raw_rule "$(svc 2080 8110 ',"sse_mode":true,"fc_mode":"enforce","fc_max_outstanding":1,"fc_max_queue_depth":0')")"
chk RULE "KR no host, header deadline 3 s :2081" 200 "$(raw_rule "$(svc 2081 8110 ',"timeoutTcpInspect":3000')")"
sleep 2
r=$(client 2079 "keptseq:sep:$EVS" plain); echo "    KR sep: $(echo "$r" | jq -c '{status_at,closed_at,reached}')"
chk "KR-sep" "a lone refused request: 429 first, the connection kept, request 3 answered" "429 null 200" \
  "$(echo "$r" | jq -r '"\(.status_at[0][0]) \(.closed_at) \(.status_at[-1][0])"')"
for f in same samepart sametail tail; do
  r=$(client 2080 "keptseq:$f:$EVS" plain); echo "    KR $f: $(echo "$r" | jq -c '{status_at,closed_at,reached}')"
  chk "KR-$f" "request 2 in the read that ends the refused request: refused on its own (the ceiling is still taken), request 3 answered, the connection kept" "[429,429,200] null false" \
    "$(echo "$r" | jq -r '"\([.status_at[][0]] | tojson) \(.closed_at) \(any(.reached[]; . == "-r2"))"')"
  sleep 4
done
r=$(client 2079 "keptseq:same:$EVS" plain); echo "    KR same, a listener that routes each request: $(echo "$r" | jq -c '{status_at,closed_at,reached}')"
chk "KR-same-route" "the same on a listener that routes each request" "[429,429,200] null false" \
  "$(echo "$r" | jq -r '"\([.status_at[][0]] | tojson) \(.closed_at) \(any(.reached[]; . == "-r2"))"')"
sleep 4
r=$(client 2079 "capowed2:later:$EVS" plain); echo "    KR owed: $(echo "$r" | jq -c '{holder,status_at,closed_at,reached}')"
chk "KR-owed" "a request sent while request 1's answer is owed waits for it and is served; request 1 keeps its unit, so another connection gets the 429" "[200,200] true [429]" \
  "$(echo "$r" | jq -r '"\([.status_at[][0]] | tojson) \(.closed_at == null or .closed_at > 5) \(.holder | tojson)"')"
for i in 1 2; do
  r=$(client 2081 "hdclk:a:0.7:$EVS" plain); echo "    KR head B behind head A: $(echo "$r" | jq -c '{status_at,closed_at}')"
  chk "KR-clock-$i" "head A over 2.5 s, head B 1 s after it began: both answered" "[200,200]" "$(echo "$r" | jq -c '[.status_at[][0]]')"
done
r=$(client 2055 "hdclk:a:0.7:$EVS" plain); echo "    KR head B behind head A, a listener that routes each request: $(echo "$r" | jq -c '{status_at,closed_at}')"
chk "KR-clock-route" "the rest of head A and the first bytes of head B in one read, on a listener that routes each request: both answered" "[200,200]" "$(echo "$r" | jq -c '[.status_at[][0]]')"
r=$(client 2055 slowbody:16 plain); echo "    KR slow body: $r"
chk "KR-slowbody" "a 40-byte body over 10 s: answered" "[200]" "$(echo "$r" | jq -c .statuses)"
for tr in 0 1; do
  r=$(client 2078 "fill97:$tr" plain); echo "    KR buffer bound, trickle $tr: $r"
  chk_le "KR-buffer-$tr" "seconds to the close at 97% of the buffer" 1.0 "$(field "$r" closed_at)"
done

echo "--- H2P: the HTTP/2 prior-knowledge preface, whole and cut at every byte, starts HTTP/2 alike"
for v in "nopolicy 2055" "policy 2056"; do
  set -- $v
  r=$(client $2 h2preface plain); echo "    H2P $1: $r"
  chk "H2P-$1" "cuts of the preface whose outcome differs from the whole preface's" 0 "$(field "$r" differs_n)"
done

echo "--- RS: bytes shaped like a response, sent by a client, on four listener kinds: any input that is not HTTP (relayed without a policy, closed with one, 400 on AI gateway and MCP rules)"
chk RULE "RS plain :2051" 200 "$(raw_rule "$(svc 2051 8110 "$HA")")"
chk RULE "RS policy :2052" 200 "$(raw_rule "$(svc 2052 8110 "$HA")")"
chk RULE "RS FORWARD policy on :2052" 204 "$(sp_policy 2052 "[$(fwd 1)]")"
chk RULE "RS AI gateway (sse_mode) :2053" 200 "$(raw_rule "$(svc 2053 8110 "$HA,\"model_name\":\"rs-model\",\"sse_mode\":true")")"
chk RULE "RS MCP :2054" 200 "$(raw_rule "$(svc 2054 8110 "$HA,\"mcp_protocol_version\":\"2026-07-28\"")")"
sleep 2
for v in "plain 2051" "policy 2052" "ai 2053" "mcp 2054"; do
  set -- $v
  for w in cl0 cl0_then_req nocl_then_req; do
    r=$(client $2 "rshape:$w:/tmp/l7sec-8110.events" plain)
    echo "    RS $1/$w: $(echo "$r" | jq -c '{statuses,closed,backend,request_reached}')"
    case $1 in
      plain) want="[200] false false"; [ $w = cl0 ] || want="[200] true true" ;;   # relayed; the request after it closes (Connection: close)
      policy) want="[] true false" ;;
      *) want="[400] true false" ;;
    esac
    chk "RS-$1-$w" "statuses, closed, the request at the backend" "$want" "$(echo "$r" | jq -r '"\(.statuses | tojson) \(.closed) \(.request_reached)"')"
  done
done

echo "--- RSF: response-shaped bytes, then a request the policy must refuse (PATH REJECT 403; no rule matched 404), one write and two (recorded)"
chk RULE "RSF policy :2057" 200 "$(raw_rule "$(svc 2057 8110 "$HA")")"
chk RULE "RSF /admin REJECT + FORWARD / on :2057" 204 "$(sp_policy 2057 "[$(rej 1 '{"field":"PATH","op":"STARTS_WITH","value":"/admin"}'),$(fwd 2)]")"
chk RULE "RSF policy :2058" 200 "$(raw_rule "$(svc 2058 8110 "$HA")")"
chk RULE "RSF FORWARD /ok only on :2058" 204 "$(sp_policy 2058 '[{"position":1,"matchSets":[{"conditions":[{"field":"PATH","op":"STARTS_WITH","value":"/ok"}]}],"action":{"kind":"FORWARD","forward":{}}}]')"
sleep 2
for v in "reject 2057 /admin" "nomatch 2058 /other"; do
  set -- $v
  r=$(client $2 "rsfollow:none:$3:one:$EVS" plain)
  echo "    RSF $1/control: $(echo "$r" | jq -c '{statuses,closed,refused_reached}')"
  chk "RSF-$1" "control: the follower alone does not reach the backend" false "$(field "$r" refused_reached)"
  for w in cl0 nocl; do
    for sp in one two; do
      r=$(client $2 "rsfollow:$w:$3:$sp:$EVS" plain)
      echo "    RSF $1/$w/$sp: $(echo "$r" | jq -c '{statuses,closed,refused_reached,backend}')"
    done
  done
done

echo "--- RF: a read the framer refuses, then a valid request on the same connection (recorded on main; F must give the same)"
for v in "plain-nopolicy 2051" "policy 2041" "ai 2053"; do
  set -- $v
  for f in nonhttp badhead; do
    r=$(client $2 "refused_then:$f:$EVS" plain); echo "    RF $1/$f: $r"
  done
done

echo "--- HD: a head that never completes: one byte a second, one every 50 ms, and a head above the buffer (recorded)"
for v in "nopolicy 2055" "policy 2056"; do
  set -- $v
  # Closed within 5.0 s of the first byte: the 3 s deadline, the clock's
  # whole seconds and the 1 s health pass.
  r=$(client $2 slowhead:8 plain); echo "    HD slow $1 (deadline 3 s): $r"
  chk_le "HD-slow-$1" "seconds to the close, one byte a second" 5.0 "$(field "$r" closed_secs)"
  r=$(client $2 trickle:0.05:20 plain); echo "    HD trickle $1 (deadline 3 s, one byte every 50 ms): $r"
  chk_le "HD-trickle-$1" "seconds to the close, one byte every 50 ms" 5.0 "$(field "$r" closed_secs)"
  r=$(client $2 h2trickle:0.05:20 plain); echo "    HD h2 trickle $1 (deadline 3 s, an HTTP/2 header block one byte every 50 ms): $r"
  chk_le "HD-h2trickle-$1" "seconds to the close, an HTTP/2 header block one byte every 50 ms" 5.0 "$(field "$r" closed_secs)"
done
for v in "plain 2051" "policy 2052" "ai 2053" "mcp 2054"; do
  set -- $v
  r=$(client $2 bighead plain); echo "    HD big $1: $r"
done

echo "--- S61: where the routing parser can start inside a head on main (recorded; F must refuse the bypass forms and leave every legitimate form as main)"
AIM="$HA,\"model_name\":\"rs-model\",\"sse_mode\":true"
chk RULE "S61 AI gateway with a policy :2059" 200 "$(raw_rule "$(svc 2059 8110 "$AIM")")"
chk RULE "S61 /admin REJECT + FORWARD / on :2059" 204 "$(sp_policy 2059 "[$(rej 1 '{"field":"PATH","op":"STARTS_WITH","value":"/admin"}'),$(fwd 2)]")"
chk RULE "S61 AI gateway, ceiling 1, no queue :2060" 200 "$(raw_rule "$(svc 2060 8110 "$AIM,\"fc_mode\":\"enforce\",\"fc_max_outstanding\":1,\"fc_max_queue_depth\":0")")"
chk RULE "S61 AI gateway, ceiling 1, queue 1 :2061" 200 "$(raw_rule "$(svc 2061 8110 "$AIM,\"fc_mode\":\"enforce\",\"fc_max_outstanding\":1,\"fc_max_queue_depth\":1,\"fc_max_queue_wait_ms\":10000")")"
sleep 2
for v in "policy 2041 get" "ai-policy 2059 chat"; do
  set -- $v
  for f in pad line; do
    r=$(client $2 "bypass:$3:$f:$EVS" plain); echo "    S61 bypass $1/$f: $(echo "$r" | jq -c '{statuses,closed,r1_reached,refused_reached,backend}')"
  done
done
r=$(client 2059 "sseend:$EVS" plain); echo "    S61 sse-end ai-policy: $(echo "$r" | jq -c '{statuses,closed,refused_reached,backend}')"
for v in "plain 2051 /ok" "policy 2041 /ok" "policy-reject 2041 /admin" "ai 2053 /ok"; do
  set -- $v
  for b in nonhttp badhead; do
    r=$(client $2 "ferr_body:$b:$3:$EVS" plain); echo "    S61 framer-error $1/$b: $(echo "$r" | jq -c '{statuses,closed,post_reached,r3_reached,backend}')"
  done
done
r=$(client 2060 "kept429:$EVS" plain); echo "    S61 kept-429: $(echo "$r" | jq -c '{holder,statuses,closed,second_reached,r2_reached,backend}')"
r=$(client 2061 "parked:$EVS" plain); echo "    S61 parked: $(echo "$r" | jq -c '{holder,statuses,closed,second_reached,r2_reached,backend}')"
for v in "plain 2051 get" "policy 2041 get" "ai 2053 chat" "ai-policy 2059 chat"; do
  set -- $v
  for f in cont100 bodyreads chunked; do
    r=$(client $2 "legit:$f:$3:$EVS" plain); echo "    S61 legit $1/$f: $(echo "$r" | jq -c '{statuses,closed,r1_reached,r2_reached}')"
  done
done

echo "--- PN: a header whose name only begins with a name the gateway reads is not that header; two Hosts, an empty Host, a name over 127 bytes refused (whole heads)"
python3 "$SDIR/jwt_local.py" mint "$SDIR" http://31.31.31.1:8120 l7sec rs-model > "$SDIR/.l7tok"
chk RULE "PN JWT profile l7p (local JWKS)" 200 "$($dexec llb1 curl -s -o /dev/null -w '%{http_code}' -X POST $API/ai/jwtauthprofile -H 'Content-Type: application/json' -d '{"name":"l7p","issuer":"http://31.31.31.1:8120","jwks_url":"http://31.31.31.1:8120/certs","audiences":["l7sec"],"leeway_sec":2,"refresh_sec":300}' | sed 's/^20[0-9]$/200/')"
chk RULE "PN AI gateway, jwt :2062" 200 "$(raw_rule "$(svc 2062 8110 "$HA,\"model_name\":\"rs-model\",\"api_key_auth\":\"jwt\",\"jwt_auth_profile\":\"l7p\"")")"
chk RULE "PN AI gateway, apikey-or-jwt, no key store :2063" 200 "$(raw_rule "$(svc 2063 8110 "$HA,\"model_name\":\"rs-model\",\"api_key_auth\":\"apikey-or-jwt\",\"jwt_auth_profile\":\"l7p\"")")"
chk RULE "PN host app.example, HTTPS :2065 -> 8110" 200 "$(raw_rule "$(svc 2065 8110 "$HA,\"security\":1")")"
chk RULE "PN host other.example, HTTPS :2065 -> 8113" 200 "$(raw_rule "$(svc 2065 8113 ',"host":"other.example","security":1')")"
chk RULE "PN RR over two backends, affinity cookie:sid :2064" 200 "$(raw_rule '{"serviceArguments":{"externalIP":"'$VIP'","port":2064,"protocol":"tcp","sel":0,"mode":4,"inactiveTimeOut":60,"host":"app.example","session_header_name":"cookie:sid"},"endpoints":[{"endpointIP":"'$EP'","targetPort":8110,"weight":1},{"endpointIP":"'$EP'","targetPort":8113,"weight":1}]}')"
sleep 3
hr() { # hr <id> <port> <row> [mode]: one hrow, printed; sets R
  R=$(client $2 "hrow:$3:$EVS" ${4:-plain}); echo "    $1 $3/${4:-plain}: $(echo "$R" | jq -c '{statuses,stage,closed,backend}')"; }
nreach() { echo "$R" | jq '.backend | length'; }
sst() { echo "$R" | jq -r '"\(.statuses|map(tostring)|join(","))/\(.stage|join(","))"'; } # status/refusal stage
# The bearer listeners have no key store: a token the gateway accepts is
# refused at the next stage (rate limits, 503 ratelimit); a token it refuses
# gets 401 at the auth stage. On :2063 a request the gateway reads a key from
# goes to the key arm, which has no store: 503 at the auth stage.
hr PN-ctl 2043 host_ok;          chk PN-ctl "HOST REJECT listener, Host app.example: answered" "[200]" "$(field "$R" statuses)"
hr PN-ctl 2062 bearer_ok;        chk PN-ctl "jwt listener, a valid bearer: accepted (503 at the rate-limit stage)" "503/ratelimit" "$(sst)"
hr PN-ctl 2062 bearer_none;      chk PN-ctl "jwt listener, no bearer: refused" "401/auth" "$(sst)"
hr PN-ctl 2063 bearer_ok;        chk PN-ctl "apikey-or-jwt listener, a valid bearer and no key: the JWT arm accepts it" "503/ratelimit" "$(sst)"
hr PN-ctl 2063 xapikey_ctl;      chk PN-ctl "apikey-or-jwt listener, X-Api-Key beside the bearer: the key arm (no store)" "503/auth" "$(sst)"
for row in hostovr_pol hostname_pol; do
  hr PN-$row 2043 $row
  chk PN-$row "Host admin.example under a HOST REJECT, a Host-prefixed header names app.example: refused" "[403]" "$(field "$R" statuses)"
  chk PN-$row "requests at a backend" 0 "$(nreach)"
done
hr PN-hostovr_ok 2046 hostovr_ok tls13
chk PN-hostovr_ok "HTTPS, Host app.example, Host-Override admin.example under a HOST REJECT: answered, X-Forwarded-Host app.example" '[200]|app.example' "$(echo "$R" | jq -r '"\(.statuses|tojson)|\([.backend[].xfh]|join(","))"')"
hr PN-hostovr_route 2044 hostovr_route
chk PN-hostovr_route "Host app.example, Host-Override other.example: the app.example rule's backend" '["8110"]' "$(echo "$R" | jq -c '[.backend[].be]')"
hr PN-hostovr_route 2065 hostovr_route tls13
chk PN-hostovr_route "HTTPS, the same: the app.example rule's backend, X-Forwarded-Host app.example" '[{"be":"8110","xfh":"app.example"}]' "$(echo "$R" | jq -c '[.backend[] | {be,xfh}]')"
for row in twohost emptyhost longname; do
  hr PN-$row 2043 $row
  chk PN-$row "refused" "[400]" "$(field "$R" statuses)"
  chk PN-$row "requests at a backend" 0 "$(nreach)"
done
hr PN-authx 2062 authx
chk PN-authx "a bearer only under Authorization-X: refused" "401/auth" "$(sst)"
chk PN-authx "requests at a backend" 0 "$(nreach)"
hr PN-xmodelver 2062 xmodelver
chk PN-xmodelver "X-Model-Version names a model the token does not allow: not read, the token accepted" "503/ratelimit" "$(sst)"
hr PN-xapikeyid 2063 xapikeyid
chk PN-xapikeyid "X-Api-Key-Id beside a valid bearer: not read as a key, the JWT arm accepts the token" "503/ratelimit" "$(sst)"
R=$(client 2064 "stick:cookie:6:$EVS" plain); echo "    PN-cookie stick: $R"
chk PN-cookie "control: Cookie sid=, six connections: one backend (affinity)" 1 "$(echo "$R" | jq '.backends | length')"
R=$(client 2064 "stick:cookie2:6:$EVS" plain); echo "    PN-cookie2 stick: $R"
chk PN-cookie2 "Cookie2 sid=, six connections: not an affinity key, both backends (RR)" 2 "$(echo "$R" | jq '.backends | length')"

echo "--- AU: the audit's rows: a credential header cut in its name or its value; HTTP/2 whole fields (the removal of X-Api-Key and X-Auth-* on a cut name is the SP sweep's xapikey and identity rows)"
hr AU-bearer_splitname 2062 bearer_splitname
chk AU-bearer_splitname "X-Authorization cut after X-: no bearer, refused" "401/auth" "$(sst)"
chk AU-bearer_splitname "requests at a backend" 0 "$(nreach)"
hr AU-bearer_splitval_bad 2062 bearer_splitval_bad
chk AU-bearer_splitval_bad "Bearer junk+token cut before the token: the whole value is verified, refused" "401/auth" "$(sst)"
chk AU-bearer_splitval_bad "requests at a backend" 0 "$(nreach)"
hr AU-bearer_splitval_ok 2062 bearer_splitval_ok
chk AU-bearer_splitval_ok "a valid token cut in two: accepted" "503/ratelimit" "$(sst)"
hr AU-xapikey_splitname 2063 xapikey_splitname
chk AU-xapikey_splitname "Foo-X-Api-Key cut after Foo- beside a valid bearer: not read as a key, the JWT arm accepts the token" "503/ratelimit" "$(sst)"
h2r() { # h2r <id> <port> <want status/stage> <header>...: one HTTP/2 (prior knowledge) chat request; nothing may reach a backend
  local id=$1 port=$2 ws=$3; shift 3
  local seq; seq=h2-$id-$(date +%s%N | cut -c8-16)
  local args=(); for h in "$@"; do args+=(-H "$h"); done
  local hd; hd=$($hexec l3h1 curl -s -o /dev/null -D - -m 5 --http2-prior-knowledge "${args[@]}" -H "X-Seq: $seq" \
    -H 'Content-Type: application/json' -d '{"model":"rs-model","messages":[{"role":"user","content":"hi"}]}' "http://$VIP:$port/v1/chat/completions" | tr -d '\r')
  local st; st="$(echo "$hd" | awk 'NR==1{print $2}')/$(echo "$hd" | awk -F': ' 'tolower($1)=="x-loxilb-refusal-stage"{print $2}')"
  sleep 0.5
  local n; n=$($hexec l3ep1 cat /tmp/l7sec-8110.events /tmp/l7sec-8113.events | grep -c "\"seq\": \"$seq\"")
  echo "    $id: $(echo "$hd" | head -1) $st reached=$n"
  chk "$id" "HTTP/2 answer/stage" "$ws" "$st"
  chk "$id" "requests at a backend" 0 "$n"
}
TOKV=$(cat "$SDIR/.l7tok")
# HTTP/2 fields arrive whole (HPACK); the names are compared exactly there on main already.
h2r AU-h2-hostovr_pol 2043 403/route "Host: admin.example" "Host-Override: app.example"
h2r AU-h2-bearer_ok 2062 503/ratelimit "Host: app.example" "Authorization: Bearer $TOKV"
h2r AU-h2-authx 2062 401/auth "Host: app.example" "Authorization-X: Bearer $TOKV"
h2r AU-h2-xapikeyid 2063 503/ratelimit "Host: app.example" "Authorization: Bearer $TOKV" "X-Api-Key-Id: k-not-a-key"
h2r AU-h2-xapikey_ctl 2063 503/auth "Host: app.example" "Authorization: Bearer $TOKV" "X-Api-Key: k-not-a-key"
echo "--- AU: X-Forwarded-Host (HTTPS listeners only) at every cut of a host-routed head"
r=$(client 2065 "sweep:hostroute:$EVS" tls13)
echo "    AU xfh hostroute/tls13: $(echo "$r" | jq -c '{whole,whole_backend,offsets,status_differs_n,backend_differs_n,status_differs}')"
chk AU-xfh-hostroute "offsets whose answer differs from the whole send's" 0 "$(field "$r" status_differs_n)"
chk AU-xfh-hostroute "offsets whose backend record (X-Forwarded-Host included) differs from the whole send's" 0 "$(field "$r" backend_differs_n)"
chk AU-xfh-hostroute "the whole send: X-Forwarded-Host at the backend" '"app.example"' "$(echo "$r" | jq -c '.whole_backend[0].xfh')"

echo "--- Q4: request 2 refused while request 1's 8 MiB answer is still queued for a client that does not read (policy listener; two Hosts, a request that cannot be framed, a REJECT)"
for f in twohost unframeable reject; do
  r=$(client 2041 "queued:$f:$EVS" plain)
  echo "    Q4 $f: $(echo "$r" | jq -c '{statuses,closed,body1_len,body1_received,second_status_at,r1_reached,r2_reached}')"
  chk "Q4-$f" "no second status line inside request 1's body" true "$(echo "$r" | jq '.second_status_at == null or .second_status_at == .body1_len')"
  chk "Q4-$f" "request 2 at a backend" false "$(field "$r" r2_reached)"
done

echo "--- Q4H: on a listener with the hold, request 2 refused while request 1's answer is still to come: request 1's answer arrives whole"
chk RULE "policy + hold, deadline 3 s :2072" 200 "$(raw_rule "$(svc 2072 8110 "$HA,\"timeoutTcpInspect\":3000,\"half_close_mode\":\"hold\"")")"
chk RULE "REJECT /admin + FORWARD on :2072" 204 "$(sp_policy 2072 "[$(rej 1 '{"field":"PATH","op":"STARTS_WITH","value":"/admin"}'),$(fwd 2)]")"
sleep 2
for f in twohost unframeable reject twohost+split unframeable+split reject+split; do
  r=$(client 2072 "heldans:$f:$EVS" plain)
  echo "    Q4H $f: $(echo "$r" | jq -c '{statuses,closed,secs,body1_len,body1_received,second_status_at,r2_reached}')"
  chk "Q4H-$f" "request 1's answer arrives whole (the hold), with no second status line" true "$(echo "$r" | jq '.body1_len > 0 and .body1_received == .body1_len and (.second_status_at == null or .second_status_at == .body1_len)')"
  chk "Q4H-$f" "request 2 at a backend" false "$(field "$r" r2_reached)"
done

echo "--- OW: request 2, a POST whose body has not arrived, refused while request 1 is held at the backend (policy listener): nothing written before request 1's answer"
for f in reject twohost; do
  r=$(client 2041 "heldpost:$f:$EVS" plain)
  echo "    OW $f: $(echo "$r" | jq -c '{statuses,closed,r1_reached,r2_reached}')"
  chk "OW-$f" "no refusal written ahead of request 1's answer" false "$(field "$r" refusal_first)"
  chk "OW-$f" "request 2 at a backend" false "$(field "$r" r2_reached)"
done

echo "--- FF: forwarded_for: X-Forwarded-For, -Proto and -Host set by the gateway on every request; what the client wrote under those names never reaches the backend"
ffv() { $hexec l3ep1 cat /tmp/l7sec-$1.events | jq -r '"\(.line) \(.xff)/\(.xfp)/\(.xfh) \(.n_xff)\(.n_xfp)\(.n_xfh) \(.bsum)"' | paste -sd'|' -; }
lbsa() { $dexec llb1 curl -s $API/loadbalancer/all | jq -c --argjson p "$1" ".lbAttr[] | select(.serviceArguments.port==\$p) | .serviceArguments.$2"; }
FF=',"forwarded_for":true'
chk RULE "FF forwarded_for, plain :2141 -> 8110" 200 "$(rule 2141 8110 120 "$FF")"
chk RULE "FF forwarded_for, plain :2142 -> 8110" 200 "$(rule 2142 8110 120 "$FF")"
chk RULE "FF policy on :2142" 204 "$(policy 2142)"
chk RULE "FF forwarded_for, HTTPS :2143 -> 8110" 200 "$(rule 2143 8110 120 "$FF,\"security\":1")"
chk RULE "FF forwarded_for, plain, no host :2151 -> 8110 (pipelined reads)" 200 "$(rule0 2151 8110 120 "$FF")"
chk RULE "FF forwarded_for, HTTPS, no host :2152 -> 8110 (pipelined reads)" 200 "$(rule0 2152 8110 120 "$FF,\"security\":1")"
chk RULE "FF no forwarded_for, HTTPS :2144 -> 8110" 200 "$(rule 2144 8110 120 ',"security":1')"
chk RULE "FF forwarded_for, plain :2146 -> 8110 (replaced on an open connection)" 200 "$(rule 2146 8110 120 "$FF")"
chk RULE "FF forwarded_for, plain :2147 -> 8114 (HTTP/2 backend)" 200 "$(rule 2147 8114 120 "$FF")"
chk RULE "FF no forwarded_for, plain :2148 -> 8114 (HTTP/2 backend)" 200 "$(rule 2148 8114 120)"
chk RULE "FF forwarded_for, plain :2149 -> 8106 (non-HTTP backend)" 200 "$(rule 2149 8106 120 "$FF")"
chk RULE "FF forwarded_for with backend_protocol http2: refused" 400 "$(rule 2150 8110 120 "$FF,\"backend_protocol\":\"http2\"")"
chk RULE "FF forwarded_for with mode 0 (not full proxy): refused" 400 "$($dexec llb1 curl -s -o /dev/null -w '%{http_code}' -X POST $API/loadbalancer -H 'Content-Type: application/json' \
  -d '{"serviceArguments":{"externalIP":"'$VIP'","port":2150,"protocol":"tcp","sel":0,"mode":0,"forwarded_for":true},"endpoints":[{"endpointIP":"'$EP'","targetPort":8110,"weight":1}]}')"
chk RULE "FF read back on :2141" true "$(lbsa 2141 forwarded_for)"
chk RULE "FF read back on :2144 (not set)" null "$(lbsa 2144 forwarded_for)"
chk RULE "FF /version lists forwarded_for" true "$($dexec llb1 curl -s http://localhost:11111/netlox/v1/version | jq '(.features // []) | index("forwarded_for") != null')"
sleep 2
E0=e3b0c44298fc1c14            # the empty body's digest
R="10.10.10.1/http/app.example 111"    # set by the gateway, plain listener
RS="10.10.10.1/https/app.example 111"  # set by the gateway, TLS listener
U="198.51.100.7/https/evil.example 211"  # as the client wrote them
ff() { # ff <id> <port> <form> <mode> <want statuses> <want backend record, '|' between requests>
  ev_reset 8110
  local r; r=$(client $2 "ff:$3" $4); sleep 0.5
  local fb; fb=$(echo "$r" | jq -r .fb_sum)
  echo "    $1 $3/$4: $r"
  chk "$1" "client answers" "$5" "$(field "$r" statuses)"
  chk "$1" "the backend's record" "${6//FB/$fb}" "$(ffv 8110)"
}
ff FF-first       2141 first      plain "[200]"         "GET /ff1 $R $E0"
ff FF-post        2141 post       plain "[200]"         "POST /ff1 $R FB"
ff FF-kapost      2141 kapost     plain "[200,200]"     "GET /ff1 $R $E0|POST /ff2 $R FB"
ff FF-chunked     2141 chunked    plain "[200]"         "POST /ff1 $R FB"
ff FF-opts        2141 opts       plain "[200]"         "OPTIONS /ff1 $R $E0"
ff FF-split_name  2141 split_name plain "[200]"         "GET /ff1 $R $E0"
ff FF-split_end   2141 split_end  plain "[200]"         "GET /ff1 $R $E0"
ff FF-split_body  2141 split_body plain "[200]"         "POST /ff1 $R FB"
ff FF-pipe        2151 pipe       plain "[200,200]"     "GET /ff1 $R $E0|GET /ff2 $R $E0"
ff FF-pipebody    2151 pipebody   plain "[200,200,200]" "POST /ff1 $R FB|POST /ff2 $R FB|GET /ff3 $R $E0"
ff FF-pipepart    2151 pipepart   plain "[200,200]"     "GET /ff1 $R $E0|POST /ff2 $R FB"
ff FF-pipepart2   2151 pipepart2  plain "[200,200,200]" "GET /ff1 $R $E0|POST /ff2 $R FB|GET /ff3 $R $E0"
ff FF-pipepart3   2151 pipepart3  plain "[200,200,200]" "GET /ff1 $R $E0|POST /ff2 $R FB|GET /ff3 $R $E0"
ff FF-pipe-route  2141 pipe       plain "[200,200]"     "GET /ff1 $R $E0|GET /ff2 $R $E0"
ff FF-chunkwrites 2141 chunkwrites plain "[200]"        "POST /ff1 $R FB"
ff FF-kachunk     2141 kachunk    plain "[200,200]"     "GET /ff1 $R $E0|POST /ff2 $R FB"
ff FF-tls-first   2143 first      tls12 "[200]"         "GET /ff1 $RS $E0"
ff FF-tls-kapost  2143 kapost     tls13 "[200,200]"     "GET /ff1 $RS $E0|POST /ff2 $RS FB"
ff FF-tls-chunked 2143 chunked    tls13 "[200]"         "POST /ff1 $RS FB"
ff FF-tls-split   2143 split_name tls13 "[200]"         "GET /ff1 $RS $E0"
ff FF-tls-pipe    2152 pipebody   tls13 "[200,200,200]" "POST /ff1 $RS FB|POST /ff2 $RS FB|GET /ff3 $RS $E0"
ff FF-tls-pipepart 2152 pipepart2 tls13 "[200,200,200]" "GET /ff1 $RS $E0|POST /ff2 $RS FB|GET /ff3 $RS $E0"
ff FF-pol-kapost  2142 kapost     plain "[200,200]"     "GET /ff1 $R $E0|POST /ff2 $R FB"
ff FF-pol-admin   2142 admin      plain "[403]"         ""
ff FF-off-first   2102 first      plain "[200]"         "GET /ff1 $U $E0"
ff FF-off-kapost  2102 kapost     plain "[200,200]"     "GET /ff1 $U $E0|POST /ff2 $U FB"
for v in "first GET" "kapost GET" "chunked POST" "opts OPTIONS"; do
  set -- $v
  case $1 in
    kapost) want="GET /ff1 /https/app.example 011 $E0|POST /ff2 /https/app.example 011 FB"; st="[200,200]" ;;
    chunked) want="POST /ff1 /https/app.example 011 FB"; st="[200]" ;;
    *) want="$2 /ff1 /https/app.example 011 $E0"; st="[200]" ;;
  esac
  ff "FF-https-$1" 2144 "$1:clean" tls13 "$st" "$want"
done
for m in plain tls13; do
  p=2143; [ $m = plain ] && p=2141
  r=$(client $p "sweep:ff:$EVS" $m)
  echo "    FF sweep/$m: $(echo "$r" | jq -c '{whole,whole_backend,offsets,status_differs_n,backend_differs_n,status_differs}')"
  chk "FF-sweep-$m" "offsets whose answer differs from the whole send's" 0 "$(field "$r" status_differs_n)"
  chk "FF-sweep-$m" "offsets whose backend record differs from the whole send's" 0 "$(field "$r" backend_differs_n)"
  chk "FF-sweep-$m" "the whole send at the backend" "$([ $m = plain ] && echo http || echo https) 10.10.10.1 app.example 1 1 1" \
    "$(echo "$r" | jq -r '.whole_backend[0] | "\(.xfp) \(.xff) \(.xfh) \(.n_xff) \(.n_xfp) \(.n_xfh)"')"
  q=2152; [ $m = plain ] && q=2151   # pipelined: the listeners without a host
  r=$(client $q "plsweep:ff:$EVS" $m)
  echo "    FF plsweep/$m: $(echo "$r" | jq -c '{whole,whole_backend,offsets,status_differs_n,backend_differs_n,status_differs}')"
  chk "FF-plsweep-$m" "offsets whose answers differ from the single write's" 0 "$(field "$r" status_differs_n)"
  chk "FF-plsweep-$m" "offsets whose backend records differ from the single write's" 0 "$(field "$r" backend_differs_n)"
  chk "FF-plsweep-$m" "the single write: both requests at the backend with the gateway's values" "1 1 1|1 1 1" \
    "$(echo "$r" | jq -r '[.whole_backend[] | "\(.n_xff) \(.n_xfp) \(.n_xfh)"] | join("|")')"
done
echo "--- FF: a replace turns forwarded_for off and on for the next request of an open connection"
ev_reset 8110
$hexec l3h1 python3 "$SDIR/client.py" $VIP 2146 ff:toggle plain > /tmp/l7sec-fftoggle.out 2>&1 &
tpid=$!
sleep 1.5
chk FF-toggle "replaced without forwarded_for" 200 "$(rule 2146 8110 120)"
chk FF-toggle "read back (not set)" null "$(lbsa 2146 forwarded_for)"
sleep 3
chk FF-toggle "replaced with forwarded_for" 200 "$(rule 2146 8110 120 "$FF")"
wait $tpid
r=$(tail -1 /tmp/l7sec-fftoggle.out); echo "    FF toggle: $r"
chk FF-toggle "client answers" "[200,200,200]" "$(field "$r" statuses)"
chk FF-toggle "one connection at the backend" 1 "$($hexec l3ep1 cat /tmp/l7sec-8110.events | jq -r .conn | sort -u | wc -l)"
chk FF-toggle "the backend's record: on, off, on" "GET /ff1 $R $E0|GET /ff2 $U $E0|GET /ff3 $R $E0" "$(ffv 8110)"
echo "--- FF: HTTP/2 (prior knowledge) to a forwarded_for rule; a request the gateway cannot parse"
h2ff() { $hexec l3h1 curl -s -o /dev/null -w '%{http_code}' -m 5 --http2-prior-knowledge -H 'Host: app.example' \
  -H 'X-Forwarded-For: 203.0.113.66' -H 'X-Forwarded-For: 198.51.100.7' -H 'X-Forwarded-Proto: https' \
  -H 'X-Forwarded-Host: evil.example' "http://$VIP:$1/ff1"; }
ev_reset 8114
chk FF-h2 "HTTP/2 answer" 200 "$(h2ff 2147)"; sleep 0.5
chk FF-h2 "the backend's record" "GET /ff1 $R $E0" "$(ffv 8114)"
ev_reset 8114
chk FF-h2-off "HTTP/2 answer, no forwarded_for" 200 "$(h2ff 2148)"; sleep 0.5
chk FF-h2-off "the backend's record (as the client wrote them)" "GET /ff1 $U $E0" "$(ffv 8114)"
ev_reset 8106
r=$(client 2149 nonhttp); sleep 0.5
echo "    FF nonhttp: $r"
chk FF-nonhttp "client answers" "[400]" "$(field "$r" statuses)"
chk FF-nonhttp "the connection is closed" true "$(field "$r" closed)"
chk FF-nonhttp "streams relayed to the backend" 0 "$(ev_count 8106 '"raw"')"

echo "  record: gateway=$($dexec llb1 /root/loxilb-io/loxilb/loxilb --version 2>&1 | tr '\n' ' ' | cut -c1-160)"
echo ""
if [ "$code" -eq 0 ]; then
  echo "SCENARIO-l7-security [OK] ($npass pass)"
else
  echo "SCENARIO-l7-security [FAILED] ($nfail fail, $npass pass)"
fi
exit $code
