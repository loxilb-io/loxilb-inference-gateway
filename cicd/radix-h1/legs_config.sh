#!/bin/bash
# legs_config.sh - CONFIG: the contract of a rule's prefix affinity through
# the rule API (sourced by radix-h1's validation.sh after legs_s6.sh).
#
#   CONFIG-values   create, replace and GET agree: default on omission at
#                   create, kept on omission at replace, explicit 0 resets
#   CONFIG-null     null refused for each field, the rule unchanged
#   CONFIG-refuse   every combination outside the allowed set refused on
#                   create (nothing created) and on replace (the rule
#                   unchanged), with the operator's text
#   CONFIG-patch    PATCH: null refused; radix on an L4 rule refused; a
#                   fullproxy rule cannot be patched
#   CONFIG-readback a rule that never named the fields and the same rule set
#                   to off read back alike; against the golden GET and
#                   snapshot entry recorded from the gateway before the API
#                   had the fields (config-golden/), when present
#   CONFIG-restore  a radix rule survives snapshot and restore unchanged

CP=3041   # the rule whose declaration changes
CQ=3042   # refused creates: never created
CN=3044   # never named, then off
CL=3045   # an L4 rule for PATCH
IDP=6a0c8a54-0000-4000-8000-000000003041
IDN=6a0c8a54-0000-4000-8000-000000003044
GOLD=$SCN_DIR/config-golden

# gnorm: a GET or snapshot entry with run-dependent values removed (health
# and counters), keys sorted
gnorm() {
  python3 -c '
import json, re, sys
d = json.load(sys.stdin)
def clean(v):
    if isinstance(v, dict):
        return {k: clean(x) for k, x in sorted(v.items())
                if not re.search(r"(?i)state|since|lasterror|counter|stats|inactive_?(count|since)|fc_effective|epoch|inflight|queued", k)}
    if isinstance(v, list):
        return [clean(x) for x in v]
    return v
print(json.dumps(clean(d), sort_keys=True))' 2>/dev/null || echo '{"unparsed":true}'
}
pa_keys() { python3 -c '
import json, sys
s = json.load(sys.stdin).get("serviceArguments", {})
print(" ".join("%s=%s" % (k, s[k]) for k in sorted(s) if k.startswith("prefix_affinity")) or "-")' 2>/dev/null; }
snap_entry() { # snap_entry <port>: the rule's entry of GET /config/snapshot
  api_ok "GET-snapshot" 200 "$(api GET /config/snapshot)"
  api_body | python3 -c '
import json, sys
port = int(sys.argv[1]); d = json.load(sys.stdin)
def walk(v):
    if isinstance(v, dict):
        s = v.get("serviceArguments") or v.get("serv")
        if isinstance(s, dict) and s.get("port") == port:
            print(json.dumps(v, sort_keys=True)); sys.exit(0)
        for x in v.values(): walk(x)
    elif isinstance(v, list):
        for x in v: walk(x)
walk(d); print("{}")' "$1" 2>/dev/null
}

cfg_ok=1; cfg_fail=""
cfg() { # cfg <cond-result True|False> <text>: one check of a CONFIG leg
  [ "$1" = True ] || { cfg_ok=0; cfg_fail="${cfg_fail}; $2"; }
}
cfg_leg() { # cfg_leg <id> <detail>
  if [ "$cfg_ok" = 1 ]; then leg "$1" PASS "$2"; else leg "$1" FAIL "$2${cfg_fail}"; fi
  cfg_ok=1; cfg_fail=""
}
is() { [ "$1" = "$2" ] && echo True || echo False; }

# ---- CONFIG-values
c=$(rule_post $CP 0 "$AIGW$RADIX_ON, \"id\": \"$IDP\""); k1=$(rule_get $CP | pa_keys)
cfg "$(is "$c $k1" "200 prefix_affinity_mode=radix")" "create: $c $k1"
c=$(rule_post $CP 0 "$AIGW$RADIX_ON, \"id\": \"$IDP\", \"prefix_affinity_match_pct\": 40, \"prefix_affinity_balance_abs\": 5"); k2=$(rule_get $CP | pa_keys)
cfg "$(is "$c $k2" "200 prefix_affinity_balance_abs=5 prefix_affinity_match_pct=40 prefix_affinity_mode=radix")" "values: $c $k2"
# the same rule with the three fields omitted changes nothing: answered as any
# unchanged replace (409, the rule exists), the stored values kept
c=$(rule_post $CP 0 "$AIGW, \"id\": \"$IDP\""); k3=$(rule_get $CP | pa_keys)
cfg "$(is "$c $k3" "409 prefix_affinity_balance_abs=5 prefix_affinity_match_pct=40 prefix_affinity_mode=radix")" "omitted kept: $c $k3"
c=$(rule_post $CP 0 "$AIGW, \"id\": \"$IDP\", \"prefix_affinity_match_pct\": 0"); k4=$(rule_get $CP | pa_keys)
cfg "$(is "$c $k4" "200 prefix_affinity_balance_abs=5 prefix_affinity_mode=radix")" "0 resets: $c $k4"
cfg_leg CONFIG-values "create default ($k1); 40/5 ($k2); omitted kept ($k3); 0 resets the threshold ($k4)"

# ---- CONFIG-null
g0=$(rule_get $CP | gnorm)
for f in prefix_affinity_mode prefix_affinity_match_pct prefix_affinity_balance_abs; do
  c=$(rule_post $CP 0 "$AIGW, \"id\": \"$IDP\", \"$f\": null"); b=$(api_body); g=$(rule_get $CP | gnorm)
  cfg "$( [ "$c" = 400 ] && printf '%s' "$b" | grep -qF "$f must not be null" && [ "$g" = "$g0" ] && echo True || echo False)" "$f null: $c"
done
cfg_leg CONFIG-null "null refused (400, \"<field> must not be null\") for each field, the rule unchanged"

# ---- CONFIG-refuse: create (CQ: never created) and replace (CP: unchanged)
T1="prefix_affinity_mode radix requires fullproxy mode (mode=4)"
T2="prefix_affinity_mode radix is not supported with pd_disagg_mode"
T3="prefix_affinity_mode radix requires kvExactMode 0"
T4="prefix_affinity_mode radix requires a declared fc_mode of observe or enforce"
T5="prefix_affinity_mode radix requires sse_mode"
T6="prefix_affinity_mode radix cannot be combined with sel=3 (persistence)"
T7="prefix_affinity_mode radix cannot be combined with eppEndpoint"
T11="prefix_affinity_mode radix is not supported with mcp_protocol_version"
refuse() { # refuse <row> <port> <sel> <fragment> <text> [<mode>]
  local c b gb ga
  gb=$(rule_get "$2" | gnorm)
  c=$(RJ_MODE=${6:-4} rule_post "$2" "$3" "$4"); b=$(api_body)
  ga=$(rule_get "$2" | gnorm)
  cfg "$( [ "$c" = 400 ] && printf '%s' "$b" | grep -qF "$5" && [ "$ga" = "$gb" ] && echo True || echo False)" "row $1 :$2 got $c $(printf '%s' "$b" | tr -d '\n' | cut -c1-120)"
}
for p in $CQ $CP; do
  id=""; [ $p = $CP ] && id=", \"id\": \"$IDP\""
  refuse 1 $p 0 "$AIGW$RADIX_ON$id" "$T1" 1
  refuse 2 $p 0 "$AIGW$RADIX_ON$id, \"pd_disagg_mode\": true" "$T2"
  refuse 3 $p 0 "$AIGW$RADIX_ON$id, \"kvExactMode\": 3" "$T3"
  # an omitted fc_mode is refused on create only: a replace keeps the stored
  # fc_mode (the fc_ fields are kept when omitted) - pinned below on $CP
  [ $p = $CQ ] && refuse 4a $p 0 ", \"sse_mode\": true$RADIX_ON$id" "$T4"
  refuse 4b $p 0 ", \"sse_mode\": true, \"fc_mode\": \"inherit\"$RADIX_ON$id" "$T4"
  refuse 4c $p 0 ", \"sse_mode\": true, \"fc_mode\": \"off\"$RADIX_ON$id" "$T4"
  refuse 5 $p 0 ", \"fc_mode\": \"observe\"$RADIX_ON$id" "$T5"
  refuse 6 $p 3 "$AIGW$RADIX_ON$id" "$T6"
  refuse 7 $p 0 "$AIGW$RADIX_ON$id, \"eppEndpoint\": \"epp.example:9002\"" "$T7"
  refuse 11 $p 0 "$AIGW$RADIX_ON$id, \"mcp_protocol_version\": \"2026-07-28\"" "$T11"
done
# a replace that omits fc_mode on a rule that stores fc_mode observe keeps it:
# nothing changes, 409, and the stored values read back unchanged (radix on,
# sse_mode, fc_mode observe) - "omitted keeps" pinned for fc_mode beside the
# radix fields
gb=$(rule_get $CP | gnorm)
c=$(rule_post $CP 0 ", \"sse_mode\": true$RADIX_ON, \"id\": \"$IDP\""); b=$(api_body)
ga=$(rule_get $CP | gnorm)
kept=$(printf '%s' "$ga" | python3 -c '
import json, sys
s = json.load(sys.stdin).get("serviceArguments", {})
print("%s %s %s" % (s.get("prefix_affinity_mode"), s.get("sse_mode"), s.get("fc_mode")))' 2>/dev/null)
cfg "$( [ "$c" = 409 ] && [ "$ga" = "$gb" ] && [ "$kept" = "radix True observe" ] && echo True || echo False)" \
  "row 4a-keep :$CP a replace omitting fc_mode got $c, read back $kept (want 409, radix True observe, unchanged)"
# a replace that omits the mode keeps the stored radix and is judged as radix
refuse 5o $CP 0 ", \"fc_mode\": \"observe\", \"id\": \"$IDP\"" "$T5"
refuse 4o $CP 0 ", \"sse_mode\": true, \"fc_mode\": \"off\", \"id\": \"$IDP\"" "$T4"
cq=$(api GET "/config/loadbalancer/externalipaddress/$VIP/port/$CQ/protocol/tcp")
cfg "$( [ "$cq" != 200 ] && echo True || echo False)" "a refused create left :$CQ ($cq)"
cfg_leg CONFIG-refuse "rows 1-7 and 11 on create (nothing created) and replace (rule unchanged), and the omitted-mode replaces, each 400 with its text"

# ---- CONFIG-patch
lpost='{"serviceArguments":{"externalIP":"'$VIP'","port":'$CL',"protocol":"tcp","sel":0,"mode":1},"endpoints":'$EPS3'}'
api_ok "POST-:$CL" 200 "$(api POST /config/loadbalancer "$lpost")"
LPATH=/config/loadbalancer/externalipaddress/$VIP/port/$CL/protocol/tcp
for f in prefix_affinity_mode prefix_affinity_match_pct prefix_affinity_balance_abs; do
  c=$(api PATCH "$LPATH" "{\"serviceArguments\":{\"$f\":null}}"); b=$(api_body)
  cfg "$( [ "$c" = 400 ] && printf '%s' "$b" | grep -qF "$f must not be null" && echo True || echo False)" "PATCH $f null: $c"
done
c=$(api PATCH "$LPATH" '{"serviceArguments":{"prefix_affinity_mode":"radix"}}'); b=$(api_body)
cfg "$( [ "$c" = 400 ] && printf '%s' "$b" | grep -qF "$T1" && echo True || echo False)" "PATCH radix on L4: $c $(printf '%s' "$b" | cut -c1-100)"
c=$(api PATCH "/config/loadbalancer/externalipaddress/$VIP/port/$CP/protocol/tcp" '{"serviceArguments":{"prefix_affinity_match_pct":30}}'); b=$(api_body)
cfg "$( [ "$c" = 400 ] && printf '%s' "$b" | grep -qF "cannot patch a fullproxy" && echo True || echo False)" "PATCH fullproxy: $c"
api_ok "DELETE-:$CL" 200 "$(api DELETE "$LPATH")"   # the L4 rule: no host, path or model
cfg_leg CONFIG-patch "PATCH: null refused per field; radix on an L4 rule refused; a fullproxy rule not patchable"

# ---- CONFIG-readback
mkdir -p "$EVID/config"
c1=$(rule_post $CN 0 "$AIGW, \"id\": \"$IDN\""); gn=$(rule_get $CN | gnorm); sn=$(snap_entry $CN | gnorm)
rule_del $CN
c2=$(rule_post $CN 0 "$AIGW, \"id\": \"$IDN\", \"prefix_affinity_mode\": \"off\""); go=$(rule_get $CN | gnorm); so=$(snap_entry $CN | gnorm)
printf '%s\n' "$gn" > "$EVID/config/get-never.json"; printf '%s\n' "$sn" > "$EVID/config/snap-never.json"
printf '%s\n' "$go" > "$EVID/config/get-off.json"; printf '%s\n' "$so" > "$EVID/config/snap-off.json"
cfg "$(is "$c1 $c2" "200 200")" "posts $c1 $c2"
cfg "$(is "$gn" "$go")" "GET never != GET off"
cfg "$(is "$sn" "$so")" "snapshot never != snapshot off"
cfg "$(printf '%s%s' "$gn" "$sn" | grep -q prefix_affinity && echo False || echo True)" "prefix_affinity in a never-named read-back"
gold="no golden yet (recorded in evidence/config)"
if [ -f "$GOLD/get-never.json" ] && [ -f "$GOLD/snap-never.json" ]; then
  cfg "$(is "$gn" "$(cat "$GOLD/get-never.json")")" "GET differs from the golden"
  cfg "$(is "$sn" "$(cat "$GOLD/snap-never.json")")" "snapshot entry differs from the golden"
  gold="GET and snapshot entry equal the golden"
fi
cfg_leg CONFIG-readback "never named and off read back alike (GET, snapshot); $gold"
rule_del $CN

# ---- CONFIG-restore
c=$(rule_post $CP 0 "$AIGW$RADIX_ON, \"id\": \"$IDP\", \"prefix_affinity_match_pct\": 40, \"prefix_affinity_balance_abs\": 5")
gb=$(rule_get $CP | gnorm); kb=$(rule_get $CP | pa_keys)
api_ok "GET-snapshot" 200 "$(api GET /config/snapshot)"
docker exec "${P}llb1" cp /tmp/api.body /tmp/snap.json
rule_del $CP
cr=$(docker exec "${P}llb1" curl -s -m 30 -o /tmp/restore.body -w '%{http_code}' -X POST "$API/config/restore?mode=commit" \
  -H 'Content-Type: application/json' --data-binary @/tmp/snap.json)
sleep 8
ga=$(rule_get $CP | gnorm); ka=$(rule_get $CP | pa_keys)
cfg "$( [ "$c" = 200 ] && [ "$cr" = 200 ] && [ "$ga" = "$gb" ] && [ "$ka" = "prefix_affinity_balance_abs=5 prefix_affinity_match_pct=40 prefix_affinity_mode=radix" ] && echo True || echo False)" "replace $c, restore $cr, $kb -> $ka"
cfg_leg CONFIG-restore "a radix rule (40/5) deleted and restored from its snapshot reads back the same ($kb -> $ka)"
rule_del $CP
