#!/bin/bash
source ../common.sh
echo SCENARIO-httpproxy-tcplb
$hexec l3ep1 node ../common/tcp_server.js server1 &
track_helper
$hexec l3ep2 node ../common/tcp_server.js server2 &
track_helper
$hexec l3ep3 node ../common/tcp_server.js server3 &
track_helper
$hexec l3ep1 python3 ./bodylen_server.py 8082 &
track_helper

sleep 5
code=0
servIP=( "10.10.10.254" )
servArr=( "server1" "server2" "server3" )
ep=( "31.31.31.1" "32.32.32.1" "33.33.33.1" )
j=0
waitCount=0
while [ $j -le 2 ]
do
    res=$($hexec l3h1 curl --max-time 10 -s ${ep[j]}:8080)
    #echo $res
    if [[ $res == "${servArr[j]}" ]]
    then
        echo "$res UP"
        j=$(( $j + 1 ))
    else
        echo "Waiting for ${servArr[j]}(${ep[j]})"
        waitCount=$(( $waitCount + 1 ))
        if [[ $waitCount == 10 ]];
        then
            echo "All Servers are not UP"
            echo SCENARIO-httpproxy-tcplb [FAILED]
            stop_helpers
            exit 1
        fi
    fi
    sleep 1
done

for k in {0..0}
do
echo "Testing Service IP: ${servIP[k]}"
lcode=0

# Count responses from each backend to verify load distribution
declare -A backend_count
backend_count["server1"]=0
backend_count["server2"]=0
backend_count["server3"]=0
total_requests=12

for i in $(seq 1 $total_requests)
do
    res=$($hexec l3h1 curl --max-time 10 -s http://${servIP[k]}:2020)
    echo $res
    
    if [[ $res == "server1" ]] || [[ $res == "server2" ]] || [[ $res == "server3" ]]; then
        backend_count[$res]=$((backend_count[$res] + 1))
    else
        echo "Unexpected response: $res"
        lcode=1
    fi
    sleep 1
done

# Verify all backends received at least one request
echo "Load distribution: server1=${backend_count["server1"]}, server2=${backend_count["server2"]}, server3=${backend_count["server3"]}"
if [[ ${backend_count["server1"]} -eq 0 ]] || [[ ${backend_count["server2"]} -eq 0 ]] || [[ ${backend_count["server3"]} -eq 0 ]]; then
    echo "Load balancing failed: not all backends received requests"
    lcode=1
fi
if [[ $lcode == 0 ]]
then
    echo SCENARIO-httpproxy-tcplb with ${servIP[k]} [OK]
else
    echo SCENARIO-httpproxy-tcplb with ${servIP[k]} [FAILED]
    code=1
fi
done

# A rule that does not route by model passes a JSON or form body to the backend
# unread, whatever its size or framing; the backend answers the byte count.
echo SCENARIO-httpproxy-bodypass
bdir=$(mktemp -d)
for n in 1048576 131072; do   # a JSON array of exactly n bytes, no "model"
    python3 -c 'import sys; k=(int(sys.argv[1])-4)//2; sys.stdout.write("["+"0,"*k+"10]")' $n > $bdir/$n
done
printf '{"model":' > $bdir/bad   # malformed JSON, 9 bytes
python3 -c 'import sys; sys.stdout.write("a="+"x"*1048574)' > $bdir/form   # form body, 1,048,576 bytes
bodypass() { # name file bytes content-type curl-args...
    local name=$1 f=$2 want=$3 ctype=$4 res; shift 4
    res=$($hexec l3h1 curl --max-time 10 -s -w ' %{http_code}' -H "Content-Type: $ctype" \
          "$@" --data-binary @$f http://${servIP[0]}:2022/)
    if [[ $res == "$want 200" ]]; then
        echo SCENARIO-httpproxy-bodypass $name [OK]
    else
        echo SCENARIO-httpproxy-bodypass $name [FAILED] want \"$want 200\" got \"${res:0:120}\"
        code=1
    fi
}
J=application/json
bodypass a $bdir/1048576 1048576 $J -H 'Expect:'
for i in $(seq 1 10); do
    bodypass b$i $bdir/131072 131072 $J -H 'Expect:' -H 'Transfer-Encoding: chunked'
done
bodypass c $bdir/bad 9 $J -H 'Expect:'
bodypass d $bdir/1048576 1048576 $J -H 'Expect: 100-continue'
bodypass e $bdir/form 1048576 application/x-www-form-urlencoded -H 'Expect:'
rm -rf $bdir

stop_helpers
exit $code
