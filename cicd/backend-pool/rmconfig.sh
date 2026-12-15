#!/bin/bash
# rmconfig.sh - remove the containers the run recorded (anonymous volumes
# included) and compare the host with the prerun snapshot. Not 0 if one of
# them is still there or the host check stops.
source "$(dirname "$0")/lib.sh"
remove_containers; left=$?
sleep 2
"$HOSTCHECK" postremoval "$EVID/host" | tee "$EVID/hostcheck-postremoval.txt"
[ "${PIPESTATUS[0]}" = 0 ] && [ $left = 0 ]
