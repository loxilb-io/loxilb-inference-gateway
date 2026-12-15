#!/bin/bash
# rmconfig.sh - remove the six containers (anonymous volumes included) and
# compare the host with the prerun snapshot.
source "$(dirname "$0")/lib.sh"
remove_containers
sleep 2
"$HOSTCHECK" postremoval "$EVID/host" | tee "$EVID/hostcheck-postremoval.txt"
