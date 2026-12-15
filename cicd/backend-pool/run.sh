#!/bin/bash
# run.sh - config, validation and removal. What this run started is removed
# on every exit path; a container it did not start is never removed. The run
# ends 0 only if the validation and the removal both did: with the
# validation's status if that is not 0, else with the removal's.
D=$(cd "$(dirname "$0")" && pwd)
rc=1
finish() {
  # A name was taken: this run started nothing and removes nothing.
  [ "$cfg" = 4 ] && exit 1
  "$D/rmconfig.sh"; rm=$?
  [ "$rc" = 0 ] || exit "$rc"
  exit $rm
}
cfg=0
trap finish EXIT
"$D/config.sh"; cfg=$?
[ $cfg = 0 ] || exit 1
"$D/validation.sh"; rc=$?
