#!/bin/bash
source ../common.sh
echo SCENARIO-l7-security-cleanup

# The backends run in the host's network namespace, as root: stopped by the
# pids config.sh recorded, and their files removed under sudo.
stop_helpers
sudo rm -f /tmp/l7sec-8110.events /tmp/l7sec-8106.events /tmp/l7sec-8113.events /tmp/l7sec-8114.events /tmp/l7sec-8110.log /tmp/l7sec-8106.log /tmp/l7sec-8113.log /tmp/l7sec-8114.log /tmp/l7sec-8120.log /tmp/l7sec-fftoggle.out
rm -f jwt.key .l7tok

disconnect_docker_hosts l3h1 llb1
disconnect_docker_hosts l3ep1 llb1

delete_docker_host llb1
delete_docker_host l3h1
delete_docker_host l3ep1

rm -rf cert

echo SCENARIO-l7-security-cleanup [OK]
