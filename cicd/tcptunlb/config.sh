#!/bin/bash
source ../common.sh

echo "#########################################"
echo "Spawning all hosts"
echo "#########################################"

spawn_docker_host --dock-type loxilb --dock-name llb1
spawn_docker_host --dock-type loxilb --dock-name llb2
spawn_docker_host --dock-type host --dock-name h1
spawn_docker_host --dock-type host --dock-name h2
spawn_docker_host --dock-type host --dock-name l3e1
spawn_docker_host --dock-type host --dock-name l3e2
spawn_docker_host --dock-type host --dock-name l3e3

echo "#########################################"
echo "Connecting and configuring  hosts"
echo "#########################################"

config_t0=$(date +%s)


connect_docker_hosts h1 llb1
connect_docker_hosts h2 llb1
connect_docker_hosts llb1 llb2

config_docker_host --host1 h1 --host2 llb1 --ptype phy --addr 32.32.32.1/24 --gw 32.32.32.254
config_docker_host --host1 llb1 --host2 h1 --ptype phy --addr 32.32.32.254/24
config_docker_host --host1 h2 --host2 llb1 --ptype phy --addr 31.31.31.1/24 --gw 31.31.31.254
config_docker_host --host1 llb1 --host2 h2 --ptype phy --addr 31.31.31.254/24
config_docker_host --host1 llb1 --host2 llb2 --ptype phy --addr 10.10.10.59/24
config_docker_host --host1 llb2 --host2 llb1 --ptype phy --addr 10.10.10.56/24

## VxLAN tunnel between llb1 and llb2
create_docker_host_vxlan --host1 llb1 --host2 llb2 --id 50 --uif phy --lip 10.10.10.59
create_docker_host_vxlan --host1 llb1 --host2 llb2 --id 50 --ep 10.10.10.56
config_docker_host --host1 llb1 --host2 llb2 --ptype vxlan --id 50 --addr 50.50.50.1/24 --gw 50.50.50.2

create_docker_host_vxlan --host1 llb2 --host2 llb1 --id 50 --uif phy --lip 10.10.10.56
create_docker_host_vxlan --host1 llb2 --host2 llb1 --id 50 --ep 10.10.10.59
config_docker_host --host1 llb2 --host2 llb1 --ptype vxlan --id 50 --addr 50.50.50.2/24 --gw 50.50.50.1

#Endpoint Config
connect_docker_hosts l3e1 llb2
connect_docker_hosts l3e2 llb2
connect_docker_hosts l3e3 llb2

config_docker_host --host1 l3e1 --host2 llb2 --ptype phy --addr 25.25.25.1/24 --gw 25.25.25.254
config_docker_host --host1 llb2 --host2 l3e1 --ptype phy --addr 25.25.25.254/24
config_docker_host --host1 l3e2 --host2 llb2 --ptype phy --addr 26.26.26.1/24 --gw 26.26.26.254
config_docker_host --host1 llb2 --host2 l3e2 --ptype phy --addr 26.26.26.254/24
config_docker_host --host1 l3e3 --host2 llb2 --ptype phy --addr 27.27.27.1/24 --gw 27.27.27.254
config_docker_host --host1 llb2 --host2 l3e3 --ptype phy --addr 27.27.27.254/24

$dexec llb1 ip route add 25.25.25.0/24 via 10.10.10.56 dev ellb1llb2
$dexec llb1 ip route add 26.26.26.0/24 via 10.10.10.56 dev ellb1llb2
$dexec llb1 ip route add 27.27.27.0/24 via 10.10.10.56 dev ellb1llb2
$dexec llb1 ip route add 88.88.88.88/32 via 50.50.50.2 dev ellb1llb2

$dexec llb2 ip route add 31.31.31.0/24 via 10.10.10.59 dev ellb2llb1
$dexec llb2 ip route add 32.32.32.0/24 via 10.10.10.59 dev ellb2llb1

# Disable NIC offload on every veth/vxlan in the datapath. In this
# container-veth testbed the kernel defers inner checksums (CHECKSUM_PARTIAL)
# for GSO/tx-checksum offload; VxLAN encapsulation over a veth then puts a
# corrupt checksum on the wire, so the encapsulated 3-way-handshake ACK is
# silently dropped and the flow wedges in sync-ack. This is intermittent on
# slow hosted CI runners (not on faster bare-metal testbeds) and is why a
# single backend could never complete the VIP/tunnel handshake. Forcing
# software checksums avoids it and matches every other datapath scenario
# (nat66sctp, k3s-calico-dual-stack, ...).
for hostiface in "llb1 ellb1h1" "llb1 ellb1h2" "llb1 ellb1llb2" "llb1 vxlan50" \
                 "llb2 ellb2llb1" "llb2 vxlan50" \
                 "llb2 ellb2l3e1" "llb2 ellb2l3e2" "llb2 ellb2l3e3" \
                 "h1 eh1llb1" "h2 eh2llb1" \
                 "l3e1 el3e1llb2" "l3e2 el3e2llb2" "l3e3 el3e3llb2"
do
    set -- $hostiface
    $hexec $1 ethtool --offload $2 rx off tx off >/dev/null 2>&1
    $hexec $1 ethtool -K $2 gso off tso off >/dev/null 2>&1
done

# loxilb answers this request only after its datapath queue has run what was
# queued before it, and that queue also loads the eBPF program onto each
# interface added above, seconds per interface on hosted runners. Behind those
# loads the request can outlast loxicmd's 10 s. Wait until the connected
# routes, queued after the loads, are in the datapath.
wait_loxilb_dp_routes llb2 "$config_t0"

##Create LB rule
$dexec llb2 loxicmd create lb 88.88.88.88 --tcp=2020:8080 --endpoints=25.25.25.1:1,26.26.26.1:1,27.27.27.1:1
