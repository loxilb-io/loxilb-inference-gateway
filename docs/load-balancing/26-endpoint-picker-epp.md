# Endpoint Picker (EPP) integration: operator notes

A fullproxy rule that names an `eppEndpoint` asks a Gateway API Inference
Extension Endpoint Picker (llm-d's `llm-d-inference-scheduler`, or any
ext_proc server) where each request should go, and serves it there. The
rule fields are in the REST reference (`eppEndpoint`, `eppFailureMode`,
`eppTimeoutMs`, `eppPlaintext`). This page records the behaviours an
operator meets in a cluster and the questions they raise.

## What `eppTimeoutMs` covers

The deadline starts when the request is submitted to the EPP client and
ends when the decision arrives. It covers:

- connecting to the EPP when no connection is up (a dial the network drops
  silently, a pod with no answer) — the request fails at `eppTimeoutMs`,
  not at the gRPC connect timeout;
- sending the request headers and body;
- the wait for the EPP's request-phase decision.

Once a request times out without a single frame from the EPP, the next one
does the same; after two consecutive silent timeouts the cached connection
is dropped and the following request dials afresh (dead-peer detection).
An EPP that refuses the connection outright (no pod behind the Service)
fails in milliseconds. A failed request is answered by `eppFailureMode`:
`FailClose` gives `503 epp_unavailable`, `FailOpen` lets the rule's own
selector decide.

## The endpoint subset hint

Every request carries the endpoints the rule would accept right now
(configured, not marked down, healthy by the prober and the breaker) as
the ext_proc metadata `envoy.lb.subset_hint` /
`x-gateway-destination-endpoint-subset`, the form the Inference Extension
defines. **The EPP honours it only when its scheduling profile contains
the `subset-filter` plugin.** The llm-d charts' profiles (`pd-config.yaml`,
`default-plugins.yaml`) do not include it; an EPP configured that way may
name a pod the rule does not have — a pod that is not Ready yet, or one
the controller has not added — and the gateway then skips that candidate.
The reference Inference Extension EPP registers the filter; the llm-d
router image (`llm-d-router-endpoint-picker:main`, October 2026) does not
(`plugin type 'subset-filter' is not registered`, and the pod crash-loops),
so with that image the rule's membership is enforced by the gateway alone.
Where the filter is available, add it to the profile before the scorers:

```yaml
plugins:
- type: subset-filter
# ... the existing plugins ...
schedulingProfiles:
- name: default
  plugins:
  - pluginRef: subset-filter
  # ... the existing pluginRefs ...
```

The gateway's own rule is the authority over where a request may go: a
candidate that is not an endpoint of the rule, is disabled, unhealthy, at
capacity, or refuses the connection is skipped for the EPP's next
candidate. When no candidate is usable the rule's failure mode decides:
`FailClose` answers `503 epp_no_endpoint`, `FailOpen` falls back to the
rule's own selector. With the llm-d `max-score-picker` the EPP names one
candidate, so under `FailClose` a single stale pod in the EPP's view is a
`503` for that request; `FailOpen`, or the subset filter above, avoids it.

## An EPP on a prefill/decode rule (EPP-primary P/D)

A rule may name an EPP **and** set `pd_disagg_mode: true`, provided
`eppFailureMode` is `FailOpen`. The two never act on the same request:

- **The EPP answers.** Its destination (a decode pod's routing sidecar in the
  llm-d layout, `ep_role: 0`) is served plainly, header mutations such as
  `x-prefiller-host-port` included. The EPP and the sidecar run the prefill
  leg; the gateway's own prefill/decode machine stays out of that request.
- **The EPP gives no decision** (unreachable, timeout, gRPC error, every
  candidate rejected). FailOpen hands the request to the rule's own ladder,
  which on a `pd_disagg_mode` rule is the prefill/decode ladder: a prefill
  endpoint (`ep_role: 1`) and a decode endpoint (`ep_role: 2`) are selected
  and the gateway runs both legs itself, exactly as on a rule without an EPP.

The endpoint list therefore carries three kinds of members for one decode
pod fleet: the engines the gateway drives directly (`ep_role: 1` prefill,
`ep_role: 2` decode, each with `nixl_port`) and the sidecar addresses the EPP
names (`ep_role: 0`). A candidate the EPP names must still be a member of the
rule, so the sidecar addresses have to be listed. `FailClose` is refused with
`pd_disagg_mode` because the ladder would then be unreachable and the P/D
members could never serve.

## Is the EPP up? Three read-only fields on the rule

`GET /netlox/v1/config/loadbalancer/all` (and the single-rule GET) report,
for every rule with an `eppEndpoint`, what the gateway currently sees of
that EPP:

| Field | Meaning |
|---|---|
| `eppState` | `up` — the gRPC connection to the EPP is ready and the EPP passed the last liveness check. `connecting` — dialing, idle, or connected and not yet checked. `down` — the connection cannot be made, or the last liveness check failed. |
| `eppStateSince` | RFC3339 time `eppState` last changed. |
| `eppLastError` | The last error on the connection to this EPP, from a request (connection refused, deadline, ...) or from a liveness check (it then begins with `probe:`). Cleared when `eppState` changes to `up`; an error recorded while it is `up` stays until the next such change. |

Every 5 seconds the gateway re-dials each cached EPP connection if it
dropped and, when it looks up, sends one standard gRPC health `Check`
(2 s deadline) to prove the peer still answers. An EPP that does not serve
the health service answers `UNIMPLEMENTED`, which counts as alive; a peer
that vanished without closing the connection (a force-deleted pod leaves the
socket looking open) fails the ping and shows `down` within one interval.
So an idle EPP that dies is reported within a few seconds, and a freshly
created rule goes `connecting` → `up`/`down` on its own. The connection is
dropped, and the probing stops, when the last rule naming that EPP address
is deleted or moved to another address. The fields are ignored on create and replace, so a GET body can be
re-POSTed unchanged. They describe the connection, not the EPP's own health
status: the gateway does not read the serving status in the answer, so an
EPP that answers the check with `NOT_SERVING` shows `up`, and that answer is
not put in `eppLastError`; the error of a request that then fails is.

## After the last rule of a VIP:port is deleted

The fullproxy listener stays open for about 2 s after the last rule of its
VIP:port is deleted, then the gateway stops listening there and a new
connection is refused. Within the 2 s a request is answered

`503 {"error":"no_route","detail":"no rule on this listener (kept open after its last rule was deleted)"}`

and a rule created on the address takes the listener over without a bind
gap, which is what happens inside an update that removes and installs a
rule. A rule created later opens the listener again. That can fail as for
any new rule: `400` when the gateway no longer holds the address, `412`
when another program took the port. A rule that a snapshot restore brings
back is kept in that case and tried again about every 10 s, and the restore
reports no error. `GET` lists such a rule as usual. To see that it is not
listening, look for `sock-init failed` with its address and port in
`/var/log/loxilbdp.log`, or check the port with `ss -tln`; on a TLS rule
`frontend_tls_effective.status` is `pending`. Requests and answers under
way at the delete still complete.

For tooling: `ss -tln` can show the port bound for about 2 s after the
delete, so check `GET /config/loadbalancer/all` for the rule. To keep the
address answering `503` without a backend, keep a rule with no endpoints
([doc 05](05-rest-api-reference.md)). SCTP listeners are not closed.

## Restarting the gateway on a node that carries other traffic

loxilb attaches its tc eBPF programs to every interface that is not
blacklisted. A restart reloads them, and the conntrack state of flows the
programs were tracking goes with it; a TCP flow seen mid-stream with no
state is treated as a protocol error. On a host-network deployment this
includes the node's own connections on that interface — an SSH session to
the node may drop when the gateway pod restarts. Plan restarts
accordingly, or keep interfaces the gateway does not serve on out of its
attachment set with `--blacklist`.
