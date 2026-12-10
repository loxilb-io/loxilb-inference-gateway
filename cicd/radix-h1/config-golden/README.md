# config-golden

What `GET /config/loadbalancer/...` and the rule's entry of
`GET /config/snapshot` return for a rule that never names
`prefix_affinity_*` (port 3044, fixed id), recorded from the gateway as it
was before the rule API carried those fields (Gateway main with the native
pin of the change), normalized by `gnorm` in `legs_config.sh` (run-dependent
health, counters and flow-control state removed; keys sorted).

`CONFIG-readback` compares the same rule, and the same rule set to
`prefix_affinity_mode: off`, against these files: a gateway with the fields
must read such a rule back exactly as before. Record them again only when a
change outside prefix affinity moves the read-back on purpose.
