# l7-security — HTTP/1.1 framing and per-request L7 policy on plain rules

The security rows of the HTTP/1.1 relay on plain rules (mode 4, no AI-gateway
or MCP processing):

- a request the gateway cannot frame (an ambiguous or duplicate length, an
  obs-fold, a bad chunk size) gets the gateway's 400 and the connection
  closes, on every rule kind, before any of it reaches a backend;
- on a listener with an L7 policy, the policy decides every request of a kept
  connection, not only the first;
- after a refusal while an earlier answer is owed, nothing more is read from
  that client: on a rule with `half_close_mode: hold` the connection is held
  until the owed answer is out and then closed, elsewhere it is closed at once
  (the owed answer may be cut);
- with trusted ranges on the policy, the `X-Forwarded-For` chain of a client
  outside them is replaced by its own address, and extended only for a client
  inside them.

Every row is a pass/fail assertion. The oracle for "nothing reached the
backend" is the backend's own record of every request it read.

## Topology

```
l3h1 (10.10.10.1) ---- llb1 (VIP 10.10.10.254) ---- l3ep1 (31.31.31.1)

l3ep1:8110  backend.py full      HTTP/1.1; GET /stream answers 6 chunked parts
                                 0.5 s apart; closes a connection idle for 5 s
l3ep1:8106  backend.py rawclose  reads the first bytes of a stream and closes

:2101  policy, plain    -> 8110       :2131  policy, plain    -> 8110  (idle 20 s)
:2102  no policy, plain -> 8110       :2133  policy, HTTPS    -> 8110  (idle 20 s)
:2103  policy, HTTPS    -> 8110       :2135  policy, hold     -> 8110  (idle 20 s)
:2104  policy, plain    -> 8106       :2137  no policy, plain -> 8110  (idle 20 s)
:2105  no policy, plain -> 8106       :2031  policy, trusts 192.0.2.0/24  -> 8110
                                      :2035  policy, trusts 10.10.10.0/24 -> 8110
```

Every policy REJECTs `/admin` with 403 and FORWARDs the rest. The HTTPS
listeners use a self-signed certificate made by `config.sh`. The backends run
in `l3ep1`'s network namespace on the runner; `rmconfig.sh` stops them by pid
and removes their files (`/tmp/l7sec-*`).

## Rows

| Row | Drive | What must hold |
|---|---|---|
| RULE | create the rules and policies | every call 200 |
| SM | duplicate Content-Length, obs-fold, bad chunk size, TE.CL with a hidden `POST /admin`, CL.TE with a hidden `GET /admin`, Content-Length and Transfer-Encoding on `POST /admin`; each on a policy rule, a no-policy rule, and a policy rule over HTTPS with TLS 1.2 and TLS 1.3 | the client gets `[400]`, the connection is closed, no request at the backend |
| KA | `GET /allowed`, its answer, then `GET /admin` on the same connection; policy rule over HTTP, TLS 1.2, TLS 1.3 | `[200,403]`; the backend saw only `GET /allowed` |
| NH | bytes that are not HTTP from the first one | with a policy: closed, nothing relayed; without one: relayed (raw) |
| SC | `GET /stream`, then an unframeable request 0.8 s later; policy rule without hold | `[200]` (the stream's head), at most 5 parts, no terminator, closed; the backend saw only `GET /stream` |
| RW | `GET /stream`; 0.8 s later a refused request (an unframeable one, or `GET /admin` as request 2) and a valid `GET /window`, in the same write, a second write at once, or 300 ms later; on a policy rule (plain and TLS 1.3), a policy rule with `half_close_mode: hold`, and a no-policy rule (unframeable only) | `GET /window` never at the backend; closed; without hold within 1 s of the refusal; with hold the stream finishes (6 parts and the terminator) and the connection closes within 5 s |
| RU | a refusal latched as in RW, then 20 new `Connection: close` requests on the same rule, twice | all 20 answered 200 and all 20 at the backend |
| XF | two requests on one connection, each with `X-Forwarded-For: 203.0.113.66` | client outside the trusted ranges: the backend sees `10.10.10.1` on both; client inside: `203.0.113.66, 10.10.10.1` on both |

## Run

```
./config.sh
./validation.sh
./rmconfig.sh
```

Needs `jq`, `curl`, `python3` and `openssl` on the runner. CI: job
`l7-security` of `.github/workflows/ai-gateway-sanity.yml`.

## Gaps

- HTTP/2: `/admin` and `/allowed` as streams on one connection (h2 over TLS
  and h2c, with and without a policy) are not covered here. They need an
  HTTP/2 backend, which this scenario does not start.
- Not covered here either: valid chunked and `Expect: 100-continue` uploads,
  uploads above 1 MB as request 2 on a policy listener, and a WebSocket on a
  policy listener (the rows that should stay unchanged by the framing check).
- The RW rows use a backend that closes an idle connection after 5 s only; a
  backend that never closes is not run here.
