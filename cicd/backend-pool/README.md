# backend-pool

The shared backend connection pool of HTTP/1.1 full-proxy rules: an idle
backend connection is parked when its answer is complete and taken by the
next request to the same endpoint, on the same relay worker. The pool is
on by default; `LLB_BACKEND_POOL=0` turns it off
(`LLB_BACKEND_POOL_IDLE_MS`, default 1000; `LLB_BACKEND_POOL_MAX_IDLE`,
default 64 per endpoint and worker).

Topology: a client, the gateway and four mock backends, each in a container
without a network of its own, wired with veth pairs (as `cicd/radix-h1`,
whose host check it uses). The mocks number the connections they accept and
write the number into every receipt, so a leg counts backend connections;
every accepted connection is also listed with its peer's address.

| Leg | Asserts |
|---|---|
| ENV | the switch is in the gateway process's environment |
| IDLE-SET | with `LLB_BACKEND_POOL_IDLE_MS=5000` the start-up line states 5000 ms |
| WORKERS-SET | with `LLB_PROXY_WORKERS=1` the start-up line states 1 relay worker |
| REUSE-SERIAL | 200 one-request clients in turn, 50 ms apart, idle time 5 s, one relay worker: exactly 1 backend connection (one endpoint) |
| REUSE-B2B | the same clients with no time between them: an INFO line with the count of backend connections; fails only on a missing answer or 200 connections |
| REUSE-CONC | 200 one-request clients, 8 at once: fewer backend connections than requests |
| MODEL | one kept client connection changing model at each of 40 requests: one backend connection per model's endpoint |
| TLS | REUSE-SERIAL (50 clients) with TLS on both sides |
| ROUTE-PATH, ROUTE-HOST | one kept client connection whose 20 requests alternate between two rules of its listener, by path and by host: one backend connection per rule |
| ROUTE-NONE | a request no rule takes, after a served one: 503 and the connection ends; the served request's backend connection is parked and serves the next client of its rule |
| ROUTE-OWED | a request for another rule sent while an answer is owed waits: the owed answer comes, then its own, from its own rule's backend |
| EMPTY-OPEN, EMPTY-DOWN, EMPTY-REMOVE | a parked connection ends before its idle time when its endpoint's circuit breaker opens, when the endpoint is marked down, and when it is replaced in place |
| ABORT-BODY, ABORT-ANSWER | the backend connection of a request its client abandoned carries no later request |
| CLOSE | an answer with `Connection: close` ends its backend connection |
| STALE | a parked connection the backend closed is not used |
| CUT, CUT-GET, CUT-TLS | a backend that closes under a request, on a new connection and on one from the pool: the client gets 502 on every rule and the request is not sent again, a GET included |
| CUT-RST | a backend that resets a new connection after it read the request: the client gets 502 and the request is not sent again |
| NOT-HTTP-CUT | a client whose first bytes are no HTTP request, whose backend closes with nothing written: the client is sent no HTTP answer |
| IDLE-CUT | a backend that closes a connection from the pool after its request was answered, while the client keeps its own connection idle: the client is sent no status line |
| SESSION | the backend connection of the request that bound a session carries no later request |
| LEARN | two rules alike but for their port, a session header over two endpoints, sel 0 (round robin without the header, a hash of an unbound session id): when the first answer names the session (`X-Session-Id`), the next request with that id, on a connection of its own, reaches the backend that named it, 8 of 8; on the other rule, the answers naming none, the same ids in the same order land on the first request's backend fewer than 8 of 8 |
| PPV2, SOCKMAP, SOCKMAP-REQ | rules that are never pooled: one backend connection per request. SOCKMAP is a rule accelerated in the response direction, SOCKMAP-REQ a rule with no host accelerated in the request direction |
| RADIX-POOL | a rule with radix prefix routing over two endpoints, round robin: ten clients in turn with the next turn of a conversation are answered by the endpoint that answered its first turn (the prefix names it), and the eleven requests ride one backend connection; after the rule's pool is created again with the other endpoint alone, no request rides the parked connection |
| IDLE | a parked connection is closed after the idle time |
| NOT-HTTP | a client whose first bytes are no HTTP request gets a backend connection of its own, with one parked |
| REPLACE | a rule's endpoint replaced 41 times under 400 clients (a rule that selects by consistent hash, whose endpoints the gateway refreshes in place): every request answered once with its own id, both endpoints answering during the replaces, and the last ones by the endpoint the rule ends on (ep2), with a connection to ep1 still parked |
| HALF-OPEN | a rule with the circuit breaker on: after the breaker opened, its first request is a probe on a new connection and the breaker closes. A parked connection of an endpoint whose breaker is not closed is ended at the sweep's next pass (the sweep runs every 100 ms) (EMPTY-OPEN), so this row does not show by behaviour that a probe takes no parked connection: the unit row of the take holds that |
| LOG | no parked connection was freed off its worker and no stale entry was dropped, in the three arms that park and take (on, id5, cb) |
| DEFAULT | with no `LLB_BACKEND_POOL` in the environment the start-up line says the pool is on, and 50 clients in turn ride at most 3 backend connections (50 with the pool off; more than one when a client's close is read late) |
| OFF | with `LLB_BACKEND_POOL=0`: one backend connection per request |
| METRIC-REUSE | `loxilb_proxy_backend_pool_reuse_total` rises by exactly the requests of REUSE-SERIAL that were sent on a connection taken from the pool (199: 200 requests, one backend connection); 0 with the switch off |
| METRIC-IDLE | `loxilb_proxy_backend_pool_idle_connections`: 0 in a gateway that has served nothing, exactly 1 while one connection is parked (idle time 60 s), exactly 0 after the backend closed it; 0 with the switch off |
| METRIC-UNANSWERED | `loxilb_proxy_backend_pool_unanswered_total` rises by exactly 1 over each of CUT, CUT-GET and CUT-TLS (the 502 of CUT-TLS on a connection that was not taken from the pool is not counted) and by 0 over IDLE-CUT; 0 with the switch off |
| REFUSED-NOROUTE, REFUSED-TLS | a request no rule takes (503), after a served one on the connection, and the bytes the client sends after it: none of them is in any stream a backend received; the served request of every client is in one. REFUSED-TLS is the same on a TLS listener |
| REFUSED-MODEL | the same for a request that names a model no rule takes (503) |
| REFUSED-UNFRAMED | the same for a request with `Content-Length` and chunked (400) |
| REFUSED-MULTI | the counterpart: two requests in one write on a routed listener, and one behind them, are not refused: each is answered, in order |
| REFUSED-FWD-PARSE, REFUSED-FWD-HEADS | on a rule with `forwarded_for`: bytes that are no HTTP (400), and 65 request heads in one read (closed with nothing written), with the bytes sent after them: none is in any stream a backend received |
| GATES-API, GATES-API-COUNT | a listener with a plain rule and an AI-gateway rule, in both orders, rules made by the API: a request to either rule, first on its connection or after one to the other rule, is answered and accounted as on a listener that holds only its rule |
| GATES-SSE-API | on those listeners, a request whose answer is a stream (`text/event-stream`): while it runs the gateway has a stream open under the AI-gateway rule's model (`loxilb_ai_active_streams`) and none for a stream the plain rule relays, in both orders of the rules, first on its connection and after a request or a stream of the other rule |
| GATES-SSE-KEY | the same from the saved rule file, with a key: the tokens the backend reports at the end of a stream are counted for the key's tenant under the AI-gateway rule's model (`loxilb_ai_tokens_consumed_total`), also behind a request or a stream of the plain rule on the connection; for a stream of the plain rule nothing is counted |
| GATES-KEY-AI, GATES-KEY-PLAIN, GATES-KEY-COUNT | the same listeners started from a saved rule file in which only the AI-gateway rule asks for a key: no key or a bad key gets 401 at the AI-gateway rule and no backend sees the request, a valid key is served and not relayed, a tenant over its rate gets 429; the plain rule serves all of them and relays the header |
| GATES-OWED | on those listeners, a request to the other rule written while an answer is owed (the answer waits 1.5 s): the owed answer arrives whole, with the backend's `X-Api-Key` kept by the plain rule and removed by the AI-gateway rule, and is counted as a request of its own rule; what the second request gets is printed, not judged |
| GATES-API-OWED, GATES-OWED-MODEL | the same for two requests that name different models, or the first none, the second to another rule or to the same one, whole and in two writes, on listeners made by the API and on those from the saved rule file: the owed answer arrives whole |
| GATES-API-UNSENT | on a listener whose one AI-gateway rule has no host and no model, two requests in one read behind an answered one: both are served, also when the last names another model or is a GET; when it has a second `Host` the one before it is served and it gets a 400, and no backend sees it; behind an answer that is owed both wait for it and are served |
| GATES-KEY-SERVED | counted: 200 requests an order and position to the AI-gateway rule with no key; none at a backend |
| GATES-2M-API and GATES-2M-API-COUNT | a listener with two AI-gateway rules of one host and path that differ in their model, no credential: a request goes to the rule its model names and is counted under that model, first and after a request to the other rule; `X-Model` routes before the body's model; a model neither rule names gets 503 |
| GATES-2M-KEY, GATES-2M-KEY-SERVED | the same two rules started from a saved rule file in which only one asks for a key, in both orders: a request to that rule needs the key, a request to the other does not; when `X-Model` and the body name different rules the one that asks for a key decides (401 without a valid key, 400 with one); counted: requests with no key, none at either backend |
| GATES-2W-API, GATES-2W-API-COUNT, GATES-2W-KEY | the requests of the GATES legs with head and body in two writes 50 ms apart, first on the connection and behind another request, on the same listeners and on three whose AI-gateway rule names no model: answered as in one write; a request to the plain rule is not counted as an AI request without a credential |
| GATES-KEY-TENANT | a request with no key to a rule that asks for none, behind one served for a tenant on the same connection: counted under no tenant |
| GATES-LLMD-API, GATES-LLMD-KEY | a listener with a plain rule and an AI-gateway rule that has `fc_llmd_headers` on, in both orders; the tenant is a network-identity binding's (rules made by the API) or the key's (the saved rule file): the AI-gateway rule's backend gets the class and the tenant in the two llm-d headers; behind such a request on the same connection the plain rule's backend gets the client's `x-llm-d-inference-objective` as sent and no `x-llm-d-inference-fairness-id`, in one write and in two |
| GATES-LIMIT | two rules of one listener with idle timeouts of 60 s and 3 s: an idle connection ends by the timeout of the rule its last request went to |
| GATES-DEADLINE | a request head begun behind a completed request and never ended: closed at the header deadline |
| KEYED-401, KEYED-401-F, KEYED-429, KEYED-429-F | REFUSED legs for a request refused by its key and by its tenant's rate, after a served request and as the first bytes, the next request in the same write or 0, 0.2 or 1 ms later |
| GATES-H2-API and GATES-H2-API-COUNT | GATES-API on HTTP/2: a stream to a plain rule or to an AI-gateway rule of one listener, in both orders, is answered and accounted by its own rule |
| GATES-H2-KEY-AI and GATES-H2-KEY-PLAIN | the same on listeners started from a saved configuration in which only the AI-gateway rule asks for a key: 401 without a valid key and nothing at a backend, a valid key served and not relayed, a tenant over its rate gets 429; the plain rule serves all of them and relays the header; a stream to no rule needs a key |
| GATES-H2-KEY-DECLARED | two rules that are no AI-gateway rules on a listener from a saved configuration, one with `api_key_auth` `disabled` and one without the field, in both orders: `X-Api-Key` is not relayed to the first one's backend and is to the other's |
| GATES-H2-2M | two AI-gateway rules of one host and path that differ in their model, one of which asks for a key, in both orders; also with `X-Model` and the body naming different rules |
| GATES-H2-JWT | a rule that asks for a key and one that asks for a bearer token, in both orders: each takes its own credential and refuses the other's |
| GATES-H2-TLS | the key rows on a TLS listener that negotiates HTTP/2 |
| GATES-H2-LIMIT | rules with idle timeouts of 60 s and 3 s: a connection keeps the longest of the rules its streams reached, so it closes at 3 s when only that rule was used, and an answer that takes 6 s is not cut by the other rule's 3 s |
| GATES-H2-SLOTS | one client connection reaches more backend connections than it holds at once (32): a request after each of 39 replacements of a rule, and two rounds over two rules of 20 endpoints: every one served, none reset, and an answer that had begun before them arrives whole after them |
| GATES-H2-WEIGHTS | a weighted rule of two endpoints at 90 and 10: 300 streams on one connection and 50 on each of six are shared 270 to 30, within one |
| GATES-H2-SERVED | counted: requests with no key, each on a connection of its own, to the rule that asks for one (none at a backend) and to the one that does not (all served) |
| GATES-BODY, GATES-BODY-SHARED | HTTP/1.1, a plain rule beside a rule that names a model: malformed JSON, a repeated `model` and 1 MiB with no model reach the plain rule's backend byte for byte; where both rules share host and path they are refused, as only the body says which rule is meant |
| GATES-CTYPE-API-H1, -H2, with -COUNT and -RATE | a JSON body sent as `text/plain`, as a form or with no type, to a listener whose AI-gateway rule names a model: the rule that serves the request also counts it and holds it to the limit of requests with no credential |
| GATES-CTYPE-KEY-H1, -H2, GATES-CTYPE-JWT-H1, -H2 | the same bodies where one rule asks for a key, and where one asks for a key and the other for a token: checked by the rule that serves them |
| GATES-API-INFLIGHT, GATES-KEY-INFLIGHT, GATES-KEYED-INFLIGHT | at every read of a counter row, at the end of each start of the gateway and after the KEYED legs, each 12 s after the last request: `loxilb_ai_admission_inflight` is 0 for every pool of the listeners and `loxilb_ai_admission_anomalies_total{kind="underflow"}` is 0 |
| HOLD-SERVED, HOLD-SOON | a request the client sends before the answer to the one before it has arrived waits for that answer and is then served by its own rule: the same rule, another path, another model, over HTTPS, behind a 4 MB answer to a slow reader, and three requests in one write to three rules; its answer begins within 200 ms of the end of the one before |
| HOLD-REFUSED | such a request that is refused (a bad key, no capacity, no rule for its model, two `Host` lines, a model its key may not use) gets its refusal after the owed answer, and no backend sees it |
| HOLD-UNFINISHED | such a request whose body has not all arrived, on a rule that asks for a key: the request before it is answered, and no backend sees any of it before its key is checked and, for a JSON body, before that body is whole; with a valid key, a bad one and none, the body completed later, or never |
| HOLD-CAPACITY | a rule that serves one request at a time: while such a request waits or is queued the answer owed before it is not lost, and the unit it holds goes to no other connection before it is out |
| HOLD-HEADERS, HOLD-TERMS, HOLD-TOKENS | the headers the gateway writes or removes, the credential and the tokens counted are the waiting request's own |
| HOLD-STREAM, HOLD-LEAVE | such a request does not cut a streamed answer; when the client leaves meanwhile (close, reset, close over HTTPS) the backend's connection ends within 2 s |
| HOLD-CHANGE | its rule is deleted while it waits: 503 after the owed answer; the backend closes its connection after the owed answer: the waiting request is served by its own rule; the backend says `Connection: close` in the owed answer, and ends its connection at once, later, or after a 4 MB answer: the client gets that answer whole, the connection closes, and no backend sees the waiting request |
| HOLD-BODY | three requests, the second and the third in one write while the first's answer is owed; the third's body goes on past the first piece of what was kept: it arrives whole at its own rule's backend and is answered, with a length and chunked, over a new backend connection, over one that takes 20 ms to connect, and after a wait in the admission queue |
| HOLD-HALFCLOSE | with `half_close_mode` `hold`, a client that shuts its write side behind such a request gets both answers |

Every leg also asserts that each answer carries its own request id.

The METRIC legs read the gateway's `/metrics`. The gateway copies its counts
there every 10 s, so a read waits up to 30 s for the value it expects; a
count is judged as its difference from a read taken after 30 s with no
request, and a difference of 0 is read 30 s after the last request. They add
about four minutes to a run.

The pool's table is per relay worker, and the listener does not alternate
the workers between clients. REUSE-SERIAL, TLS, the ROUTE legs, CUT, CUT-GET,
CUT-TLS, CUT-RST and NOT-HTTP-CUT count connections, so they run in an arm with one relay worker:
which worker gets a client is not their subject. NOT-HTTP, REPLACE and
HALF-OPEN run in an arm of their own, one relay worker and an idle time of
60 s: a circuit breaker stays open for 30 s. The other legs run on two.

The REFUSED legs run in an arm of their own with one relay worker, so the
refusal and the read after it are handled in turn by one thread. Their
backends (`stream_mock.py`, port 8002) keep every byte they receive, and a
leg reads those streams, not a count of connections. Each leg drives 200
clients: a served request where the listener has one, the request to be
refused, then further bytes at once or 0.2 ms later. A leg in which no
client read the refusal before the further bytes fails: it met nothing.

The GATES and KEYED legs run in an arm of their own (`gates.sh`, `gates.py`,
`gates_client.py`), one relay worker, with an API-key store: a
`postgres:18.6` container provisioned by `scripts/aigw-db-bootstrap.sql`,
without a network of its own and wired to the gateway like a mock. A row
passes when the listener answers what its control answers, a listener that
holds only the request's rule; the controls are rows too, and every row is
in `evidence/gates-rows.txt`. `BP_GATES_N` sets the clients of a counted row
(default 200).

For the GATES-SSE legs the mock answers a request that asks for a stream
with one that lasts 2.5 s, and the row reads `loxilb_ai_active_streams`
while its client reads the stream: the gauge is on `/metrics` at once. The
mock reports its token usage at the stream's end only when the body that
arrived asks for it. The client of an AI-gateway rule's row does not ask, so
the counted tokens show that the gateway did; the client of a plain rule's
row asks itself. They add about three minutes to a run.

The GATES-H2, GATES-BODY and GATES-CTYPE legs run in the same arm on a start
of their own (`gates_h2.py`, `gates_h2_client.py`, `gates_h2_mock.py`), with a
local issuer for the bearer tokens (`cicd/l7-security/jwt_local.py`). A
judged HTTP/2 request is sent with its head and body in one write and in two,
as the first stream and behind one to the other rule, with a stream to the
other rule open, and after a third rule of the listener was deleted. Their
rows are in `evidence/gates-h2-rows.txt`.

The HOLD legs run in an arm of their own with the same key store
(`gates_hold.sh`, `gates_hold.py`, `hold_client.py`), one relay worker. A row
is sent with both requests in one write and in two, and with the later
request's head and body in one write and in two. Their rows are in
`evidence/hold-rows.txt`. The HOLD-BODY row with the slow connect adds the
delay with `tc` and netem in the backend's network namespace and removes it
when it ends; where either is absent it prints INFO and does not run.

With the pool on, clients that follow each other at once can leave more than
one idle connection per worker and endpoint, up to the bound
(`LLB_BACKEND_POOL_MAX_IDLE`): a connection is parked when its client's
connection is torn down, one event after the client's end of stream. That is
the design until a connection is returned when its answer ends.

`run.sh` records the id of every container it starts in
`<run folder>/containers.ids` and removes those ids, nothing else, on every
exit path. If a container of one of its names exists already it stops with
nothing started and nothing removed. It ends 0 only if the legs and the
removal (every recorded container gone, the host as before the run) both
passed.

Run (root, for the namespace work):

    docker build -t bepool-mock:ci -f cicd/backend-pool/mock.Dockerfile cicd/backend-pool
    sudo -E env BP_IMG_GW=<gateway image> BP_IMG_MOCK=bepool-mock:ci \
      BP_RUN_DIR=<run folder> cicd/backend-pool/run.sh
