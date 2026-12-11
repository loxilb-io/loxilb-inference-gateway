# L7 TLS — ALPN, Cipher/Version Pinning, HSTS, mTLS & Certificate Management

> L7 TLS termination and certificate management for the inference gateway.
> Covers ALPN negotiation, TLS version/cipher pinning, HSTS, mTLS (client-cert + CRL + SAN/CN
> matching), the `tls-hello` health probe, per-probe CA/verify, certId certificate management, backend
> re-encryption, and VIP QoS association.
>
> TLS termination runs in the userspace sockproxy (`mode=4`, `security=1`). All fields below are
> **additive/optional** — omitting them preserves prior behavior (TLS 1.2–1.3, no HSTS, no mTLS).

---

## 1. ALPN negotiation

`alpn_protocols` on the listener advertises which HTTP versions LoxiLB offers during the TLS
handshake. It maps to the existing `backend_protocol_cap` enum:

| `alpn_protocols` | cap | Meaning |
|---|---|---|
| `["h2","http/1.1"]` | 2 | offer both (default behavior when unset) |
| `["h2"]` | 1 | HTTP/2 only |
| `["http/1.1"]` | 0 | HTTP/1.1 only |

```json
{ "alpn_protocols": ["h2", "http/1.1"] }
```

Test with `openssl s_client -alpn h2 -connect <vip>:<port>` — the negotiated protocol appears in the
handshake output.

> **Caveat:** ALPN advertises to the *client*. If a client negotiates `h2` but the backend pool is
> h1-only, the AI-GW H2 path has no h2→h1 downgrade and returns an empty body. Use h2c backends or set
> `alpn_protocols: ["http/1.1"]`.

The protocols offered to clients are the listener's: rules that share an address, port and protocol
offer what the rule that created the listener sends. Those rules may send different
`alpn_protocols` or `backend_protocol` (an HTTP route and a gRPC route on one listener do), and the
backend leg of each rule uses its own.

---

## 2. TLS version & cipher pinning

Applied to **both** the client (listener) and backend (pool) SSL contexts:

| Field | Type | Meaning | Default |
|---|---|---|---|
| `tls_versions` | `[]string` | Allowed versions, e.g. `["TLSv1.2","TLSv1.3"]`; collapsed to a min..max range | TLS 1.2–1.3 |
| `tls_ciphers` | `string` | OpenSSL cipher string; passed to both `SSL_CTX_set_cipher_list` (1.2) and `SSL_CTX_set_ciphersuites` (1.3) | today's hardcoded list |

```json
{ "tls_versions": ["TLSv1.2", "TLSv1.3"],
  "tls_ciphers": "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384" }
```

A handshake outside the pinned range or using a disallowed cipher is **rejected** (no silent
downgrade). Verify: `openssl s_client -tls1_1 ...` and `openssl s_client -cipher NULL-MD5 ...` should
both fail.

A listener has one TLS context for all of its rules. Rules that share an address, port and
protocol (split by host, path or model) send the same `tls_versions` and `tls_ciphers`. Versions
are compared as the range the listener applies: no list and `["TLSv1.2","TLSv1.3"]` are the same,
and so are lists that differ only in order or spelling. Cipher strings are compared as sent. A rule
that sends other values is refused with 400, naming the arguments and the rule already there. The
only rule of a listener can change them with an update; to change them on a listener that has
several rules, delete the rules and create them again.

---

## 3. HSTS header injection

RFC 6797 `Strict-Transport-Security` synthesis on HTTPS responses (H1 splice **and** H2 nghttp2).
Triple-gated: only fires when `have_ssl && has_l7_policy && hsts_max_age > 0`.

| Field | Meaning |
|---|---|
| `hsts_max_age` | seconds; `0` = no HSTS (default-off) |
| `hsts_include_subdomains` | append `; includeSubDomains` |
| `hsts_preload` | append `; preload` |

```json
{ "hsts_max_age": 31536000, "hsts_include_subdomains": true, "hsts_preload": false }
```

Verify on both protocols: `curl -kis https://vip/` and `curl -kis --http2 https://vip/` — the response
must carry `Strict-Transport-Security: max-age=31536000; includeSubDomains`.

The header is the listener's, like its TLS context (§2): rules that share an address, port and
protocol send the same `hsts_max_age` and, when it is not `0`, the same `hsts_include_subdomains` and
`hsts_preload`. A rule that sends other values is refused with 400.

**Forwarded headers.** An HTTPS listener adds `X-Forwarded-Proto: https` and, when the request has
exactly one `Host` of at most 255 bytes, `X-Forwarded-Host` with its value, whatever the request's
method or body framing (chunked included). They are added to what the client sent under those names,
not in place of it. A later request of a keep-alive connection gets them when its head starts a read
and ends in it; one whose head is split across reads, or that follows another request in the same
read, may not. A rule that sets `forwarded_for` writes `X-Forwarded-For`, `-Proto` and `-Host` itself
on every request and removes the client's first ([doc 05](05-rest-api-reference.md)).

---

## 4. mTLS — client certificates, CRL & SAN/CN matching

### 4.1 Frontend (client → LoxiLB) mTLS

| Field | Meaning |
|---|---|
| `mtls_frontend.client_cert_mode` | `disabled` (default) · `optional` · `required` |
| `mtls_frontend.client_ca_cert_id` | certificate ID of a CA bundle uploaded through `/config/cert` with `usage: ca`; replacing the certificate reloads it (§4.4) |
| `mtls_frontend.client_ca_path` | CA bundle file on the gateway host that validates the client cert chain |
| `mtls_frontend.client_ca_cert_data` | the CA bundle inline, base64-encoded PEM |
| `mtls_frontend.client_crl_path` | CRL file for revocation (leaf-only); if empty, the `crl.pem` beside the CA bundle is used when present |
| `mtls_frontend.client_cn_pattern` | `fnmatch` pattern matched against **SAN-DNS first, then CN** (wildcards supported) |
| `mtls_frontend.require_client_cn` | enforce that the CN/SAN pattern matched |

A rule that asks for client certificates names one CA. `client_ca_cert_id` cannot be given with
`client_ca_path` or `client_ca_cert_data` (400). When both `client_ca_path` and
`client_ca_cert_data` are given, the file is used.

```json
{ "mtls_frontend": {
    "client_cert_mode": "required",
    "client_ca_cert_id": "client-ca",
    "require_client_cn": true,
    "client_cn_pattern": "*.corp.example.com" } }
```

A listener verifies client certificates once, in the TLS handshake, for all of its rules. Rules
that share an address, port and protocol (split by host, path or model) send the same
`mtls_frontend`: the same `client_cert_mode`, the same CA (one `client_ca_cert_id`, one
`client_ca_path`, or inline data that decodes to one bundle; a certificate ID and the file the
registry keeps under it are two CAs), and the same `require_client_cn`, `client_cn_pattern` and
`client_crl_path`. A rule without `mtls_frontend` asks for no client certificate. A rule that sends
another policy is refused with 400, naming the rule already there. The only rule of a listener can
change its policy with an update; to change the policy of a listener that has several rules, delete
them and create them again.

### 4.2 Verification flow

1. Client cert chain arrives → OpenSSL chains it against the listener's CA bundle.
2. If a CRL is configured, the **leaf** cert is checked for revocation
   (`X509_V_FLAG_CRL_CHECK` — leaf-only, *not* full-chain). A revoked cert → handshake rejected.
3. If `client_cn_pattern` is set: try each **SAN-DNS** entry first; if none match (or none present),
   fall back to the **CN**. Pattern match via `fnmatch(..., FNM_CASEFOLD)`.

| Cert shape | Matched via |
|---|---|
| Modern (SAN-DNS + CN) | SAN-DNS first, CN fallback |
| SAN-only (empty CN) | SAN-DNS — **now accepted** (this was the fix) |
| Legacy CN-only | CN fallback |

> **CRL gotcha (learned on the live gate):** the CA that *signs the CRL* must itself have
> `keyUsage = …, cRLSign`. A CA without `cRLSign` makes the CRL silently ineffective and a revoked
> cert false-passes. Generate a dedicated client CA with
> `keyUsage=critical,keyCertSign,cRLSign`. Check with
> `openssl x509 -in ca.crt -text | grep -A1 'Key Usage'`.

### 4.3 Backend re-encryption (gateway → backend TLS)

With `security: 2` (`e2ehttps`) the gateway opens a TLS connection to each backend. By default that
leg is **encrypted but not authenticated**: the gateway does not verify the backend's certificate
and presents no client certificate.

A rule changes that by certificate ID:

| Argument | Effect |
|---|---|
| `mtls_backend.verify_server_cert: true` with `backend_ca_cert_id` | the backend's certificate must chain to that CA bundle **and** name the endpoint (its address, or `backend_tls_server_name`) |
| `backend_client_cert_id` | the gateway presents that client certificate to backends that ask for one |
| `backend_tls_server_name` | sent as SNI; with verification on, required among the certificate's DNS names |
| `mtls_backend.backend_ca_path`, `client_cert_path`, `client_key_path`, `client_cert_data`, `client_key_data` | retired; refused on POST, never stored, never returned |

The material is uploaded through `/config/cert` with `usage: ca` or `usage: client`. See
[Backend TLS verification and client certificates](25-backend-tls-verification.md) for the full
procedure, and [Backend TLS argument changes](24-backend-tls-argument-changes.md) for what changes
on upgrade.

### 4.4 Client CA by certificate ID: rotation and read-back

Upload the client CA once, with `usage: ca`, and name it from every rule of the listener:

```bash
curl -X POST http://localhost:11111/netlox/v1/config/cert \
  -H "Content-Type: application/json" \
  -d '{ "certId": "client-ca", "usage": "ca", "certPem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----" }'
```

A rule is refused with 400 when the ID holds no CA bundle: nothing, or a server or client
certificate.

`PUT /config/cert/client-ca` replaces the bundle and pushes every rule that names the ID again.
Each of their listeners builds a new verification context from the new bundle: handshakes that
start after the `PUT` answer to it, and connections already established carry on. A listener that
cannot load the new bundle keeps the contexts it has, for its clients and for its backends; the
`PUT` answers 400 naming those rules, and the material stays stored. Write the certificate again to
retry. The CRL file is read again at the same time when it has changed.

To move clients from one CA to another without refusing either, `PUT` a bundle that holds both CAs,
move the clients, then `PUT` the new CA alone.

`DELETE /config/cert/client-ca` is refused with 400 while a rule names the ID.

A file named by `client_ca_path` is read when the listener is built, and again only when one of
its rules is next pushed: nothing watches the file. Name the CA by certificate ID to have it
reloaded when it is replaced.

Every read of a rule whose listener terminates TLS carries, beside `mtls_frontend`, what the
listener runs for its clients in `frontend_tls_effective`:

| Field | Meaning |
|---|---|
| `status` | `applied`: the listener verifies clients as the rule asks · `pending`: the rule has no listener in the data plane yet · `failed`: the listener runs another policy, or kept its previous context after a replacement it could not load · `unsupported`: this build cannot verify client certificates |
| `client_cert_mode` | `disabled`, `optional` or `required`, as installed |
| `client_ca` | the CA bundle installed: its certificate ID, `inline` for `client_ca_cert_data`, the path for `client_ca_path`, or `none` |
| `require_client_cn`, `client_cn_pattern` | the name check installed |
| `generation` | `0` for the context the listener was built with, one more at each replacement |

Whether this gateway takes `client_ca_cert_id` reads in `GET /status/capabilities` as
`frontend_client_ca_cert_id`.

---

## 5. Health probing over TLS

### 5.1 `tls-hello` probe

A handshake-only liveness probe: completes a TLS handshake (ClientHello→ServerHello) but **does not
validate** the server chain. SNI is taken from the member's `domainName`.

`tls-hello` is a value of the **`/config/endpoint` model's `probeType`** enum
(`tcp/udp/sctp/ping/http/https/none/tls-hello`). It is *not* accepted by the LB-rule
`serviceArguments.probetype` field, whose enum is `tcp/udp/sctp/http/https/ping/none`:

```json
// POST /config/endpoint
{ "hostName": "31.31.31.1", "probeType": "tls-hello", "probePort": 443, "domainName": "example.com" }
```

- **UP** if the handshake completes (any cert).
- **DOWN** on a non-TLS port, an unreachable backend, or a version/cipher mismatch.

Lighter than a full HTTPS content probe; good for "is TLS alive on this port" checks.

### 5.2 Per-probe CA override & verify toggle

HTTPS content probes support a per-probe CA override (`ProbeCAPath`) and a chain-verification
toggle (`ProbeVerify`) on the internal endpoint model (`EndPointMod` in `common/common.go`).
These are **internal control-plane fields with no REST surface**: verification defaults to ON
(full chain validation against the configured or system CA bundle), and `ProbeVerify` is a
pointer so "unset" (verify ON) is distinct from an explicit `false`
(`InsecureSkipVerify`).

---

## 6. Certificate management — certId registry

A certId is an **opaque management handle** for TLS material. Material persists under
`/etc/loxilb/certs/<certId>/` (dir `0700`, key `0600`) and is registered in the SNI store; the
registry auto-derives hostnames from the leaf cert's SAN (DNS) or CN.

Resource: **`/config/cert`**.

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/config/cert` | Upload inline PEM under a certId (certId optional — minted if absent) |
| `PUT` | `/config/cert/{certId}` | Atomic zero-downtime rotation |
| `GET` | `/config/cert/{certId}` | One cert's metadata (id + derived hostnames + public cert/chain) |
| `DELETE` | `/config/cert/{certId}` | Remove material + SNI registration |

### 6.1 Upload

```bash
curl -X POST http://localhost:11111/netlox/v1/config/cert \
  -H "Content-Type: application/json" \
  -d '{
    "certId": "my-tls-cert",
    "certPem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
    "keyPem":  "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"
  }'
# → 201 Created (no body). Fetch metadata (id + derived hostnames) with:
#   GET /config/cert/my-tls-cert
```

The `Cert` model in `api/swagger.yml`: `certId`, `certPem`, `keyPem`, optional `chainPem`; output-only
`hostnames`. `certId` must be 1–63 chars with no path-traversal (`/`, `\`, `..` rejected).

### 6.2 Rotate (zero-downtime)

```bash
curl -X PUT http://localhost:11111/netlox/v1/config/cert/my-tls-cert \
  -H "Content-Type: application/json" \
  -d '{ "certPem": "...(new)...", "keyPem": "...(new)..." }'
```

The new material swaps in under the SNI lock; in-flight TLS connections keep the old context until they
close. Unknown certId → `404`; malformed PEM → `400`.

### 6.3 How a listener picks its certificate

There is **no per-rule `cert_id` field**. Uploaded certificates are registered in the SNI store
under the hostnames auto-derived from the leaf cert's SAN (DNS) / CN, and the listener selects
the certificate at handshake time by the SNI host name the client sends:

1. the certificate registered under that name;
2. otherwise the one registered under the wildcard for its left-most label. The wildcard stands
   for exactly one label (RFC 6125 §6.4.3): `*.example.com` serves `a.example.com`, and neither
   `example.com` nor `a.b.example.com`. A wildcard over a single label (`*.com`) serves no name;
3. otherwise the listener's own certificate. So does a handshake without SNI.

Names compare without regard to case. The store keeps them in lower case, and
`GET /sni/certificates` lists them so. Just create the TLS listener; the matching cert is served
automatically:

```bash
curl -X POST http://localhost:11111/netlox/v1/config/loadbalancer \
  -H "Content-Type: application/json" \
  -d '{ "serviceArguments": {
          "externalIP":"10.0.0.1", "port":443, "protocol":"tcp",
          "mode":4, "security":1,
          "alpn_protocols":["h2","http/1.1"],
          "tls_versions":["TLSv1.2","TLSv1.3"],
          "hsts_max_age":31536000 } }'
```

---

## 7. VIP QoS association

`vip_qos_policy_id` ties the LB rule to a pre-existing `/config/policy` ident (the policer):

```json
{ "vip_qos_policy_id": "qos-policy-1" }
```

A dangling reference returns `PolNoExistErr` (no silent drop) — create the policy first.

---

## 8. Validation

The behaviors below are covered by unit tests run on a Linux testbed via
`go test ./api/restapi/handler/...` (the handler package builds against the eBPF dataplane, so it does
not build on macOS), plus the end-to-end mTLS scenarios `cicd/e2ehttpsproxy-mtls` and
`cicd/httpsproxy-mtls`.

| Assert | FR | Checks |
|---|---|---|
| (a) | | `openssl s_client -alpn h2` negotiates `h2` on the h2 pool; h1-only pool advertises only `http/1.1` |
| (b) | | TLSv1.1 **and** a disallowed cipher (NULL-MD5) are both rejected |
| (c) | | `Strict-Transport-Security: max-age=N` present over H1 **and** H2 |
| (d) | | `tls-hello` marks the non-TLS member DOWN, the TLS member UP |
| (e) | | Revoked client leaf rejected; valid client cert passes (`Verify return code: 0`) |
| (f) | | SAN-only (no-CN) client cert accepted |
| (g) | all | AI regression guard — re-run `cicd/vllm-pd-disagg` on the same build → `SCENARIO-vllm-pd-disagg [PASS]` |
| (+) | | cert-rotation soft assert (`PUT` atomic swap) — non-fatal |

**Fixtures:** a dedicated **client CA with `cRLSign`**, valid/revoked/SAN-only client leaves, and a
PEM CRL revoking the `client-revoked` leaf only. The mTLS scenarios fetch `minica` on demand to
generate the test cert material.

---

## 9. Troubleshooting (TLS)

| Symptom | Cause | Fix |
|---|---|---|
| ALPN negotiates h2 but body is empty | h2 client + h1-only backend, no downgrade | h2c backend, or `alpn_protocols:["http/1.1"]` |
| Revoked client cert still accepted | Signing CA lacks `cRLSign` | Use a CA with `keyUsage=critical,keyCertSign,cRLSign`; sign leaves *and* CRL with it |
| SAN-only client cert rejected | Old CN-only matching | Current builds match SAN-DNS first; upgrade if you still see this |
| TLSv1.1 not rejected despite pinning | `tls_versions` not applied to the SSL_CTX | Confirm the field is on the listener and the build applies `proxy_apply_tls_version_cipher` |
| HSTS header missing | Plain-HTTP listener, `have_ssl=0`, `has_l7_policy=0`, or `hsts_max_age=0` | Need `security=1` + an L7 policy + `hsts_max_age>0` |
| Rule refused with `400` naming `tls_versions`, `tls_ciphers` or an `hsts_` argument and another rule | That rule is on the same address, port and protocol and sends other values; the listener has one TLS context and one HSTS header | Send the same values on every rule of the listener |
| HSTS missing only on H2 | Raw `\r\n` write on h2 socket | Use the nghttp2 injector (`proxy_h2_inject_resp_headers`) |
| `tls-hello` always DOWN | Probing the wrong (non-TLS) port, or handshake fails | Verify with `openssl s_client -connect <ep>:<port>`; fix `probePort` |
| Cert rotation `PUT` → 404 or 400 | `404` = unknown certId; `400` = bad PEM / rotation failure | `POST` before `PUT`; validate PEM with `openssl x509 -text` |
| Client CA `PUT` → 400 naming rules | The listeners of those rules could not load the new bundle and keep their previous context; `frontend_tls_effective.status` reads `failed` | Fix the bundle and `PUT` it again |
| Per-probe CA ignored | `probeCAPath` file missing/unreadable | Ensure the file exists and is readable by the loxilb process |

---

## 10. Developer pointers

| Area | Location |
|---|---|
| ALPN | `loxilb-ebpf/common/sockproxy_ssl.c` (`alpn_select_callback`, `proxy_client_ssl_ctx_init`) |
| Version/cipher pinning | `sockproxy_ssl.c` (`proxy_tls_proto_from_ordinal`, `proxy_apply_tls_version_cipher`) |
| HSTS | `sockproxy_l7policy.c` (synthesize), `sockproxy_http.c` (H1), `sockproxy_h2.c` (H2 nghttp2) |
| mTLS SAN/CN + CRL | `loxilb-ebpf/common/sockproxy_mtls.c` (`mtls_match_cn_pattern`, CRL load + `X509_V_FLAG_CRL_CHECK`); backend certId resolution: `proxy_certid_resolve_backend` in `sockproxy_ssl.c` (called from `sockproxy_mtls.c`) |
| certId registry (C) | `sockproxy_ssl.c` (`proxy_register_cert` / `proxy_rotate_cert` / `proxy_delete_cert`), `sockproxy_ssl.h` |
| `proxy_arg` TLS carrier | `loxilb-ebpf/common/sockproxy.h` (tls version/cipher scalars, `client_cn_pattern`, `client_crl_path`, `backend_*_cert_id`) — `_Static_assert(sizeof <= 4096)` |
| `tls-hello` probe (Go) | `pkg/loxinet/rules.go` (`HostProbeTLSHello`, `tlsHelloProbe`) |
| Per-probe CA/verify (Go) | `pkg/loxinet/rules.go` (`httpsContentProbe`), `common/common.go` (`EndPointMod.ProbeVerify`/`ProbeCAPath`) |
| VIP QoS | `pkg/loxinet/qospol.go` (`PolAssociateLbRule`), `rules.go`, `common.go` (`VipQosPolicyId`) |
| Cert REST | `api/restapi/handler/cert.go`; `api/swagger.yml` (`/config/cert`, `Cert` model) |

To extend TLS handling (new cipher option, per-pool SSL_CTX cache, hot listener override), see
[Developer guide §TLS recipes](07-developer-guide.md#tls-extension-recipes).
