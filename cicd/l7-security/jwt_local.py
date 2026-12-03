#!/usr/bin/env python3
"""jwt_local.py: a local RS256 signing key, its JWKS, and tokens signed with
it, for the bearer rows (no identity provider needed). Signing uses the
openssl command line; nothing outside the standard library is imported.

  jwt_local.py key <dir>                     make <dir>/jwt.key (once)
  jwt_local.py serve <dir> <port>            serve <dir>/jwt.key's JWKS at /certs
  jwt_local.py mint <dir> <iss> <aud> <model> print a token valid for an hour
"""
import base64, http.server, json, os, subprocess, sys, time


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwks(key):
    mod = subprocess.run(["openssl", "rsa", "-in", key, "-noout", "-modulus"],
                         capture_output=True, check=True).stdout.decode().strip().split("=", 1)[1]
    n = bytes.fromhex(mod if len(mod) % 2 == 0 else "0" + mod)
    return {"keys": [{"kty": "RSA", "kid": "l7k1", "use": "sig", "alg": "RS256",
                      "n": b64u(n), "e": "AQAB"}]}


cmd, d = sys.argv[1], sys.argv[2]
key = os.path.join(d, "jwt.key")
if cmd == "key":
    if not os.path.exists(key):
        subprocess.run(["openssl", "genrsa", "-out", key, "2048"], capture_output=True, check=True)
elif cmd == "serve":
    body = json.dumps(jwks(key)).encode()

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

        def log_message(self, *a):
            pass
    http.server.ThreadingHTTPServer(("0.0.0.0", int(sys.argv[3])), H).serve_forever()
elif cmd == "mint":
    iss, aud, model = sys.argv[3], sys.argv[4], sys.argv[5]
    now = int(time.time())
    hdr = b64u(json.dumps({"alg": "RS256", "kid": "l7k1", "typ": "JWT"}).encode())
    pl = b64u(json.dumps({"iss": iss, "aud": aud, "sub": "l7-user", "tenant_id": "t1",
                          "realm_access": {"roles": ["model:" + model]},
                          "iat": now, "nbf": now, "exp": now + 3600}).encode())
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key], input=(hdr + "." + pl).encode(),
                         capture_output=True, check=True).stdout
    print(hdr + "." + pl + "." + b64u(sig))
