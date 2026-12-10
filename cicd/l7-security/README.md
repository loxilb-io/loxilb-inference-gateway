# l7-security

HTTP/1.1 request framing and per-request L7 policy on plain, AI-gateway and
MCP rules: requests the gateway cannot frame, requests split across reads or
pipelined, the header deadline and the buffer bound, capacity refusals on a
kept connection, the forwarded chain with trusted ranges, and the
`forwarded_for` rows (FF): X-Forwarded-For, -Proto and -Host set by the
gateway on every request of a connection (kept, pipelined, split, chunked,
HTTP/2, a replace on an open connection), and the X-Forwarded-Proto and
-Host an HTTPS listener adds without the field. The backend's record of
what it read is the oracle for "nothing reached the backend".

Most rows are pass/fail checks. These rows print what they saw and are not
checked (recorded): PL "incomplete request 2"; RSF, apart from its control;
RF; the head above the buffer in HD ("HD big"); S61.

Run on a Linux host with Docker and python3 `h2` (the HTTP/2 backend):

    ./config.sh && ./validation.sh; ./rmconfig.sh
