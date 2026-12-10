"""test_client_build.py - the scenario client's body builder (client.build).

radix-h2's HTTP/2 client opens its connection before it builds a body, and
the gateway closes a connection whose request headers have not arrived 10 s
after its first byte. So the largest body the scenarios send (E8, 800,000
bytes) must be built well inside that, and every body must stay byte for byte
what the scenarios have always sent: routing outcomes (prefix matches,
consistent-hash picks) follow the bytes.

The digests below were recorded from client.py before its filler() was made
linear; a mismatch means the bodies changed.

Run: python3 -m unittest discover -s cicd/radix-h1 -p 'test_client_build.py' -v
"""
import hashlib
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from client import build, filler  # noqa: E402

def conv(c, turns, variant=0, stream=False):
    s = {"kind": "conv", "conv": c, "turns": turns}
    if variant:
        s["variant"] = variant
    if stream:
        s["stream"] = True
    return s


# The bodies radix-h1 and radix-h2 send. A conversation body with T turns
# holds the text of every lower turn, so each conversation appears once per
# variant, with the most turns it is sent with. Loops give their first and
# last values; 701..709 and 721..729 are listed whole because legs pick
# among them at run time. Ports 3011..3014, 3021, 3022 and 3051 build the
# conversation numbers of the legs in legs_s6.sh.
SPECS = (
    # literal conversations in the plans
    [conv(c, t) for c, t in (
        (151, 3), (152, 3), (161, 2), (162, 2), (171, 1), (172, 1), (173, 1),
        (201, 2), (202, 1), (301, 1), (311, 1), (312, 1), (401, 1), (402, 1),
        (403, 1), (511, 2), (512, 1), (601, 2), (801, 2), (802, 2), (821, 2),
        (831, 2), (832, 2), (951, 5), (971, 2), (972, 2), (1301, 4))]
    + [conv(951, 2, 1), conv(951, 3, 3), conv(403, 1, stream=True)]
    # loops: E1, E2, E6, M1 (latency), toggle
    + [conv(c, 3) for c in (1, 6)] + [conv(7, 1, stream=True)]
    + [conv(c, 2) for c in (101, 106)] + [conv(c, 5) for c in (501, 504)]
    + [conv(c, 6) for c in (900, 919)] + [conv(c, 4) for c in (41101, 41410)]
    # E7: chosen at run time among these
    + [conv(c, 2) for c in range(701, 710)] + [conv(c, 2) for c in range(721, 730)]
    # legs_s6.sh: item A (9<port>, 8<port>), transitions (7<port><n>), D1-SSE (5<port>, 6<port>)
    + [s for p in (3011, 3012, 3013, 3014) for s in (conv(90000 + p, 1), conv(80000 + p, 2))]
    + [s for p in (3021, 3022) for s in (
        conv(700000 + 10 * p + 1, 1, stream=True), conv(700000 + 10 * p + 2, 7),
        conv(700000 + 10 * p + 2, 1, 9), conv(700000 + 10 * p + 3, 2),
        conv(700000 + 10 * p + 4, 1, stream=True), conv(700000 + 10 * p + 5, 1, stream=True),
        conv(700000 + 10 * p + 6, 3), conv(700000 + 10 * p + 7, 1, stream=True))]
    + [conv(53051, 1, stream=True), conv(63051, 1, stream=True)]
    # the other kinds
    + [{"kind": "short"}, {"kind": "tokens", "n": 2000},
       {"kind": "marker", "marker": "RX4MARKER7Q"}, {"kind": "marker", "marker": "RX6MARKER7Q"},
       {"kind": "big", "bytes": 800000}]
)

# sha256 over every SPECS body in order, each followed by a newline.
SPECS_SHA256 = "17e6b92d4b769a7da73ea0dd5fd2861a6c3a4ad23d4aa81644dfffae5f6ac98d"
# sha256 over filler(seed, 2000) for seed 0..4999, each followed by a newline.
FILLER_SHA256 = "77ab71f36d3751bb5db731aabda32257f322e8c94a487c7e3766778b2bbfe46b"

# E8's body must leave room inside the 10 s header deadline on a slow,
# CPU-limited client container; the old builder took about 11 s there.
BIG_BUILD_LIMIT_S = 2.0


def digest(chunks):
    h = hashlib.sha256()
    for c in chunks:
        h.update(c)
        h.update(b"\n")
    return h.hexdigest()


class BodiesUnchanged(unittest.TestCase):
    def test_specs(self):
        self.assertEqual(digest(build(s) for s in SPECS), SPECS_SHA256)

    def test_filler_seeds(self):
        self.assertEqual(digest(filler(s, 2000).encode() for s in range(5000)), FILLER_SHA256)


class BigBodyInTime(unittest.TestCase):
    def test_e8_body(self):
        t = time.monotonic()
        body = build({"kind": "big", "bytes": 800000})
        took = time.monotonic() - t
        self.assertGreater(len(body), 800000)
        self.assertLess(took, BIG_BUILD_LIMIT_S,
                        "building E8's 800,000-byte body took %.2f s" % took)


if __name__ == "__main__":
    unittest.main()
