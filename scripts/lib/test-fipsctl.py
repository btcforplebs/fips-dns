#!/usr/bin/env python3
# A stand-in for `fipsctl address`, for the tests only (test-allow.sh,
# test-host-node.sh): fd + first 15 bytes of sha256 of the x-only key, after
# checking the npub's bech32 checksum and that the key is a secp256k1 point,
# printed the way fipsctl prints it (checked against the real one).
# `npub-of <seed>` makes a valid test key, `npub-raw <hex>` any 32 bytes.
# With no identity, the key in /run/fake-fipsctl-node is this node's.
import sys, hashlib, ipaddress
C = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def polymod(v):
    G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]; c = 1
    for x in v:
        b = c >> 25; c = (c & 0x1ffffff) << 5 ^ x
        for i in range(5):
            if (b >> i) & 1: c ^= G[i]
    return c
def decode(s):
    if s.lower() != s or not s.startswith("npub1"): return None
    hrp, data = "npub", s[5:]
    if any(ch not in C for ch in data): return None
    v = [C.index(ch) for ch in data]
    if polymod([ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + v) != 1: return None
    acc = bits = 0; out = []
    for x in v[:-6]:
        acc = acc << 5 | x; bits += 5
        while bits >= 8: bits -= 8; out.append(acc >> bits & 255)
    return bytes(out) if len(out) == 32 else None
def encode(key):
    acc = bits = 0; v = []
    for b in key:
        acc = acc << 8 | b; bits += 8
        while bits >= 5: bits -= 5; v.append(acc >> bits & 31)
    if bits: v.append(acc << (5 - bits) & 31)
    hrp = "npub"; pm = polymod([ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + v + [0] * 6) ^ 1
    return "npub1" + "".join(C[x] for x in v + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])
P = 2**256 - 2**32 - 977
def on_curve(k):  # FIPS refuses an x that is not on secp256k1, so does this
    x = int.from_bytes(k, "big")
    return x < P and pow((x**3 + 7) % P, (P - 1) // 2, P) in (0, 1)
if sys.argv[1:2] == ["npub-of"]:  # a valid test key, the same for the same seed
    i = 0
    while not on_curve(k := hashlib.sha256(f"{sys.argv[2]}/{i}".encode()).digest()): i += 1
    print(encode(k)); sys.exit(0)
if sys.argv[1:2] == ["npub-raw"]:  # any 32 bytes, valid key or not
    print(encode(bytes.fromhex(sys.argv[2]))); sys.exit(0)
if sys.argv[1:2] != ["address"] or len(sys.argv) > 3: sys.exit(2)
if len(sys.argv) == 2:  # this node's own address (test-host-node.sh)
    try: sys.argv.append(open("/run/fake-fipsctl-node").read().strip())
    except OSError: print("error: no key", file=sys.stderr); sys.exit(1)
k = decode(sys.argv[2])
if k is None: print("error: invalid npub", file=sys.stderr); sys.exit(1)
if not on_curve(k): print("error: invalid npub: malformed public key", file=sys.stderr); sys.exit(1)
print(ipaddress.IPv6Address(b"\xfd" + hashlib.sha256(k).digest()[:15]).compressed)
