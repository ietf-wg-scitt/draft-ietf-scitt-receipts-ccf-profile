#!/usr/bin/env python3
"""Generate the four vdp map fixtures (public test key, not for production).

  python3 generate.py OUTPUT_DIR

Needs only cryptography, to derive the public key. CBOR is written by hand so
that a duplicate map key can be produced, and ES384 is signed with the RFC 6979
nonce so that the output is the same on every run.
"""
import hashlib
import hmac
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

# Order of the P-384 group.
N = int("ffffffffffffffffffffffffffffffffffffffffffffffff"
        "c7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)
SECRET = int.from_bytes(hashlib.sha384(b"ccf vdp map test key").digest(), "big") % N


def H(data):
    return hashlib.sha256(data).digest()


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for info, size in ((24, 1), (25, 2), (26, 4)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | info]) + n.to_bytes(size, "big")
    raise ValueError(n)


def enc(x):
    if x is None:
        return b"\xf6"
    if isinstance(x, bool):
        return b"\xf5" if x else b"\xf4"
    if isinstance(x, int):
        return head(0, x) if x >= 0 else head(1, -1 - x)
    if isinstance(x, bytes):
        return head(2, len(x)) + x
    if isinstance(x, str):
        return head(3, len(x.encode())) + x.encode()
    if isinstance(x, list):
        return head(4, len(x)) + b"".join(map(enc, x))
    raise TypeError(type(x))


def cmap(*pairs):
    """A map from (key, value) pairs, in the order given, repeats included."""
    return head(5, len(pairs)) + b"".join(enc(k) + v for k, v in pairs)


def sign(data):
    """ES384 with the deterministic nonce of RFC 6979 Section 3.2."""
    digest = hashlib.sha384(data).digest()
    x = SECRET.to_bytes(48, "big")
    h1 = (int.from_bytes(digest, "big") % N).to_bytes(48, "big")
    mac = lambda k, m: hmac.new(k, m, hashlib.sha384).digest()
    v, k = b"\x01" * 48, b"\x00" * 48
    for sep in (b"\x00", b"\x01"):
        k = mac(k, v + sep + x + h1)
        v = mac(k, v)
    while True:
        v = mac(k, v)
        nonce = int.from_bytes(v, "big")
        if 0 < nonce < N:
            point = ec.derive_private_key(nonce, ec.SECP384R1()).public_key().public_numbers()
            r = point.x % N
            s = pow(nonce, -1, N) * (int.from_bytes(digest, "big") + r * SECRET) % N
            if r and s:
                return r.to_bytes(48, "big") + s.to_bytes(48, "big")
        k = mac(k, v + b"\x00")
        v = mac(k, v)


def main(out):
    public = ec.derive_private_key(SECRET, ec.SECP384R1()).public_key()
    spki = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    kid = hashlib.sha256(spki).hexdigest().encode()
    point = public.public_numbers()

    # Five synthetic leaves; consistency of the first 3 with all 5.
    leaf = [H(H(b"its %d" % i) + H(b"evidence %d" % i) + H(b"statement %d" % i)) for i in range(5)]
    left = H(leaf[0] + leaf[1])
    older = H(left + leaf[2])
    newer = H(H(left + H(leaf[2] + leaf[3])) + leaf[4])
    path = [[False, leaf[3]], [True, left], [False, leaf[4]]]
    proof = cmap((1, enc(leaf[2])), (2, enc(path)))
    # The same proof with one bit of its last sibling changed: another newer root.
    other = [False, bytes([leaf[4][0] ^ 1]) + leaf[4][1:]]
    other_proof = cmap((1, enc(leaf[2])), (2, enc(path[:2] + [other])))

    protected = cmap((1, enc(-35)), (4, enc(kid)), (395, enc(2)))
    signature = sign(enc(["Signature1", protected, b"", newer]))
    good = enc([proof])
    vdps = {
        "valid/01-consistency-3-5.cbor": cmap((-2, good)),
        "invalid/vdp-duplicate-key.cbor": cmap((-2, enc([other_proof])), (-2, good)),
        "invalid/cddl-vdp-unknown-key.cbor": cmap((-2, good), (-3, good)),
        "invalid/cddl-vdp-empty-inclusion-proofs.cbor": cmap((-1, enc([])), (-2, good)),
    }
    files = {
        name: b"\xd2\x84" + enc(protected) + cmap((396, vdp)) + enc(None) + enc(signature)
        for name, vdp in vdps.items()
    }
    files["keys.cbor"] = head(4, 1) + cmap(
        (1, enc(2)), (2, enc(kid)), (-1, enc(2)),
        (-2, enc(point.x.to_bytes(48, "big"))), (-3, enc(point.y.to_bytes(48, "big"))))
    files["older-root.hex"] = older.hex().encode() + b"\n"
    for name, data in files.items():
        path_out = os.path.join(out, name)
        os.makedirs(os.path.dirname(path_out), exist_ok=True)
        with open(path_out, "wb") as f:
            f.write(data)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: generate.py OUTPUT_DIR")
    main(sys.argv[1])
