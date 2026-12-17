#!/usr/bin/env python3
"""Check the vdp map fixtures against Section 5 and Figure 9.

  python3 verify.py [samples/vdp-receipts]

Needs cryptography. CBOR is decoded here because the check for duplicate map
keys must see every entry. The valid receipt must verify. Each invalid receipt
must fail its named check, and must verify when the Section 5 check on the vdp
map is skipped and, for a repeated key, the last entry wins: Figure 9 alone
does not refuse it. This is a fixture checker for these files, not a CBOR
decoder or a profile verifier.
"""
import glob
import hashlib
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

EXPECTED = {
    "valid/01-consistency-3-5.cbor": "verifies",
    "invalid/vdp-duplicate-key.cbor": "duplicate key in vdp",
    "invalid/cddl-vdp-unknown-key.cbor": "unknown key in vdp",
    "invalid/cddl-vdp-empty-inclusion-proofs.cbor": "empty proof array in vdp",
}


def H(data):
    return hashlib.sha256(data).digest()


class Map(dict):
    repeated = False


def decode(b, i=0):
    major, info = b[i] >> 5, b[i] & 31
    i += 1
    if info < 24:
        n = info
    elif info < 28:
        size = 1 << (info - 24)
        assert i + size <= len(b)
        n, i = int.from_bytes(b[i:i + size], "big"), i + size
    else:
        raise AssertionError("unsupported CBOR")
    if major == 0:
        return n, i
    if major == 1:
        return -1 - n, i
    if major in (2, 3):
        assert i + n <= len(b)
        data = b[i:i + n]
        return (data if major == 2 else data.decode("utf-8")), i + n
    if major == 4:
        items = []
        for _ in range(n):
            item, i = decode(b, i)
            items.append(item)
        return items, i
    if major == 5:
        m = Map()
        for _ in range(n):
            key, i = decode(b, i)
            m.repeated |= key in m
            m[key], i = decode(b, i)
        return m, i
    if major == 6:
        assert n == 18, "unexpected tag"
        return decode(b, i)
    assert info in (20, 21, 22), "unsupported CBOR"
    return {20: False, 21: True, 22: None}[info], i


def one(b):
    value, end = decode(b)
    assert end == len(b), "trailing bytes"
    return value


def check_vdp(vdp):
    """Section 5: valid CBOR and matching verifiable-proofs (Figure 11)."""
    if vdp.repeated:
        return "duplicate key in vdp"
    if not set(vdp) <= {-1, -2}:
        return "unknown key in vdp"
    if not vdp:
        return "no proof in vdp"
    if not all(isinstance(v, list) and v for v in vdp.values()):
        return "empty proof array in vdp"
    return None


def verify(raw, older_root, key, check_map=True):
    """Figure 9 over vdp[-2], after the Section 5 check unless check_map is False."""
    assert raw[0] == 0xD2, "not tagged COSE_Sign1"
    protected, unprotected, payload, signature = one(raw)
    header, vdp = one(protected), unprotected[396]
    assert not header.repeated and header[1] == -35 and header[395] == 2
    if check_map:
        failure = check_vdp(vdp)
        if failure:
            return failure
    proofs = vdp.get(-2)
    if not proofs or payload is not None:
        return "no consistency proof or payload attached"
    common, older_found = None, False
    for proof_bytes in proofs:
        proof = one(proof_bytes)
        assert not proof.repeated and set(proof) == {1, 2} and len(proof[1]) == 32 and proof[2]
        assert all(type(left) is bool and len(h) == 32 for left, h in proof[2])
        if proof[2][0][0]:
            return "first sibling"
        older = newer = proof[1]
        for left, h in proof[2]:
            if left:
                older, newer = H(h + older), H(h + newer)
            else:
                newer = H(newer + h)
        if common is not None and newer != common:
            return "common newer root"
        common = newer
        older_found |= older == older_root
    if not older_found:
        return "older root"
    tbs = (b"\x84\x6aSignature1" + bstr(protected) + b"\x40" + bstr(common))
    der = utils.encode_dss_signature(int.from_bytes(signature[:48], "big"), int.from_bytes(signature[48:], "big"))
    try:
        key.verify(der, tbs, ec.ECDSA(hashes.SHA384()))
    except InvalidSignature:
        return "signature"
    return "verifies"


def bstr(data):
    n = len(data)
    assert n < 256
    return (bytes([0x40 | n]) if n < 24 else bytes([0x58, n])) + data


def main(root):
    def read(name):
        with open(os.path.join(root, name), "rb") as f:
            return f.read()

    (cose_key,) = one(read("keys.cbor"))
    key = ec.EllipticCurvePublicNumbers(
        int.from_bytes(cose_key[-2], "big"), int.from_bytes(cose_key[-3], "big"), ec.SECP384R1()).public_key()
    older_root = bytes.fromhex(read("older-root.hex").decode())
    present = {os.path.relpath(p, root) for p in glob.glob(os.path.join(root, "*valid", "*.cbor"))}
    failures = len(present ^ set(EXPECTED))
    for name, expected in EXPECTED.items():
        raw = read(name)
        got = verify(raw, older_root, key)
        without = verify(raw, older_root, key, check_map=False)
        ok = got == expected and without == "verifies"
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {got}; without the vdp check: {without}")
        failures += not ok
    print(f"{failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))))
