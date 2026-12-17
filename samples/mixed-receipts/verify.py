#!/usr/bin/env python3
"""Check fixed mixed-receipt fixtures, not a general CCF verifier."""
import hashlib
import json
import sys
from collections.abc import Mapping
from pathlib import Path

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

CASES = {'valid/01-common-root.cbor': 'verifies',
         'invalid/inclusion-other-root.cbor': 'common root',
         'invalid/consistency-other-root.cbor': 'common root'}


def H(data):
    return hashlib.sha256(data).digest()


class Refused(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def normal(value):
    # cbor2 6.x may decode tagged arrays/maps as immutable containers.
    if isinstance(value, Mapping):
        return {k: normal(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [normal(v) for v in value]
    if isinstance(value, cbor2.CBORTag):
        return cbor2.CBORTag(value.tag, normal(value.value))
    return value


def enc(value):
    return cbor2.dumps(normal(value), canonical=True)


def read(raw):
    # These fixed fixtures are deterministically encoded. Whole-byte equality
    # also rules out ignored trailing bytes and collapsed duplicate keys.
    # This is a fixture restriction, not a general profile encoding rule.
    try:
        val = normal(cbor2.loads(raw))
        require(enc(val) == raw, 'fixture CBOR encoding')
    except Refused:
        raise
    except Exception as e:
        raise Refused('fixture CBOR encoding') from e
    return val


def b32(x):
    return isinstance(x, bytes) and len(x) == 32


def path_ok(path):
    return isinstance(path, list) and len(path) == 1 and all(
        isinstance(p, list) and len(p) == 2 and type(p[0]) is bool and b32(p[1])
        for p in path)


def signature_ok(protected, sig, root, key):
    if not isinstance(sig, bytes) or len(sig) != 96:
        return False
    der = utils.encode_dss_signature(int.from_bytes(sig[:48], 'big'), int.from_bytes(sig[48:], 'big'))
    try:
        key.verify(der, enc(['Signature1', protected, b'', root]), ec.ECDSA(hashes.SHA384()))
        return True
    except InvalidSignature:
        return False


def key_info(root):
    keys = read((root / 'keys.cbor').read_bytes())
    require(isinstance(keys, list) and len(keys) == 1, 'test key')
    k = keys[0]
    require(isinstance(k, dict) and set(k) == {1, 2, -1, -2, -3} and k[1] == 2 and k[-1] == 2
            and all(isinstance(k[i], bytes) and len(k[i]) == 48 for i in (-2, -3)), 'test key')
    key = ec.EllipticCurvePublicNumbers(int.from_bytes(k[-2], 'big'), int.from_bytes(k[-3], 'big'),
                                         ec.SECP384R1()).public_key()
    spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    kid = H(spki).hex().encode('ascii')
    require(k[2] == kid, 'test kid')
    return key, kid


def parse(raw, kid):
    receipt = read(raw)
    require(isinstance(receipt, cbor2.CBORTag) and receipt.tag == 18
            and isinstance(receipt.value, list) and len(receipt.value) == 4, 'receipt envelope')
    protected, unprotected, payload, sig = receipt.value
    require(isinstance(protected, bytes) and read(protected) == {1: -35, 4: kid, 395: 2}, 'protected header')
    require(payload is None, 'detached payload')
    require(isinstance(unprotected, dict) and set(unprotected) == {396}, 'vdp map')
    vdp = unprotected[396]
    require(isinstance(vdp, dict) and set(vdp) == {-1, -2}, 'vdp map')
    for proofs in vdp.values():
        require(isinstance(proofs, list) and len(proofs) == 1 and isinstance(proofs[0], bytes), 'proof array')
    return protected, sig, read(vdp[-1][0]), read(vdp[-2][0])


def roots(inc, con, digest, older_root):
    require(isinstance(inc, dict) and set(inc) == {1, 2} and path_ok(inc[2]), 'inclusion shape')
    leaf = inc[1]
    require(isinstance(leaf, list) and len(leaf) == 3 and b32(leaf[0]) and b32(leaf[2])
            and isinstance(leaf[1], str) and 1 <= len(leaf[1].encode('utf-8')) <= 1024, 'inclusion leaf')
    require(leaf[2] == digest, 'statement digest')
    ir = H(leaf[0] + H(leaf[1].encode('utf-8')) + leaf[2])
    for left, sibling in inc[2]:
        ir = H(sibling + ir) if left else H(ir + sibling)
    require(isinstance(con, dict) and set(con) == {1, 2} and b32(con[1]) and path_ok(con[2]), 'consistency shape')
    require(con[2][0][0] is False, 'first sibling')
    # For these one-step 1->2 fixtures, the anchor equals the older root.
    require(con[1] == older_root, 'older root')
    cr = H(con[1] + con[2][0][1])
    return ir, cr


def outcome(raw, key, kid, digest, older, skip=None):
    try:
        protected, sig, inc, con = parse(raw, kid)
        ir, cr = roots(inc, con, digest, older)
        # Diagnostic modes omit only the other type's root comparison.
        # Both proof shapes and external bindings are still checked.
        if skip is None:
            require(ir == cr, 'common root')
        elif skip not in ('inclusion', 'consistency'):
            raise ValueError('invalid diagnostic mode')
        signed_root = cr if skip == 'inclusion' else ir
        require(signature_ok(protected, sig, signed_root, key), 'signature')
        return 'verifies'
    except Refused as e:
        return str(e)


def main(root):
    key, kid = key_info(root)
    data = json.loads((root / 'inputs.json').read_text(encoding='utf-8'))
    digest, older, newer = (bytes.fromhex(data[n]) for n in ('statement_digest', 'older_root', 'newer_root'))
    require(all(b32(x) for x in (digest, older, newer)), 'external input shape')
    raw = {name: (root / name).read_bytes() for name in CASES}  # fail closed on missing fixture
    require(set(p.relative_to(root).as_posix() for p in root.glob('*/*.cbor')) == set(CASES), 'fixture set')
    parsed = {name: parse(value, kid) for name, value in raw.items()}
    positive, ni, nc = CASES
    ph, sig, inc, con = parsed[positive]
    require(all(p[:2] == (ph, sig) for p in parsed.values()), 'same protected header and signature')
    require(all(signature_ok(p[0], p[1], newer, key) for p in parsed.values()), 'signature over expected root')
    require(roots(inc, con, digest, older) == (newer, newer), 'positive external root')
    sibling = inc[2][0][1]
    require(con[2][0][1] == sibling, 'positive sibling')
    other = bytes([sibling[0] ^ 1]) + sibling[1:]
    require(parsed[ni][2:] == ({1: inc[1], 2: [[False, other]]}, con), 'inclusion-only mutation')
    require(parsed[nc][2:] == (inc, {1: con[1], 2: [[False, other]]}), 'consistency-only mutation')
    checks = []

    def check(label, actual, expected):
        print(f"{'ok' if actual == expected else 'FAIL'} {label}: {actual}")
        checks.append(actual == expected)

    for name, expected in CASES.items():
        check(name, outcome(raw[name], key, kid, digest, older), expected)
    check('N-I without inclusion root check', outcome(raw[ni], key, kid, digest, older, 'inclusion'), 'verifies')
    check('N-C without consistency root check', outcome(raw[nc], key, kid, digest, older, 'consistency'), 'verifies')
    check('N-I without consistency root check', outcome(raw[ni], key, kid, digest, older, 'consistency'), 'signature')
    check('N-C without inclusion root check', outcome(raw[nc], key, kid, digest, older, 'inclusion'), 'signature')
    tag = read(raw[positive])
    tag.value[3] = bytes([sig[0] ^ 1]) + sig[1:]
    check('altered signature', outcome(enc(tag), key, kid, digest, older), 'signature')
    check('wrong digest', outcome(raw[positive], key, kid, H(b'wrong digest'), older), 'statement digest')
    check('wrong older root', outcome(raw[positive], key, kid, digest, H(b'wrong root')), 'older root')
    check('trailing byte', outcome(raw[positive] + b'\x00', key, kid, digest, older), 'fixture CBOR encoding')
    print(f'{len(checks)-sum(checks)} failure(s) / {len(checks)} outcomes')
    return 0 if all(checks) else 1


if __name__ == '__main__':
    sys.exit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent))
