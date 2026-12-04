#!/usr/bin/env python3
"""Generate the three fixed Section 5 fixtures (not production keys)."""
import hashlib
import json
import sys
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils


def H(data):
    return hashlib.sha256(data).digest()


def enc(value):
    return cbor2.dumps(value, canonical=True)


def main(root):
    # Deliberately public test scalar; never use this key for a real service.
    private = ec.derive_private_key(1, ec.SECP384R1())
    public = private.public_key()
    spki = public.public_bytes(serialization.Encoding.DER,
                               serialization.PublicFormat.SubjectPublicKeyInfo)
    kid = H(spki).hex().encode('ascii')
    numbers = public.public_numbers()
    key = {1: 2, 2: kid, -1: 2,
           -2: numbers.x.to_bytes(48, 'big'), -3: numbers.y.to_bytes(48, 'big')}
    leaves = [[H(b'its-1'), 'ce:1.1:test', H(b'statement')],
              [H(b'its-2'), 'ce:1.2:test', H(b'other statement')]]
    # Construct the ledger root directly from the two complete leaf preimages.
    left, right = (H(its + H(evidence.encode('utf-8')) + digest)
                   for its, evidence, digest in leaves)
    newer = H(left + right)
    other = bytes([right[0] ^ 1]) + right[1:]
    protected = enc({1: -35, 4: kid, 395: 2})  # requested VDS assignment
    der = private.sign(enc(['Signature1', protected, b'', newer]),
                       ec.ECDSA(hashes.SHA384(), deterministic_signing=True))
    r, s = utils.decode_dss_signature(der)
    sig = r.to_bytes(48, 'big') + s.to_bytes(48, 'big')

    def receipt(inclusion_sibling, consistency_sibling):
        inc = enc({1: leaves[0], 2: [[False, inclusion_sibling]]})
        con = enc({1: left, 2: [[False, consistency_sibling]]})
        return enc(cbor2.CBORTag(18, [protected, {396: {-1: [inc], -2: [con]}}, None, sig]))

    cases = {'valid/01-common-root.cbor': receipt(right, right),
             'invalid/inclusion-other-root.cbor': receipt(other, right),
             'invalid/consistency-other-root.cbor': receipt(right, other)}
    for name, raw in cases.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    (root / 'keys.cbor').write_bytes(enc([key]))
    (root / 'inputs.json').write_text(json.dumps({
        'statement_digest': leaves[0][2].hex(), 'older_root': left.hex(),
        'newer_root': newer.hex()}, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent)
