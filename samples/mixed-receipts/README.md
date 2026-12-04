# Sample CCF receipts with mixed proof types

These three signed fixtures exercise the common-root requirement in Section 5
(and its references from Sections 3.2 and 4.2). They extend the samples in PRs
#32 and #34. The mixed cases S4-06 and S4-07 were published by
[b7n0de](https://github.com/b7n0de/proofbundle/tree/e305458cb499a256f6848d6881914f4665482545/tools/scitt_ccf_external/section4_vectors)
and the Section 5 requirement was clarified in
[PR #33](https://github.com/ietf-wg-scitt/draft-ietf-scitt-receipts-ccf-profile/pull/33#issuecomment-6344954218).
These are freshly constructed minimal fixtures for that existing requirement,
not a new specification finding or a copy of those receipt bytes.

A synthetic two-leaf tree has leaf hashes L and R. Each leaf hash is
SHA-256(its || SHA-256(UTF-8 evidence) || data-hash). The trusted older root is
L and the newer root is SHA-256(L || R). The inclusion proof is for the left
leaf and the consistency proof is for the transition 1 to 2. Both paths have
one right sibling. `inputs.json` supplies the external statement digest,
trusted older root and expected signed newer root. The digest is a fixed
test digest (SHA-256 of ASCII `statement`), not derived from a Signed Statement
in this package. The expected newer root is a suite assertion, not an input to
the verification decision.

| File | Expected result |
|---|---|
| `valid/01-common-root.cbor` | Both proofs compute the signed root; verifies. |
| `invalid/inclusion-other-root.cbor` | Only the inclusion sibling is changed by one bit; different roots; reject. |
| `invalid/consistency-other-root.cbor` | Only the consistency sibling is changed by one bit; different roots; reject. |

All three have identical protected header bytes, detached payload and signature
bytes; only the unprotected proof map differs. All three signatures verify over
the expected newer root. All three are intended to conform to the receipt CDDL;
common-root agreement is a semantic check, not a schema check.

The P-384 public test key in `keys.cbor` is derived from public test scalar 1,
used only by the generator. The `kid` is the lower-case hexadecimal SHA-256 of
the DER SubjectPublicKeyInfo as bytes, following the convention proposed in #35.
The signature is ES384 with deterministic ECDSA (RFC 6979). The VDS label uses
requested assignment 2. No private service key or live service is involved.

Run with `cbor2` and `cryptography` (the generator needs deterministic ECDSA,
cryptography >= 43):

```sh
python3 samples/mixed-receipts/verify.py
# Regenerate in a separate directory to compare the exact fixture bytes:
python3 samples/mixed-receipts/generate.py /tmp/ccf-mixed-regenerated
```

The checker compares both computed roots and verifies the signature. Diagnostic
runs omit only the other proof type's root comparison, retaining the other
checks; N-I verifies when the inclusion root is ignored and N-C verifies when
the consistency root is ignored. The opposite omissions still fail signature
verification. The checker also tests a modified signature, incorrect digest,
incorrect older root and a trailing byte. Missing or unexpected fixture files
cause failure. The runner validates all three against `CCF_Receipt` before
running this checker.

This is a checker for exactly these fixed, deterministically encoded, one-step
fixtures, not a complete CCF verifier. Its whole-byte CBOR round trip is a local
fixture encoding restriction and does not add a requirement to the profile.
It does not establish interoperability with a CCF implementation, registration
in a Transparency Service, or a general verification of all profile inputs.
