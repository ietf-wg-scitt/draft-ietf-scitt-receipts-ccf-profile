# Sample CCF receipts for the checks on the vdp map

Test vectors for the requirement in Section 5 that a Verifier reject a receipt whose `vdp` map is not valid CBOR (Section 5.3.1 of RFC 8949) or does not match `verifiable-proofs` (Figure 11), before applying either verification algorithm. Sections 3.2 and 4.2 require that validation first. Each `.cbor` file is one consistency receipt, a tagged `COSE_Sign1` (`CCF_Receipt` in `../cose-receipt.cddl`) with a detached payload. The valid one also covers a receipt that carries consistency proofs only and verifies under Figure 9.

A synthetic ledger has five leaves. The older root is the root of the first three, in `older-root.hex`, and the signed payload is the root of all five. The protected header, payload and signature are the same in all four files; only the unprotected `vdp` map differs.

| Path | `vdp` map | Expected | CDDL | Draft text |
|---|---|---|---|---|
| `valid/01-consistency-3-5.cbor` | `-2`: one proof | verifies | conforms | 4.1, 4.2 (Figure 9) |
| `invalid/vdp-duplicate-key.cbor` | `-2` twice: first a proof with one bit of its last sibling changed, then the proof of the valid receipt | rejected | not checked | 5, not valid CBOR (RFC 8949 Section 5.3.1) |
| `invalid/cddl-vdp-unknown-key.cbor` | `-2`, and `-3` holding the same array | rejected | does not conform | 5, Figure 11 has no key `-3` |
| `invalid/cddl-vdp-empty-inclusion-proofs.cbor` | `-1`: empty array, and `-2` as in the valid receipt | rejected | does not conform | 5, `inclusion-proofs = [ + inclusion-proof ]` |

Each invalid receipt verifies if Figure 9 is applied alone, without the check on the map; for the duplicate key, that is with a decoder that keeps the last entry. A decoder that keeps the first entry fails the signature on that file instead. The first entry of that file also computes a different newer root from the second, and Section 5 requires rejecting a receipt in which any proof in the `vdp` map recomputes a different root. Figure 9 reads only `vdp[-2]`, so the check on the map is what refuses these.

The repeated key is left to `verify.py`: it is a matter of CBOR validity, and `validate-cbor-examples.sh` does not pass that file to the `cddl` tool.

## Keys

The receipts are signed with ES384, deterministic (RFC 6979), under a test key whose private key is public, derived from `SHA-384("ccf vdp map test key")`; see `generate.py`. It protects nothing. `keys.cbor` holds the public key as a COSE_KeySet with one key, whose kid is the lowercase hex of SHA-256 over the DER SubjectPublicKeyInfo.

## Checks

```sh
python3 samples/vdp-receipts/verify.py
# Regenerate elsewhere and compare the bytes:
python3 samples/vdp-receipts/generate.py /tmp/ccf-vdp
```

Both need `cryptography`. `verify.py` decodes CBOR itself so that it sees repeated keys. It checks these files only; it is not a CBOR decoder or a profile verifier.
