# Washstone (experimental)

> **UNAUDITED, AI-GENERATED CRYPTOGRAPHY.** Everything under `src/washstone/`, its tests and this
> document were written by an AI model (Claude) and have **not** been reviewed by a cryptographer or
> Bitcoin Core reviewer. The curves are **deliberately weak**. Do not protect funds you cannot afford
> to lose with them, and do not assume the code is correct, safe or consensus-ready. Independent
> scrutiny is required before any use beyond experimentation.

Washstone adds two weak curves, `secp160k1` and `secp192k1`, to tapscript so that "canary" outputs
can warn of an ECC break. It is released into the public domain (see `src/washstone/UNLICENSE`);
upstream Bitcoin Core remains MIT.

## Activation

`DEPLOYMENT_WASHSTONE` is a buried deployment. It is **active from genesis on regtest only**; on
mainnet, testnet3, testnet4 and signet its height is `INT_MAX` (never). Override on regtest with
`-testactivationheight=washstone@<height>`. Before activation, public keys of 21 and 25 bytes keep
their BIP 342 meaning: unknown key types whose signature checks succeed.

## Keys and signatures

| Curve | Pubkey | Signature | Cost vs. normal sigop |
| --- | --- | --- | --- |
| `secp160k1` | 21 bytes (`02`/`03` + x) | 41 bytes: `R.x` (20) `s` (21) | 5x validation weight |
| `secp192k1` | 25 bytes (`02`/`03` + x) | 48 bytes: `R.x` (24) `s` (24) | 5x validation weight |

As in BIP 341, one optional trailing `hash_type` byte (never `SIGHASH_DEFAULT`) may follow the
signature; the message is the tapscript signature hash. An empty signature is "valid but false", as
for other tapscript keys.

Verification is BIP-340 shaped. With `tag = SHA256("WASHSTONE/<curve>/challenge")`:

    e = int(SHA256(tag || tag || R.x || pubkey || msg32)) mod n
    accept iff s < n, R.x < p, and  s*G - e*P  has an even y coordinate and x == R.x

Curve parameters are from SEC 2 (secp160k1 is only in SEC 2 v1.0; v2.0 dropped it) and were
cross-checked against OpenSSL.

## Validation weight

BIP 342 budgets validation weight as witness size + 50, at 50 per signature. Weak signatures cost
5x (`WASHSTONE_VALIDATION_WEIGHT_MULTIPLIER`), so a spend with one weak signature needs at least
200 bytes of witness. Measured on one machine: libsecp256k1 Schnorr verify 24.5 us, secp160k1 83 us,
secp192k1 100 us (3.4x to 4.1x). The multiplier must be re-benchmarked on reference hardware.

## Testing

- `src/test/washstone_tests.cpp`: vectors, curve-size selection, interpreter gating and weight.
- `test/washstone/`: independent Python reference (`reference.py`), vector generator
  (`gen_vectors.py`), randomized differential test (`fuzz_diff.py`) and an OpenSSL cross-check
  (`xcheck.py`).
- `test/functional/feature_washstone.py`: end-to-end spends with real sighashes, mempool and
  consensus rejection, and pre-activation behaviour.

Known limitations: not constant time (verification only handles public data); no signing code in
C++; no hardware benchmarks; no formal review; the public-bounty keys are not yet specified.
