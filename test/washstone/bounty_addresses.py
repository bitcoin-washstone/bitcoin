#!/usr/bin/env python3
"""Canonical Washstone bounty outputs. UNAUDITED, AI-GENERATED.

The bounty public keys are DECLARED, not derived: hand-picked leetspeak-flavoured x-coordinates that
lie on the curve. Nobody generated them from a private key and the authors do not know one, but that
cannot be proven (a hash-derived or rigid key could be). Whoever solves the discrete logarithm of the
key can sweep the output.

Each bounty is a P2TR output with
  - internal key: the BIP-341 NUMS point H (provably no key-path spend), and
  - one leaf (version 0xc0): <bounty_pubkey> OP_CHECKSIG
so the funds can only move through the weak-curve signature check.

This prints REGTEST addresses only. Do NOT fund any mainnet/signet equivalent before the soft fork is
active there: until activation, 21- and 25-byte public keys are "unknown key types" whose signature
checks always succeed (BIP 342), so anyone can take the coins.
"""
import os, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here); sys.path.insert(0, os.path.join(here, "..", "functional"))
from reference import Curve
from test_framework.address import program_to_witness
from test_framework.script import CScript, OP_CHECKSIG, taproot_construct

H = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")  # BIP-341 NUMS point

BOUNTY_PUBKEYS = {
    "secp160k1": bytes.fromhex("021337c0dec0ffee00ba5eba11deadc0de0ff1ce01"),
    "secp192k1": bytes.fromhex("021337c0dec0ffee00ba5eba11deadc0de0ff1ce005eed1e55"),
}

def bounty_output(name):
    pub = BOUNTY_PUBKEYS[name]
    assert Curve(name).parse_pub(pub) is not None, "bounty key is not on the curve"
    leaf = CScript([pub, OP_CHECKSIG])
    return leaf, taproot_construct(H, [("bounty", leaf)])

if __name__ == "__main__":
    for name in BOUNTY_PUBKEYS:
        leaf, info = bounty_output(name)
        print(name)
        print("  pubkey      ", BOUNTY_PUBKEYS[name].hex())
        print("  leaf script ", bytes(leaf).hex())
        print("  scriptPubKey", bytes(info.scriptPubKey).hex())
        print("  regtest addr", program_to_witness(1, info.scriptPubKey[2:], main=False))
