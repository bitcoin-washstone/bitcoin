#!/usr/bin/env python3
# Washstone additions are released into the public domain under the Unlicense.
# You may use them however you want. (Upstream Bitcoin Core remains MIT; see COPYING.)
"""Test Washstone weak-curve (secp160k1 / secp192k1) canary spends in tapscript.

UNAUDITED, AI-GENERATED CRYPTOGRAPHY TEST. The signatures are produced by the
independent Python reference in test/washstone/reference.py.

Checks, for both curves:
  - a valid weak-curve signature spends a P2TR script-path output when Washstone is active;
  - a corrupted or garbage signature is rejected by the mempool;
  - a block containing a garbage signature is rejected by consensus while Washstone is active;
  - before activation (-testactivationheight=washstone@N) a *garbage* signature in a block is
    valid, because unknown public key sizes are anyone-can-spend in BIP 342.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "washstone"))
from reference import Curve  # noqa: E402

from test_framework.blocktools import add_witness_commitment, create_block
from test_framework.key import generate_privkey, compute_xonly_pubkey
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import (
    CScript,
    OP_CHECKSIG,
    OP_DROP,
    SIGHASH_DEFAULT,
    TaprootSignatureHash,
    taproot_construct,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

AMOUNT = 100_000
FEE = 1_000


class WashstoneTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-acceptnonstdtxn=1"]]

    def make_spend(self, wallet, curve_name, d, k, *, corrupt=False, garbage=False):
        """Fund a P2TR output whose only leaf is `<weak pubkey> OP_CHECKSIG` and build a spend of it."""
        curve = Curve(curve_name)
        weak_pub = curve.pubkey(d)
        # Padding: a weak signature costs 5x the usual validation weight, so the witness must be >= 200 bytes.
        leaf = CScript([bytes(160), OP_DROP, weak_pub, OP_CHECKSIG])
        internal, _ = compute_xonly_pubkey(generate_privkey())
        info = taproot_construct(internal, [("weak", leaf)])
        funding = wallet.send_to(from_node=self.nodes[0], scriptPubKey=info.scriptPubKey, amount=AMOUNT)
        self.generate(self.nodes[0], 1)
        spend = CTransaction()
        spend.vin = [CTxIn(COutPoint(int(funding["txid"], 16), funding["sent_vout"]), nSequence=0)]
        spend.vout = [CTxOut(AMOUNT - FEE, CScript([bytes(20)]))]  # padded so the tx passes the 65-byte minimum
        spent = [CTxOut(AMOUNT, info.scriptPubKey)]
        msg = TaprootSignatureHash(spend, spent, SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=leaf, codeseparator_pos=0xFFFFFFFF)
        sig = curve.sign(d, msg, k)
        if corrupt:
            sig = bytes([sig[0] ^ 1]) + sig[1:]
        if garbage:
            sig = b"\xab" * len(sig)
        leaf_info = info.leaves["weak"]
        control = bytes([leaf_info.version + info.negflag]) + info.internal_pubkey + leaf_info.merklebranch
        spend.wit.vtxinwit = [CTxInWitness()]
        spend.wit.vtxinwit[0].scriptWitness.stack = [sig, bytes(leaf), control]
        return spend

    def submit_block_with(self, tx):
        """Mine a block containing `tx` and submit it directly (bypassing mempool policy)."""
        node = self.nodes[0]
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        block = create_block(tmpl=tmpl, txlist=[tx])
        add_witness_commitment(block)
        block.solve()
        return node.submitblock(block.serialize().hex())

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, 120)

        self.log.info("Washstone is active on regtest from genesis")
        for curve_name, d, k in (("secp160k1", 0xC0FFEE, 0xBADC0DE), ("secp192k1", 0xDECAF, 0xFEED5)):
            self.log.info(f"{curve_name}: a valid signature is accepted")
            tx = self.make_spend(wallet, curve_name, d, k)
            txid = node.sendrawtransaction(tx.serialize().hex())
            blockhash = self.generate(node, 1)[0]
            assert txid in node.getblock(blockhash)["tx"]

            self.log.info(f"{curve_name}: a corrupted signature is rejected")
            bad = self.make_spend(wallet, curve_name, d, k, corrupt=True)
            assert_raises_rpc_error(-26, "Invalid Schnorr signature", node.sendrawtransaction, bad.serialize().hex())

            self.log.info(f"{curve_name}: a garbage signature is rejected")
            junk = self.make_spend(wallet, curve_name, d, k, garbage=True)
            assert_raises_rpc_error(-26, "Invalid Schnorr signature", node.sendrawtransaction, junk.serialize().hex())

        self.log.info("Consensus: a block containing a garbage weak signature is rejected while Washstone is active")
        junk = self.make_spend(wallet, "secp160k1", 0xC0FFEE, 0xBADC0DE, garbage=True)
        assert_equal(self.submit_block_with(junk), "block-script-verify-flag-failed (Invalid Schnorr signature)")

        self.log.info("Before activation, unknown pubkey sizes remain anyone-can-spend (BIP 342)")
        self.restart_node(0, extra_args=["-acceptnonstdtxn=1", "-testactivationheight=washstone@100000"])
        junk = self.make_spend(wallet, "secp160k1", 0xC0FFEE, 0xBADC0DE, garbage=True)
        tip_before = node.getblockcount()
        assert_equal(self.submit_block_with(junk), None)
        assert_equal(node.getblockcount(), tip_before + 1)


if __name__ == "__main__":
    WashstoneTest(__file__).main()
