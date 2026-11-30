"""Tests for Base58 encoding and pure-Python Ed25519 PDA derivation."""

from __future__ import annotations

import hashlib
import unittest

from pumpfun_pumpswap_codec import (
    PUMPFUN_PROGRAM_ID,
    PUMPSWAP_PROGRAM_ID,
    WSOL_MINT,
    b58decode,
    b58encode,
    derive_canonical_pool_creator,
    find_program_address,
    is_on_ed25519_curve,
    is_valid_pubkey,
)


class TestBase58AndPda(unittest.TestCase):
    def test_base58_roundtrip_and_leading_zeros(self) -> None:
        for payload in (
            b"\x00" * 32,
            b"\x00\x00\x01\x02\x03",
            b"\xff" * 32,
            b58decode(PUMPFUN_PROGRAM_ID),
            b58decode(WSOL_MINT),
        ):
            encoded = b58encode(payload)
            self.assertEqual(b58decode(encoded), payload)

    def test_pubkey_validation(self) -> None:
        self.assertTrue(is_valid_pubkey(PUMPFUN_PROGRAM_ID))
        self.assertTrue(is_valid_pubkey(PUMPSWAP_PROGRAM_ID))
        self.assertTrue(is_valid_pubkey(WSOL_MINT))
        self.assertFalse(is_valid_pubkey("not-a-valid-key"))
        self.assertFalse(is_valid_pubkey("0OIl" * 10))
        self.assertFalse(is_valid_pubkey(""))

    def test_on_curve_zero_point_sign_rule(self) -> None:
        # y = 1 (little-endian 0x01, 0x00*31) has x = 0: valid with sign=0, invalid with sign=1.
        y_one_pos = b"\x01" + b"\x00" * 31
        y_one_neg = b"\x01" + b"\x00" * 30 + b"\x80"
        self.assertTrue(is_on_ed25519_curve(y_one_pos))
        self.assertFalse(is_on_ed25519_curve(y_one_neg))

    def test_pda_matches_solders_when_available(self) -> None:
        try:
            from solders.pubkey import Pubkey
        except ImportError:
            self.skipTest("solders not installed")

        pump_pk = Pubkey.from_string(PUMPFUN_PROGRAM_ID)
        for i in range(50):
            mint_bytes = hashlib.sha256(f"mint-{i}".encode()).digest()
            mint_b58 = b58encode(mint_bytes)
            got_addr, got_bump = derive_canonical_pool_creator(mint_b58)
            exp_pk, exp_bump = Pubkey.find_program_address(
                [b"pool-authority", mint_bytes], pump_pk
            )
            self.assertEqual((got_addr, got_bump), (str(exp_pk), exp_bump))

        # Also cross-check arbitrary seeds under PumpSwap program ID.
        amm_pk = Pubkey.from_string(PUMPSWAP_PROGRAM_ID)
        for i in range(25):
            seed = hashlib.sha256(f"seed-{i}".encode()).digest()
            got_addr, got_bump = find_program_address(
                [b"pool", seed], PUMPSWAP_PROGRAM_ID
            )
            exp_pk, exp_bump = Pubkey.find_program_address([b"pool", seed], amm_pk)
            self.assertEqual((got_addr, got_bump), (str(exp_pk), exp_bump))


if __name__ == "__main__":
    unittest.main()
