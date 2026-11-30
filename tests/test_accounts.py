"""Tests for binary account decoders (Pump.fun, PumpSwap, SPL Token, Token-2022)."""

from __future__ import annotations

import base64
import struct
import unittest

from pumpfun_pumpswap_codec import (
    PUMP_FEES_PROGRAM_ID,
    PUMPSWAP_PROGRAM_ID,
    SPL_TOKEN_PROGRAM_ID,
    TOKEN_2022_PROGRAM_ID,
    WSOL_MINT,
    b58decode,
    b58encode,
    decode_bonding_curve,
    decode_fee_config,
    decode_global_config,
    decode_pool,
    decode_pump_global,
    decode_rpc_account,
    decode_spl_mint,
    decode_spl_token_account,
)
from pumpfun_pumpswap_codec.constants import (
    BONDING_CURVE_DISCRIMINATOR,
    FEE_CONFIG_DISCRIMINATOR,
    PUMP_GLOBAL_DISCRIMINATOR,
    PUMPSWAP_GLOBAL_CONFIG_DISCRIMINATOR,
    PUMPSWAP_POOL_DISCRIMINATOR,
)


def _pk(seed: int) -> bytes:
    return bytes([(seed + i) % 256 for i in range(32)])


def _build_bonding_curve() -> bytes:
    return (
        BONDING_CURVE_DISCRIMINATOR
        + struct.pack("<QQQQQ", 1_000, 2_000, 800, 1_500, 1_000_000)
        + b"\x00"  # complete = False
        + _pk(1)  # creator
        + b"\x01"  # is_mayhem_mode = True
        + b"\x00"  # is_cashback_coin = False
        + b58decode(WSOL_MINT)
    )


def _build_pool_v271(*, is_holder_reward: bool = False) -> bytes:
    return (
        PUMPSWAP_POOL_DISCRIMINATOR
        + bytes([254])  # pool_bump
        + struct.pack("<H", 0)  # index
        + _pk(1)  # creator
        + _pk(2)  # base_mint
        + b58decode(WSOL_MINT)  # quote_mint
        + _pk(3)  # lp_mint
        + _pk(4)  # pool_base_token_account
        + _pk(5)  # pool_quote_token_account
        + struct.pack("<Q", 999_999)  # lp_supply
        + _pk(6)  # coin_creator
        + b"\x00"  # is_mayhem_mode
        + b"\x00"  # is_cashback_coin
        + (12_345).to_bytes(16, "little", signed=True)  # virtual_quote_reserves (i128)
        + struct.pack("<Q", 50)  # creator_fee_bps
        + b"\x01"  # can_edit_creator_fee
        + (b"\x01" if is_holder_reward else b"\x00")
    )


def _build_fee_config(*, padded_size: int) -> bytes:
    def fees(lp: int, proto: int, creator: int) -> bytes:
        return struct.pack("<QQQ", lp, proto, creator)

    def tier(threshold: int, lp: int, proto: int, creator: int) -> bytes:
        return threshold.to_bytes(16, "little") + fees(lp, proto, creator)

    body = bytearray()
    body += FEE_CONFIG_DISCRIMINATOR
    body += bytes([255])  # bump
    body += _pk(9)  # admin
    body += fees(20, 5, 5)  # flat_fees
    # fee_tiers (2 tiers)
    body += struct.pack("<I", 2)
    body += tier(0, 20, 5, 5)
    body += tier(1_000_000_000, 15, 5, 0)
    # stable_fee_tiers (1 tier)
    body += struct.pack("<I", 1)
    body += tier(0, 10, 2, 0)
    # exotic_flat_fees
    body += fees(30, 10, 0)
    if padded_size > len(body):
        body += b"\x00" * (padded_size - len(body))
    return bytes(body)


def _build_spl_mint(*, decimals: int = 6, supply: int = 10**15) -> bytes:
    return (
        struct.pack("<I", 0)
        + b"\x00" * 32  # mint_authority = None
        + struct.pack("<Q", supply)
        + bytes([decimals, 1])  # decimals, is_initialized = True
        + struct.pack("<I", 0)
        + b"\x00" * 32  # freeze_authority = None
    )


def _build_spl_token_account(
    *, mint: bytes, owner: bytes, amount: int, is_native: bool = False
) -> bytes:
    return (
        mint
        + owner
        + struct.pack("<Q", amount)
        + struct.pack("<I", 0)
        + b"\x00" * 32  # delegate = None
        + bytes([1])  # state = initialized
        + struct.pack("<IQ", 1 if is_native else 0, 2_039_280 if is_native else 0)
        + struct.pack("<Q", 0)  # delegated_amount
        + struct.pack("<I", 0)
        + b"\x00" * 32  # close_authority = None
    )


class TestAccountDecoders(unittest.TestCase):
    def test_bonding_curve_decode_and_trailing_warning(self) -> None:
        raw = _build_bonding_curve()
        self.assertEqual(len(raw), 115)
        res = decode_bonding_curve(raw)
        self.assertEqual(res["status"], "decoded")
        self.assertEqual(res["fields"]["virtual_quote_reserves"], 2_000)
        self.assertTrue(res["fields"]["is_mayhem_mode"])
        self.assertEqual(res["fields"]["quote_mint"], WSOL_MINT)
        self.assertEqual(res["warnings"], [])

        # Trailing bytes are preserved explicitly
        res_tail = decode_bonding_curve(raw + b"\xaa\xbb")
        self.assertEqual(res_tail["status"], "decoded")
        self.assertEqual(res_tail["opaque_suffix"]["data_hex"], "aabb")
        self.assertIn("opaque_trailing_bytes", res_tail["warnings"])

    def test_pump_global_length_and_decode(self) -> None:
        body = bytearray(PUMP_GLOBAL_DISCRIMINATOR)
        body += b"\x01"  # initialized
        body += _pk(1) + _pk(2)  # authority, fee_recipient
        body += struct.pack("<QQQQQ", 1, 2, 3, 4, 100)
        body += _pk(3)  # withdraw_authority
        body += b"\x01" + struct.pack("<QQ", 10, 20)
        for i in range(7):
            body += _pk(10 + i)
        body += _pk(20) + _pk(21) + b"\x01" + _pk(22) + _pk(23) + b"\x00"
        for i in range(7):
            body += _pk(30 + i)
        body += b"\x00"
        for i in range(8):
            body += _pk(40 + i)
        body += struct.pack("<QQ", 5, 6) + b58decode(WSOL_MINT)
        self.assertEqual(len(body), 1045)
        res = decode_pump_global(bytes(body))
        self.assertEqual(res["status"], "decoded")
        self.assertTrue(res["fields"]["initialized"])
        self.assertEqual(res["fields"]["whitelisted_quote_mints"], [WSOL_MINT])

    def test_pool_v270_and_v271(self) -> None:
        v271 = _build_pool_v271(is_holder_reward=True)
        self.assertEqual(len(v271), 271)
        res271 = decode_pool(v271, layout="v271")
        self.assertEqual(res271["status"], "decoded")
        self.assertEqual(res271["fields"]["virtual_quote_reserves"], 12_345)
        self.assertTrue(res271["fields"]["is_holder_reward"])
        self.assertIn("holder_reward_pool_fee_semantics_unmodeled", res271["warnings"])

        v270 = v271[:270]
        res270 = decode_pool(v270, layout="v270")
        self.assertEqual(res270["status"], "decoded")
        self.assertNotIn("is_holder_reward", res270["fields"])
        self.assertIn("is_holder_reward_absent_from_v270_schema", res270["warnings"])

    def test_fee_config_three_allocation_gates(self) -> None:
        for size, expected_version, has_stable, has_exotic in (
            (2512, "pre_stable", False, False),
            (4073, "post_stable", True, False),
            (4097, "post_exotic", True, True),
        ):
            res = decode_fee_config(_build_fee_config(padded_size=size))
            self.assertEqual(res["status"], "decoded")
            self.assertEqual(res["fee_version"], expected_version)
            self.assertEqual(len(res["fields"]["fee_tiers"]), 2)
            self.assertEqual(res["fields"]["stable_fee_tiers"] is not None, has_stable)
            self.assertEqual(res["fields"]["exotic_flat_fees"] is not None, has_exotic)

        # Below minimum allocation fails closed as partial
        short = decode_fee_config(_build_fee_config(padded_size=0))
        self.assertEqual(short["status"], "partial")
        self.assertIn("fee_config_allocation_below_minimum_2512", short["structural_issues"])

        # Non-allocation-gated mode decodes compact bodies cleanly
        compact = decode_fee_config(
            _build_fee_config(padded_size=0), allocation_gated=False
        )
        self.assertEqual(compact["status"], "decoded")
        self.assertEqual(compact["fields"]["exotic_flat_fees"]["lp_fee_bps"], 30)

    def test_token_2022_mint_and_account_tlv_and_multisig_collision(self) -> None:
        # Token-2022 mint with MetadataPointer (18, 64B) + TokenMetadata (19, 8B)
        mint_body = (
            _build_spl_mint()
            + b"\x00" * 83  # zero padding bytes 82..165
            + bytes([1])  # AccountType::Mint = 1
            + struct.pack("<HH", 18, 64)
            + b"\x11" * 64
            + struct.pack("<HH", 19, 8)
            + b"\x22" * 8
        )
        res = decode_spl_mint(mint_body, owner=TOKEN_2022_PROGRAM_ID)
        self.assertEqual(res["status"], "decoded")
        self.assertTrue(res["base_fields_qualified"])
        self.assertTrue(res["extension_structure_qualified"])
        ext_ids = [e["type_id"] for e in res["token_2022"]["extensions"]]
        self.assertEqual(ext_ids, [18, 19])

        # Token-2022 token account with ImmutableOwner (7, 0B)
        acc_body = (
            _build_spl_token_account(mint=_pk(2), owner=_pk(3), amount=777)
            + bytes([2])  # AccountType::Account = 2
            + struct.pack("<HH", 7, 0)
        )
        acc_res = decode_spl_token_account(acc_body, owner=TOKEN_2022_PROGRAM_ID)
        self.assertEqual(acc_res["status"], "decoded")
        self.assertEqual(acc_res["fields"]["amount_raw"], 777)
        self.assertEqual(acc_res["token_2022"]["extensions"][0]["type_name"], "immutable_owner")

        # 355-byte Token-2022 multisig length collision is explicitly rejected
        collision = decode_spl_mint(b"\x00" * 355, owner=TOKEN_2022_PROGRAM_ID)
        self.assertEqual(collision["status"], "malformed")
        self.assertIn("token_2022_multisig_length_collision", collision["structural_issues"])

    def test_decode_rpc_account_envelope(self) -> None:
        pool_bytes = _build_pool_v271()
        addr = b58encode(_pk(50))
        info = {
            "owner": PUMPSWAP_PROGRAM_ID,
            "lamports": 1_000_000,
            "executable": False,
            "space": len(pool_bytes),
            "data": [base64.b64encode(pool_bytes).decode("ascii"), "base64"],
        }
        res = decode_rpc_account("pool", addr, info)
        self.assertEqual(res["status"], "decoded")
        self.assertEqual(res["fields"]["lp_supply"], 999_999)

        # Missing account returns status="missing"
        missing = decode_rpc_account("pool", addr, None)
        self.assertEqual(missing["status"], "missing")

        # Wrong owner fails closed
        bad_owner = decode_rpc_account("fee_config", addr, info)
        self.assertEqual(bad_owner["status"], "malformed")
        self.assertEqual(bad_owner["structural_issues"], ["account_owner_mismatch"])

        # GlobalConfig minimal decode check
        gc = bytearray(PUMPSWAP_GLOBAL_CONFIG_DISCRIMINATOR)
        gc += _pk(1)  # admin
        gc += struct.pack("<QQB", 20, 5, 0)  # lp, proto, disable_flags=0
        for i in range(8):
            gc += _pk(10 + i)
        gc += struct.pack("<Q", 5)  # coin_creator_fee_basis_points
        gc += _pk(20) + _pk(21) + _pk(22) + b"\x01"
        for i in range(7):
            gc += _pk(30 + i)
        gc += b"\x00"
        for i in range(8):
            gc += _pk(40 + i)
        gc += struct.pack("<Q", 0) + _pk(50) + b"\x01" + b"\x01" + struct.pack("<Q", 100)
        self.assertEqual(len(gc), 949)
        gc_res = decode_global_config(bytes(gc))
        self.assertEqual(gc_res["status"], "decoded")
        self.assertTrue(gc_res["fields"]["creator_fee_configurable"])


if __name__ == "__main__":
    unittest.main()
