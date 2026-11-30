"""Tests for exact integer PumpSwap AMM quote, fee-tier, and impact arithmetic."""

from __future__ import annotations

import base64
import struct
import unittest

from pumpfun_pumpswap_codec import (
    PUMP_FEES_PROGRAM_ID,
    PUMPSWAP_FEE_CONFIG,
    PUMPSWAP_GLOBAL_CONFIG,
    PUMPSWAP_PROGRAM_ID,
    SPL_TOKEN_PROGRAM_ID,
    WSOL_MINT,
    PoolState,
    b58decode,
    b58encode,
    ceil_bps,
    compute_fee_rates,
    derive_canonical_pool_creator,
    quote_buy_exact_base_out,
    quote_buy_exact_quote_in,
    quote_from_rpc_accounts,
    quote_sell_base_in,
)
from pumpfun_pumpswap_codec.constants import (
    DISABLE_BUY_BIT,
    DISABLE_SELL_BIT,
    FEE_CONFIG_DISCRIMINATOR,
    PUMPSWAP_GLOBAL_CONFIG_DISCRIMINATOR,
    PUMPSWAP_POOL_DISCRIMINATOR,
)


def _pk(seed: int) -> bytes:
    return bytes([(seed + i) % 256 for i in range(32)])


class TestAmmMath(unittest.TestCase):
    def test_ceil_bps_rounding(self) -> None:
        self.assertEqual(ceil_bps(0, 25), 0)
        self.assertEqual(ceil_bps(1, 1), 1)
        self.assertEqual(ceil_bps(10_000, 25), 25)
        self.assertEqual(ceil_bps(10_001, 25), 26)

    def test_sell_quote_exact_math_and_guards(self) -> None:
        state = PoolState(
            base_reserve=1_000_000_000,
            real_quote_reserve=50_000_000_000,  # 50 SOL
            virtual_quote_reserve=0,
            lp_fee_bps=20,
            protocol_fee_bps=5,
            creator_fee_bps=5,
            creator_active=True,
        )
        res = quote_sell_base_in(state, 1_000_000)
        self.assertEqual(res["status"], "ok")
        # gross = 50e9 * 1e6 // (1e9 + 1e6) = 49_950_049
        self.assertEqual(res["internal_gross_quote"], 49_950_049)
        self.assertEqual(res["lp_fee"], ceil_bps(49_950_049, 20))
        self.assertEqual(res["protocol_fee"], ceil_bps(49_950_049, 5))
        self.assertEqual(res["creator_fee"], ceil_bps(49_950_049, 5))
        self.assertEqual(
            res["user_quote_out"],
            res["internal_gross_quote"] - res["lp_fee"] - res["protocol_fee"] - res["creator_fee"],
        )

        # Disabled sell flag rejects cleanly
        disabled = PoolState(
            base_reserve=1_000_000_000,
            real_quote_reserve=50_000_000_000,
            virtual_quote_reserve=0,
            lp_fee_bps=20,
            protocol_fee_bps=5,
            creator_fee_bps=5,
            disable_flags=DISABLE_SELL_BIT,
        )
        self.assertEqual(quote_sell_base_in(disabled, 1_000_000)["reason_codes"], ["sell_disabled"])

        # Virtual reserves larger than real reserves can trigger insufficient_real_quote_reserve
        virtual_heavy = PoolState(
            base_reserve=1_000_000,
            real_quote_reserve=100,
            virtual_quote_reserve=100_000_000,
            lp_fee_bps=20,
            protocol_fee_bps=5,
            creator_fee_bps=5,
        )
        insuff = quote_sell_base_in(virtual_heavy, 500_000)
        self.assertEqual(insuff["status"], "rejected")
        self.assertEqual(insuff["reason_codes"], ["insufficient_real_quote_reserve"])

    def test_buy_exact_quote_in_and_exact_base_out(self) -> None:
        state = PoolState(
            base_reserve=1_000_000_000_000,
            real_quote_reserve=100_000_000_000,  # 100 SOL
            virtual_quote_reserve=0,
            lp_fee_bps=20,
            protocol_fee_bps=5,
            creator_fee_bps=5,
            creator_active=True,
        )
        buy_in = quote_buy_exact_quote_in(state, 100_000_000, max_impact_bps=100)
        self.assertEqual(buy_in["status"], "ok")
        self.assertGreater(buy_in["base_out"], 0)
        self.assertGreaterEqual(buy_in["budget_remainder"], 0)
        self.assertTrue(buy_in["impact"]["within_limit"])

        # Round-trip sell of the bought base yields strictly less than 0.1 SOL (fees + spread)
        sell_back = quote_sell_base_in(state, buy_in["base_out"])
        self.assertEqual(sell_back["status"], "ok")
        self.assertLess(sell_back["user_quote_out"], 100_000_000)

        # Exact base out
        buy_out = quote_buy_exact_base_out(state, buy_in["base_out"])
        self.assertEqual(buy_out["status"], "ok")
        self.assertLessEqual(buy_out["gross_quote_in"], 100_000_000)

        # Buy disabled flag
        buy_disabled = PoolState(
            base_reserve=state.base_reserve,
            real_quote_reserve=state.real_quote_reserve,
            virtual_quote_reserve=0,
            lp_fee_bps=20,
            protocol_fee_bps=5,
            creator_fee_bps=5,
            disable_flags=DISABLE_BUY_BIT,
        )
        self.assertEqual(
            quote_buy_exact_quote_in(buy_disabled, 100_000_000)["reason_codes"],
            ["buy_disabled"],
        )

    def test_fee_tier_canonical_vs_flat_and_mayhem_override(self) -> None:
        base_mint = b58encode(_pk(7))
        canonical_creator, _ = derive_canonical_pool_creator(base_mint)
        fee_cfg = {
            "flat_fees": {"lp_fee_bps": 25, "protocol_fee_bps": 10, "creator_fee_bps": 0},
            "fee_tiers": [
                {
                    "market_cap_lamports_threshold": 0,
                    "fees": {"lp_fee_bps": 20, "protocol_fee_bps": 5, "creator_fee_bps": 5},
                },
                {
                    "market_cap_lamports_threshold": 100_000_000_000,
                    "fees": {"lp_fee_bps": 10, "protocol_fee_bps": 3, "creator_fee_bps": 2},
                },
            ],
        }
        global_cfg = {"creator_fee_configurable": True}

        # Canonical pool in tier 2 + creator override applied
        pool_canon = {
            "base_mint": base_mint,
            "creator": canonical_creator,
            "is_mayhem_mode": False,
            "creator_fee_bps": 42,
        }
        res = compute_fee_rates(
            pool_canon,
            global_cfg,
            fee_cfg,
            base_supply=1_000_000,
            base_reserve=500_000,
            real_quote_reserve=60_000_000_000,
            virtual_quote_reserve=0,
        )
        self.assertTrue(res["is_canonical_pool"])
        self.assertEqual(res["selected_tier_threshold"], 100_000_000_000)
        self.assertTrue(res["creator_override_applied"])
        self.assertEqual(
            res["rates"],
            {"lp_fee_bps": 10, "protocol_fee_bps": 3, "creator_fee_bps": 42},
        )

        # Non-canonical pool uses flat_fees
        pool_noncanon = {
            "base_mint": base_mint,
            "creator": b58encode(_pk(99)),
            "is_mayhem_mode": False,
            "creator_fee_bps": 0,
        }
        res_flat = compute_fee_rates(
            pool_noncanon,
            {"creator_fee_configurable": False},
            fee_cfg,
            base_supply=1_000_000,
            base_reserve=500_000,
            real_quote_reserve=60_000_000_000,
            virtual_quote_reserve=0,
        )
        self.assertFalse(res_flat["is_canonical_pool"])
        self.assertEqual(res_flat["rates"]["lp_fee_bps"], 25)

        # Mayhem mode forces supply_basis = 10**15
        pool_mayhem = {**pool_canon, "is_mayhem_mode": True, "creator_fee_bps": 0}
        res_mayhem = compute_fee_rates(
            pool_mayhem,
            global_cfg,
            fee_cfg,
            base_supply=10,
            base_reserve=1_000_000_000,
            real_quote_reserve=1_000_000,
            virtual_quote_reserve=0,
        )
        self.assertEqual(res_mayhem["supply_basis_raw"], 10**15)

    def test_end_to_end_quote_from_rpc_accounts(self) -> None:
        pool_addr = b58encode(_pk(1))
        base_mint_addr = b58encode(_pk(2))
        base_vault_addr = b58encode(_pk(3))
        quote_vault_addr = b58encode(_pk(4))
        creator_addr, _ = derive_canonical_pool_creator(base_mint_addr)

        def rpc_obj(owner: str, raw: bytes) -> dict:
            return {
                "owner": owner,
                "lamports": 2_000_000,
                "executable": False,
                "space": len(raw),
                "data": [base64.b64encode(raw).decode("ascii"), "base64"],
            }

        pool_bytes = (
            PUMPSWAP_POOL_DISCRIMINATOR
            + bytes([254])
            + struct.pack("<H", 0)
            + b58decode(creator_addr)
            + b58decode(base_mint_addr)
            + b58decode(WSOL_MINT)
            + _pk(20)
            + b58decode(base_vault_addr)
            + b58decode(quote_vault_addr)
            + struct.pack("<Q", 1_000_000)
            + _pk(21)  # non-zero coin_creator
            + b"\x00\x00"  # mayhem=False, cashback=False
            + (0).to_bytes(16, "little", signed=True)  # virtual_quote_reserves (i128)
            + struct.pack("<Q", 0)  # creator_fee_bps
            + b"\x00\x00"  # can_edit=False, is_holder_reward=False
        )
        gc_bytes = bytearray(PUMPSWAP_GLOBAL_CONFIG_DISCRIMINATOR)
        gc_bytes += _pk(30) + struct.pack("<QQB", 20, 5, 0)
        for i in range(8):
            gc_bytes += _pk(40 + i)
        gc_bytes += struct.pack("<Q", 5) + _pk(50) + _pk(51) + _pk(52) + b"\x00"
        for i in range(7):
            gc_bytes += _pk(60 + i)
        gc_bytes += b"\x00"
        for i in range(8):
            gc_bytes += _pk(70 + i)
        gc_bytes += struct.pack("<Q", 0) + _pk(80) + b"\x00\x00" + struct.pack("<Q", 0)

        fc_bytes = bytearray(FEE_CONFIG_DISCRIMINATOR)
        fc_bytes += bytes([255]) + _pk(90) + struct.pack("<QQQ", 20, 5, 5)
        fc_bytes += struct.pack("<I", 1) + (0).to_bytes(16, "little") + struct.pack("<QQQ", 20, 5, 5)
        fc_bytes += struct.pack("<I", 0) + struct.pack("<QQQ", 20, 5, 5)
        fc_bytes += b"\x00" * (4097 - len(fc_bytes))

        def mint_bytes(decimals: int, supply: int) -> bytes:
            return (
                struct.pack("<I", 0)
                + b"\x00" * 32
                + struct.pack("<Q", supply)
                + bytes([decimals, 1])
                + struct.pack("<I", 0)
                + b"\x00" * 32
            )

        def vault_bytes(mint_b58: str, amount: int, native: bool) -> bytes:
            return (
                b58decode(mint_b58)
                + b58decode(pool_addr)
                + struct.pack("<Q", amount)
                + struct.pack("<I", 0)
                + b"\x00" * 32
                + bytes([1])
                + struct.pack("<IQ", 1 if native else 0, 2_039_280 if native else 0)
                + struct.pack("<Q", 0)
                + struct.pack("<I", 0)
                + b"\x00" * 32
            )

        roles = {
            "pool": pool_addr,
            "base_vault": base_vault_addr,
            "quote_vault": quote_vault_addr,
            "base_mint": base_mint_addr,
            "quote_mint": WSOL_MINT,
            "global_config": PUMPSWAP_GLOBAL_CONFIG,
            "fee_config": PUMPSWAP_FEE_CONFIG,
        }
        rpc_accounts = {
            pool_addr: rpc_obj(PUMPSWAP_PROGRAM_ID, pool_bytes),
            base_vault_addr: rpc_obj(SPL_TOKEN_PROGRAM_ID, vault_bytes(base_mint_addr, 1_000_000_000, False)),
            quote_vault_addr: rpc_obj(SPL_TOKEN_PROGRAM_ID, vault_bytes(WSOL_MINT, 50_000_000_000, True)),
            base_mint_addr: rpc_obj(SPL_TOKEN_PROGRAM_ID, mint_bytes(6, 1_000_000_000_000)),
            WSOL_MINT: rpc_obj(SPL_TOKEN_PROGRAM_ID, mint_bytes(9, 1_000_000_000_000)),
            PUMPSWAP_GLOBAL_CONFIG: rpc_obj(PUMPSWAP_PROGRAM_ID, bytes(gc_bytes)),
            PUMPSWAP_FEE_CONFIG: rpc_obj(PUMP_FEES_PROGRAM_ID, bytes(fc_bytes)),
        }
        out = quote_from_rpc_accounts(roles, rpc_accounts)
        self.assertEqual(out["status"], "ok")
        self.assertTrue(out["fee_lookup"]["is_canonical_pool"])
        self.assertEqual(out["quote"]["base_in"], 1_000_000)
        self.assertEqual(out["quote"]["internal_gross_quote"], 49_950_049)


if __name__ == "__main__":
    unittest.main()
