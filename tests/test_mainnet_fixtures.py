"""End-to-end decoding tests against retained Solana mainnet fixtures."""

from __future__ import annotations

import json
import pathlib
import unittest

from pumpfun_pumpswap_codec import (
    OPAQUE_TAIL_DECODE_STATUS,
    WSOL_MINT,
    classify_pumpswap_actor,
    decode_instruction_arguments,
    decode_rpc_account,
    decode_transaction_anchor_events,
    derive_canonical_pool_creator,
    flatten_transaction_instructions,
)

FIXTURES_DIR = pathlib.Path(__file__).resolve().parent / "fixtures"


class TestMainnetFixtures(unittest.TestCase):
    def test_mainnet_opaque_tail_wires(self) -> None:
        wires = json.loads(
            (FIXTURES_DIR / "mainnet_opaque_tail_wires.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(wires), 16)
        for item in wires:
            raw = bytes.fromhex(item["instruction_data_hex"])
            res = decode_instruction_arguments(item["program_id"], raw)
            self.assertEqual(res["decode_status"], OPAQUE_TAIL_DECODE_STATUS)
            self.assertEqual(res["instruction_name"], item["instruction_name"])
            self.assertEqual(res["program_label"], item["program_label"])
            self.assertEqual(
                res["opaque_trailing_bytes_hex"], item["expected_opaque_tail_hex"]
            )
            self.assertFalse(res["canonical_encoding"])

            # Strict mode rejects every opaque-tail wire with borsh_trailing_bytes
            strict = decode_instruction_arguments(
                item["program_id"], raw, allow_opaque_tail=False
            )
            self.assertEqual(strict["decode_status"], "error")
            self.assertEqual(strict["reason_codes"], ["borsh_trailing_bytes"])

    def test_mainnet_transactions_flatten_events_and_actors(self) -> None:
        txs = {
            item["label"]: item
            for item in json.loads(
                (FIXTURES_DIR / "mainnet_transactions.json").read_text(encoding="utf-8")
            )
        }
        self.assertEqual(len(txs), 3)

        # 1. Pump.fun sell + TradeEvent
        pf_tx = txs["pumpfun_sell_with_trade_event"]["transaction"]
        pf_flat = flatten_transaction_instructions(pf_tx)
        pf_ix_names = {
            ix["instruction_name"]
            for ix in pf_flat["instructions"]
            if ix["recognition_status"] == "recognized"
        }
        self.assertIn("sell", pf_ix_names)

        pf_evs = decode_transaction_anchor_events(pf_tx)
        self.assertEqual(pf_evs["status"], "decoded")
        self.assertTrue(
            any(
                ev["event_name"] == "TradeEvent"
                and ev["decoded_fields"]["is_buy"] is False
                for ev in pf_evs["events"]
            )
        )

        # 2. PumpSwap buy_exact_quote_in + BuyEvent -> user_buy candidate
        buy_tx = txs["pumpswap_buy_exact_quote_in_with_buy_event"]["transaction"]
        buy_flat = flatten_transaction_instructions(buy_tx)
        buy_ix = next(
            ix
            for ix in buy_flat["instructions"]
            if ix["program_label"] == "pumpswap"
            and ix["instruction_name"] == "buy_exact_quote_in"
        )
        self.assertEqual(buy_ix["argument_decode"]["decode_status"], "decoded")

        buy_evs = decode_transaction_anchor_events(buy_tx)
        # Mainnet tx emits both BuyEvent and a secondary non-trade CPI event
        # outside the core trade subset, demonstrating fail-closed surfacing.
        self.assertEqual(buy_evs["status"], "decoded_with_errors")
        self.assertEqual(buy_evs["reason_codes"], ["event_not_recognized"])
        buy_ev = next(ev for ev in buy_evs["events"] if ev["event_name"] == "BuyEvent")
        self.assertEqual(buy_ev["decode_status"], "decoded")
        actor = classify_pumpswap_actor(instruction_decode=buy_ix, event_decode=buy_ev)
        self.assertEqual(actor["classification_status"], "classified")
        self.assertEqual(actor["economic_action"], "user_buy")
        self.assertTrue(actor["is_user_trade"])

        # 3. PumpSwap sell + SellEvent -> user_sell candidate
        sell_tx = txs["pumpswap_sell_with_sell_event"]["transaction"]
        sell_flat = flatten_transaction_instructions(sell_tx)
        sell_ix = next(
            ix
            for ix in sell_flat["instructions"]
            if ix["program_label"] == "pumpswap" and ix["instruction_name"] == "sell"
        )
        self.assertEqual(sell_ix["argument_decode"]["decode_status"], "decoded")

        sell_evs = decode_transaction_anchor_events(sell_tx)
        self.assertEqual(sell_evs["status"], "decoded")
        sell_ev = next(ev for ev in sell_evs["events"] if ev["event_name"] == "SellEvent")
        sell_actor = classify_pumpswap_actor(
            instruction_decode=sell_ix, event_decode=sell_ev
        )
        self.assertEqual(sell_actor["classification_status"], "classified")
        self.assertEqual(sell_actor["economic_action"], "user_sell")
        self.assertTrue(sell_actor["is_user_trade"])

    def test_mainnet_pool_accounts_and_canonical_pda_match(self) -> None:
        doc = json.loads(
            (FIXTURES_DIR / "mainnet_pool_accounts.json").read_text(encoding="utf-8")
        )
        decoded_count = 0
        missing_count = 0
        for entry in doc["accounts"]:
            res = decode_rpc_account(
                "pool", entry["address"], entry["account_info"], pool_layout="v271"
            )
            if entry["account_info"] is None:
                self.assertEqual(res["status"], "missing")
                missing_count += 1
                continue

            self.assertEqual(res["status"], "decoded")
            decoded_count += 1
            fields = res["fields"]
            self.assertEqual(fields["quote_mint"], WSOL_MINT)
            self.assertGreater(fields["virtual_quote_reserves"], 0)
            # 301-byte on-chain Pool account leaves 30 preserved trailing bytes past v271
            self.assertEqual(res["bytes_consumed"], 271)
            self.assertEqual(res["opaque_suffix"]["bytes"], 30)
            self.assertIn("opaque_trailing_bytes", res["warnings"])

            # Verify pure-Python PDA derivation matches real mainnet canonical pool creator!
            canonical_creator, _ = derive_canonical_pool_creator(fields["base_mint"])
            self.assertEqual(fields["creator"], canonical_creator)

        self.assertEqual(decoded_count, 3)
        self.assertEqual(missing_count, 1)


if __name__ == "__main__":
    unittest.main()
