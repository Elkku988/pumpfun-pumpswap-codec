"""Tests for Pump.fun & PumpSwap instruction, Anchor event, and actor decoding."""

from __future__ import annotations

import struct
import unittest

from pumpfun_pumpswap_codec import (
    ANCHOR_EVENT_CPI_TAG_HEX,
    OPAQUE_TAIL_DECODE_STATUS,
    PUMPFUN_PROGRAM_ID,
    PUMPSWAP_PROGRAM_ID,
    WSOL_MINT,
    b58decode,
    b58encode,
    classify_pumpswap_actor,
    decode_anchor_event,
    decode_instruction_arguments,
    decode_transaction_anchor_events,
    flatten_transaction_instructions,
    load_registry,
)


def _u64(v: int) -> bytes:
    return struct.pack("<Q", v)


def _i64(v: int) -> bytes:
    return struct.pack("<q", v)


def _i128(v: int) -> bytes:
    return v.to_bytes(16, "little", signed=True)


def _borsh_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("<I", len(raw)) + raw


def _pk(seed: int) -> bytes:
    return bytes([(seed + i) % 256 for i in range(32)])


class TestInstructionsAndEvents(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = load_registry()

    def test_registry_loads_expected_instructions_and_events(self) -> None:
        self.assertIsNotNone(self.registry.instruction_named(PUMPFUN_PROGRAM_ID, "buy"))
        self.assertIsNotNone(self.registry.instruction_named(PUMPFUN_PROGRAM_ID, "create_v2"))
        self.assertIsNotNone(self.registry.instruction_named(PUMPSWAP_PROGRAM_ID, "buy_exact_quote_in"))
        self.assertIsNotNone(self.registry.instruction_named(PUMPSWAP_PROGRAM_ID, "boost_buy_and_burn"))
        self.assertIsNotNone(self.registry.event_named(PUMPFUN_PROGRAM_ID, "TradeEvent"))
        self.assertIsNotNone(self.registry.event_named(PUMPSWAP_PROGRAM_ID, "BuyEvent"))
        self.assertIsNotNone(self.registry.event_named(PUMPSWAP_PROGRAM_ID, "BoostBuyAndBurnEvent"))

    def test_decode_pumpfun_buy_canonical_and_absent_option_bool(self) -> None:
        disc = bytes.fromhex("66063d1201daebea")
        # With trailing OptionBool present (True)
        wire_present = disc + _u64(1_000_000) + _u64(500_000) + b"\x01"
        res = decode_instruction_arguments(PUMPFUN_PROGRAM_ID, wire_present)
        self.assertEqual(res["decode_status"], "decoded")
        self.assertTrue(res["canonical_encoding"])
        self.assertEqual(res["decoded_args"]["amount"], 1_000_000)
        self.assertEqual(res["decoded_args"]["max_sol_cost"], 500_000)
        self.assertTrue(res["decoded_args"]["track_volume"]["wire_present"])
        self.assertIs(res["decoded_args"]["track_volume"]["value"], True)

        # Backwards-compatible omitted trailing OptionBool
        wire_omitted = disc + _u64(1_000_000) + _u64(500_000)
        res_omitted = decode_instruction_arguments(PUMPFUN_PROGRAM_ID, wire_omitted)
        self.assertEqual(res_omitted["decode_status"], "decoded")
        self.assertFalse(res_omitted["decoded_args"]["track_volume"]["wire_present"])
        self.assertIsNone(res_omitted["decoded_args"]["track_volume"]["value"])

    def test_opaque_tail_reclassification_vs_strict_boost(self) -> None:
        # Pump.fun sell with 2 unexpected trailing bytes -> decoded_with_opaque_tail
        sell_disc = bytes.fromhex("33e685a4017f83ad")
        wire = sell_disc + _u64(42) + _u64(10) + b"\xde\xad"
        res = decode_instruction_arguments(PUMPFUN_PROGRAM_ID, wire)
        self.assertEqual(res["decode_status"], OPAQUE_TAIL_DECODE_STATUS)
        self.assertFalse(res["canonical_encoding"])
        self.assertEqual(res["decoded_args"]["amount"], 42)
        self.assertEqual(res["opaque_trailing_bytes_hex"], "dead")
        self.assertEqual(res["opaque_trailing_byte_count"], 2)

        # Strict mode rejects trailing bytes
        strict = decode_instruction_arguments(
            PUMPFUN_PROGRAM_ID, wire, allow_opaque_tail=False
        )
        self.assertEqual(strict["decode_status"], "error")
        self.assertEqual(strict["reason_codes"], ["borsh_trailing_bytes"])

        # Boost instruction stays strict even when allow_opaque_tail=True
        boost_disc = bytes.fromhex("694406af000723a2")
        boost_wire = boost_disc + _u64(100) + _u64(50) + b"\x01"
        boost_res = decode_instruction_arguments(PUMPSWAP_PROGRAM_ID, boost_wire)
        self.assertEqual(boost_res["decode_status"], "error")
        self.assertEqual(boost_res["reason_codes"], ["borsh_trailing_bytes"])

    def test_decode_anchor_event_and_actor_classification(self) -> None:
        # Build a valid BoostBuyAndBurnEvent CPI payload
        cpi_tag = bytes.fromhex(ANCHOR_EVENT_CPI_TAG_HEX)
        event_disc = bytes.fromhex("3f451c16305cc2b9")
        event_payload = (
            cpi_tag
            + event_disc
            + _i64(1_760_000_000)
            + _pk(1)
            + _pk(2)
            + _pk(3)
            + _pk(4)
            + _u64(1_000)
            + _u64(990)
            + _u64(50_000)
            + _i128(-100)
            + _u64(10_000)
            + _u64(500_000)
            + _u64(250)
        )
        ev = decode_anchor_event(PUMPSWAP_PROGRAM_ID, event_payload)
        self.assertEqual(ev["decode_status"], "decoded")
        self.assertEqual(ev["event_name"], "BoostBuyAndBurnEvent")
        self.assertEqual(ev["decoded_fields"]["virtual_quote_reserves"], -100)
        self.assertEqual(ev["decoded_fields"]["base_amount_burned"], 50_000)

        # Event without parent instruction fails closed
        no_parent = classify_pumpswap_actor(instruction_decode=None, event_decode=ev)
        self.assertEqual(no_parent["classification_status"], "unclassified")
        self.assertEqual(no_parent["reason_codes"], ["event_without_parent_instruction"])

        # Same event paired with boost_buy_and_burn parent -> protocol_operator, not user trade
        boost_ix = decode_instruction_arguments(
            PUMPSWAP_PROGRAM_ID,
            bytes.fromhex("694406af000723a2") + _u64(1_000) + _u64(40_000),
        )
        actor = classify_pumpswap_actor(instruction_decode=boost_ix, event_decode=ev)
        self.assertEqual(actor["classification_status"], "classified")
        self.assertEqual(actor["actor_class"], "protocol_operator")
        self.assertFalse(actor["is_user_trade"])

        # Ordinary user buy instruction -> trader_candidate
        buy_ix = decode_instruction_arguments(
            PUMPSWAP_PROGRAM_ID,
            bytes.fromhex("c62e1552b4d9e870") + _u64(100_000) + _u64(10_000) + b"\x01",
        )
        user_actor = classify_pumpswap_actor(instruction_decode=buy_ix)
        self.assertEqual(user_actor["classification_status"], "classified")
        self.assertEqual(user_actor["actor_class"], "trader_candidate")
        self.assertTrue(user_actor["is_user_trade"])

    def test_flatten_transaction_and_decode_cpi_events(self) -> None:
        user_pk = b58encode(_pk(10))
        pool_pk = b58encode(_pk(11))
        boost_ix_b58 = b58encode(
            bytes.fromhex("694406af000723a2") + _u64(5_000) + _u64(100)
        )
        init_boost_ev_b58 = b58encode(
            bytes.fromhex(ANCHOR_EVENT_CPI_TAG_HEX)
            + bytes.fromhex("ae7c4af90451f611")
            + _i64(1_760_000_001)
            + _pk(1)
            + _pk(2)
            + _pk(3)
            + _i128(0)
            + _u64(42_000)
        )
        tx = {
            "transaction": {
                "message": {
                    "header": {
                        "numRequiredSignatures": 1,
                        "numReadonlySignedAccounts": 0,
                        "numReadonlyUnsignedAccounts": 1,
                    },
                    "accountKeys": [user_pk, pool_pk, PUMPSWAP_PROGRAM_ID],
                    "instructions": [
                        {
                            "programIdIndex": 2,
                            "accounts": [1, 0],
                            "data": boost_ix_b58,
                        }
                    ],
                }
            },
            "meta": {
                "loadedAddresses": {"writable": [WSOL_MINT], "readonly": []},
                "innerInstructions": [
                    {
                        "index": 0,
                        "instructions": [
                            {
                                "programIdIndex": 2,
                                "accounts": [],
                                "data": init_boost_ev_b58,
                                "stackHeight": 2,
                            }
                        ],
                    }
                ],
            },
        }
        flat = flatten_transaction_instructions(tx)
        self.assertEqual(len(flat["instructions"]), 2)
        self.assertEqual(flat["instructions"][0]["instruction_name"], "boost_buy_and_burn")
        self.assertEqual(flat["instructions"][1]["recognition_status"], "anchor_event_cpi")

        ev_res = decode_transaction_anchor_events(tx)
        self.assertEqual(ev_res["status"], "decoded")
        self.assertEqual(len(ev_res["events"]), 1)
        self.assertEqual(ev_res["events"][0]["event_name"], "InitBoostEvent")
        self.assertEqual(ev_res["events"][0]["decoded_fields"]["real_quote_reserves_after"], 42_000)


if __name__ == "__main__":
    unittest.main()
