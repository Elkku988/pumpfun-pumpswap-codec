"""Pump.fun and PumpSwap instruction, Borsh argument, and Anchor Event-CPI decoder.

Features:
- Pure Python (stdlib only), driven by bundled pinned Anchor IDLs.
- Fail-closed decoding: malformed or truncated bytes produce structured reason
  codes instead of crashing or guessing.
- Explicit opaque-tail handling: when all known IDL fields decode cleanly on a
  non-boost instruction but trailing bytes remain, returns
  ``decode_status="decoded_with_opaque_tail"`` while preserving the raw tail hex
  without inventing field names.
- Transaction account resolution (legacy + v0 ``loadedAddresses``) and
  top-level + inner instruction flattening with ``stackHeight`` tracking.
- Fail-closed PumpSwap actor classification distinguishing user trades from
  protocol-operated ``boost_buy_and_burn`` vault mutations.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from .base58 import b58decode, b58encode, is_valid_pubkey
from .constants import (
    ANCHOR_EVENT_CPI_TAG_HEX,
    MAX_BORSH_STRING_BYTES,
    MAX_BORSH_VECTOR_ITEMS,
    MAX_EVENT_DATA_BYTES,
    MAX_INSTRUCTION_DATA_BYTES,
    PUMPFUN_PROGRAM_ID,
    PUMPSWAP_PROGRAM_ID,
)

OPAQUE_TAIL_DECODE_STATUS = "decoded_with_opaque_tail"

_PRIMITIVE_WIDTHS: Mapping[str, int] = {
    "u8": 1,
    "u16": 2,
    "u32": 4,
    "u64": 8,
    "i64": 8,
    "i128": 16,
    "bool": 1,
    "pubkey": 32,
    "option_bool": 1,
}

_ACTOR_RULES: Mapping[str, Mapping[str, Any]] = MappingProxyType(
    {
        "init_boost": MappingProxyType(
            {
                "allowed_event_names": ("InitBoostEvent",),
                "actor_account_role": "creator",
                "actor_class": "protocol_initializer",
                "economic_action": "protocol_boost_initialization",
                "is_user_trade": False,
            }
        ),
        "boost_buy_and_burn": MappingProxyType(
            {
                "allowed_event_names": ("BuyEvent", "BoostBuyAndBurnEvent"),
                "actor_account_role": "authority",
                "actor_class": "protocol_operator",
                "economic_action": "protocol_boost_vault_buy_and_burn",
                "is_user_trade": False,
            }
        ),
        "buy": MappingProxyType(
            {
                "allowed_event_names": ("BuyEvent",),
                "actor_account_role": "user",
                "actor_class": "trader_candidate",
                "economic_action": "user_buy",
                "is_user_trade": True,
            }
        ),
        "buy_exact_quote_in": MappingProxyType(
            {
                "allowed_event_names": ("BuyEvent",),
                "actor_account_role": "user",
                "actor_class": "trader_candidate",
                "economic_action": "user_buy",
                "is_user_trade": True,
            }
        ),
        "sell": MappingProxyType(
            {
                "allowed_event_names": ("SellEvent",),
                "actor_account_role": "user",
                "actor_class": "trader_candidate",
                "economic_action": "user_sell",
                "is_user_trade": True,
            }
        ),
    }
)


class RegistryError(ValueError):
    """Raised when a bundled or caller-supplied IDL document is invalid."""


@dataclass(frozen=True, slots=True)
class TypeSpec:
    kind: str
    struct_name: str = ""
    fields: tuple["FieldSpec", ...] = ()


@dataclass(frozen=True, slots=True)
class FieldSpec:
    name: str
    type_spec: TypeSpec


@dataclass(frozen=True, slots=True)
class InstructionSpec:
    program_label: str
    program_id: str
    name: str
    discriminator_hex: str
    account_names: tuple[str, ...]
    arguments: tuple[FieldSpec, ...]
    allow_opaque_tail: bool = True


@dataclass(frozen=True, slots=True)
class EventSpec:
    program_label: str
    program_id: str
    name: str
    discriminator_hex: str
    fields: tuple[FieldSpec, ...]


@dataclass(frozen=True, slots=True)
class ProtocolRegistry:
    """Immutable lookup table of Pump.fun and PumpSwap instructions and events."""

    instructions: Mapping[tuple[str, str], InstructionSpec]
    instructions_by_name: Mapping[tuple[str, str], InstructionSpec]
    events: Mapping[tuple[str, str], EventSpec]
    events_by_name: Mapping[tuple[str, str], EventSpec]
    event_cpi_tags: Mapping[str, str]

    def instruction(
        self, program_id: str, discriminator_hex: str
    ) -> InstructionSpec | None:
        return self.instructions.get((program_id, discriminator_hex.lower()))

    def instruction_named(
        self, program_id: str, name: str
    ) -> InstructionSpec | None:
        return self.instructions_by_name.get((program_id, name))

    def event(
        self, program_id: str, discriminator_hex: str
    ) -> EventSpec | None:
        return self.events.get((program_id, discriminator_hex.lower()))

    def event_named(self, program_id: str, name: str) -> EventSpec | None:
        return self.events_by_name.get((program_id, name))


@dataclass(frozen=True, slots=True)
class _DecodeFailure(Exception):
    reason_code: str
    field_path: str
    offset: int
    detail: str = ""


def _read_bundled_idl(filename: str) -> dict[str, Any]:
    resource = resources.files("pumpfun_pumpswap_codec.idls").joinpath(filename)
    return json.loads(resource.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def load_registry() -> ProtocolRegistry:
    """Load the bundled Pump.fun and PumpSwap instruction & event registry."""
    pump_core = _read_bundled_idl("pump_core.json")
    pump_trade = _read_bundled_idl("pump_trade.json")
    pumpswap_core = _read_bundled_idl("pumpswap_core.json")
    pumpswap_boost = _read_bundled_idl("pumpswap_boost.json")

    instruction_specs: list[InstructionSpec] = []
    instruction_specs.extend(
        _instruction_specs_from_doc(pump_core, program_label="pumpfun")
    )
    instruction_specs.extend(
        _instruction_specs_from_doc(pump_trade, program_label="pumpfun")
    )
    instruction_specs.extend(
        _instruction_specs_from_doc(pumpswap_core, program_label="pumpswap")
    )
    instruction_specs.extend(
        _instruction_specs_from_doc(
            pumpswap_boost,
            program_label="pumpswap",
            allow_opaque_tail=False,
        )
    )

    event_specs: list[EventSpec] = []
    event_specs.extend(
        _inline_event_specs_from_doc(pump_trade, program_label="pumpfun")
    )
    event_specs.extend(
        _anchor_event_specs_from_doc(pumpswap_core, program_label="pumpswap")
    )
    event_specs.extend(
        _anchor_event_specs_from_doc(pumpswap_boost, program_label="pumpswap")
    )

    instructions: dict[tuple[str, str], InstructionSpec] = {}
    instructions_by_name: dict[tuple[str, str], InstructionSpec] = {}
    for spec in instruction_specs:
        disc_key = (spec.program_id, spec.discriminator_hex)
        name_key = (spec.program_id, spec.name)
        if disc_key in instructions or name_key in instructions_by_name:
            raise RegistryError(f"duplicate instruction: {spec.program_id}/{spec.name}")
        instructions[disc_key] = spec
        instructions_by_name[name_key] = spec

    events: dict[tuple[str, str], EventSpec] = {}
    events_by_name: dict[tuple[str, str], EventSpec] = {}
    for spec in event_specs:
        disc_key = (spec.program_id, spec.discriminator_hex)
        name_key = (spec.program_id, spec.name)
        if disc_key in events or name_key in events_by_name:
            raise RegistryError(f"duplicate event: {spec.program_id}/{spec.name}")
        events[disc_key] = spec
        events_by_name[name_key] = spec

    return ProtocolRegistry(
        instructions=MappingProxyType(instructions),
        instructions_by_name=MappingProxyType(instructions_by_name),
        events=MappingProxyType(events),
        events_by_name=MappingProxyType(events_by_name),
        event_cpi_tags=MappingProxyType(
            {
                PUMPFUN_PROGRAM_ID: ANCHOR_EVENT_CPI_TAG_HEX,
                PUMPSWAP_PROGRAM_ID: ANCHOR_EVENT_CPI_TAG_HEX,
            }
        ),
    )


def resolve_transaction_accounts(transaction: Mapping[str, Any]) -> dict[str, Any]:
    """Resolve static and v0 loaded addresses with signer/writable flags."""
    issues: list[dict[str, Any]] = []
    raw_tx = transaction.get("transaction")
    if not isinstance(raw_tx, Mapping):
        _append_issue(issues, "transaction_object_missing")
        raw_tx = {}
    message = raw_tx.get("message")
    if not isinstance(message, Mapping):
        _append_issue(issues, "transaction_message_missing")
        message = {}

    raw_static = message.get("accountKeys")
    if not isinstance(raw_static, list):
        _append_issue(issues, "static_account_keys_invalid")
        raw_static = []

    header_ok, norm_header = _normalize_header(message.get("header"), len(raw_static))
    if not header_ok:
        _append_issue(issues, "message_header_invalid")

    accounts: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_static):
        pubkey = _pubkey_text(entry)
        explicit_signer = entry.get("signer") if isinstance(entry, Mapping) else None
        explicit_writable = entry.get("writable") if isinstance(entry, Mapping) else None
        is_signer = (
            bool(explicit_signer)
            if isinstance(explicit_signer, bool)
            else _static_signer(idx, norm_header)
        )
        is_writable = (
            bool(explicit_writable)
            if isinstance(explicit_writable, bool)
            else _static_writable(idx, len(raw_static), norm_header)
        )
        source_detail = (
            str(entry.get("source") or "transaction_message")
            if isinstance(entry, Mapping)
            else "transaction_message"
        )
        source = (
            "loaded_writable"
            if source_detail == "lookupTable" and is_writable
            else "loaded_readonly"
            if source_detail == "lookupTable"
            else "static"
        )
        if not is_valid_pubkey(pubkey):
            _append_issue(issues, "account_pubkey_invalid", account_index=idx)
        accounts.append(
            {
                "index": idx,
                "pubkey": pubkey,
                "source": source,
                "source_detail": source_detail,
                "is_signer": is_signer,
                "is_writable": is_writable,
            }
        )

    meta = transaction.get("meta")
    if meta is None:
        meta = {}
    if not isinstance(meta, Mapping):
        _append_issue(issues, "transaction_meta_invalid")
        meta = {}
    loaded = meta.get("loadedAddresses")
    if loaded is None:
        loaded = {}
    if not isinstance(loaded, Mapping):
        _append_issue(issues, "loaded_addresses_invalid")
        loaded = {}

    for field, source, writable in (
        ("writable", "loaded_writable", True),
        ("readonly", "loaded_readonly", False),
    ):
        values = loaded.get(field)
        if values is None:
            values = []
        if not isinstance(values, list):
            _append_issue(issues, f"loaded_{field}_addresses_invalid")
            continue
        for entry in values:
            pubkey = _pubkey_text(entry)
            idx = len(accounts)
            if not is_valid_pubkey(pubkey):
                _append_issue(issues, "account_pubkey_invalid", account_index=idx)
            accounts.append(
                {
                    "index": idx,
                    "pubkey": pubkey,
                    "source": source,
                    "source_detail": source,
                    "is_signer": False,
                    "is_writable": writable,
                }
            )

    pubkeys = [row["pubkey"] for row in accounts if row["pubkey"]]
    if len(pubkeys) != len(set(pubkeys)):
        _append_issue(issues, "duplicate_resolved_account_pubkey")

    return {
        "status": "resolved" if not issues else "resolved_with_errors",
        "reason_codes": _unique_reason_codes(issues),
        "issues": issues,
        "accounts": accounts,
    }


def decode_instruction_arguments(
    program_id: str,
    instruction_data: bytes | bytearray | str,
    *,
    registry: ProtocolRegistry | None = None,
    allow_opaque_tail: bool = True,
) -> dict[str, Any]:
    """Decode one Pump.fun or PumpSwap instruction payload from bytes or Base58."""
    reg = registry or load_registry()
    raw, coercion_issue = _coerce_instruction_data(instruction_data)
    result: dict[str, Any] = {
        "decode_status": "error",
        "program_id": str(program_id or ""),
        "program_label": _program_label(program_id),
        "instruction_name": "",
        "instruction_discriminator_hex": "",
        "instruction_data_length": len(raw),
        "decoded_args": {},
        "field_rows": [],
        "payload_bytes_consumed": 0,
        "trailing_bytes_hex": "",
        "opaque_trailing_bytes_hex": "",
        "opaque_trailing_byte_count": 0,
        "canonical_encoding": False,
        "error_field": "",
        "error_offset": None,
        "error_detail": "",
        "reason_codes": [],
    }
    if coercion_issue:
        result["reason_codes"] = [coercion_issue]
        return result
    if len(raw) > MAX_INSTRUCTION_DATA_BYTES:
        result["reason_codes"] = ["instruction_data_exceeds_limit"]
        return result
    if len(raw) < 8:
        result["instruction_discriminator_hex"] = raw.hex()
        result["reason_codes"] = ["instruction_discriminator_missing"]
        return result

    discriminator = raw[:8].hex()
    result["instruction_discriminator_hex"] = discriminator
    spec = reg.instruction(program_id, discriminator)
    if spec is None:
        result["decode_status"] = "unrecognized"
        result["reason_codes"] = ["instruction_not_recognized"]
        return result

    result["program_label"] = spec.program_label
    result["instruction_name"] = spec.name
    decoded = _decode_fields(raw[8:], spec.arguments)
    result.update(decoded)

    if decoded["decode_status"] == "decoded":
        result["canonical_encoding"] = True
        return result

    if (
        allow_opaque_tail
        and spec.allow_opaque_tail
        and _is_complete_prefix_with_opaque_tail(decoded, spec, len(raw))
    ):
        tail_hex = decoded["trailing_bytes_hex"]
        result.update(
            {
                "decode_status": OPAQUE_TAIL_DECODE_STATUS,
                "reason_codes": [],
                "canonical_encoding": False,
                "opaque_trailing_bytes_hex": tail_hex,
                "opaque_trailing_byte_count": len(bytes.fromhex(tail_hex)),
            }
        )
    return result


def decode_anchor_event(
    program_id: str,
    instruction_data: bytes | bytearray | str,
    *,
    registry: ProtocolRegistry | None = None,
) -> dict[str, Any]:
    """Recognize and strictly decode one Anchor ``emit_cpi!`` event instruction."""
    reg = registry or load_registry()
    raw, coercion_issue = _coerce_instruction_data(instruction_data)
    result: dict[str, Any] = {
        "program_id": str(program_id or ""),
        "program_label": _program_label(program_id),
        "anchor_event_cpi_tag_hex": raw[:8].hex() if len(raw) >= 8 else raw.hex(),
        "event_discriminator_hex": raw[8:16].hex() if len(raw) >= 16 else "",
        "event_name": "",
        "recognition_status": "unrecognized",
        "decode_status": "error",
        "decoded_fields": {},
        "field_rows": [],
        "payload_byte_length": max(0, len(raw) - 16),
        "payload_bytes_consumed": 0,
        "trailing_bytes_hex": "",
        "error_field": "",
        "error_offset": None,
        "error_detail": "",
        "reason_codes": [],
    }
    if coercion_issue:
        result["reason_codes"] = [coercion_issue]
        return result
    if len(raw) > MAX_EVENT_DATA_BYTES:
        result["reason_codes"] = ["event_data_exceeds_limit"]
        return result
    expected_tag = reg.event_cpi_tags.get(program_id)
    if expected_tag is None:
        result["reason_codes"] = ["event_program_not_recognized"]
        return result
    if len(raw) < 8:
        result["reason_codes"] = ["anchor_event_cpi_tag_missing"]
        return result
    if raw[:8].hex() != expected_tag:
        result["reason_codes"] = ["anchor_event_cpi_tag_mismatch"]
        return result
    if len(raw) < 16:
        result["reason_codes"] = ["event_discriminator_missing"]
        return result

    discriminator = raw[8:16].hex()
    spec = reg.event(program_id, discriminator)
    if spec is None:
        result["reason_codes"] = ["event_not_recognized"]
        return result

    result["program_label"] = spec.program_label
    result["event_name"] = spec.name
    result["recognition_status"] = "recognized"
    decoded = _decode_fields(raw[16:], spec.fields)
    result["decode_status"] = decoded["decode_status"]
    result["decoded_fields"] = decoded["decoded_args"]
    result["field_rows"] = decoded["field_rows"]
    result["payload_bytes_consumed"] = decoded["payload_bytes_consumed"]
    result["trailing_bytes_hex"] = decoded["trailing_bytes_hex"]
    result["error_field"] = decoded["error_field"]
    result["error_offset"] = decoded["error_offset"]
    result["error_detail"] = decoded["error_detail"]
    result["reason_codes"] = decoded["reason_codes"]
    return result


def flatten_transaction_instructions(
    transaction: Mapping[str, Any],
    *,
    registry: ProtocolRegistry | None = None,
    allow_opaque_tail: bool = True,
) -> dict[str, Any]:
    """Flatten top-level and inner instructions and decode recognized arguments."""
    reg = registry or load_registry()
    resolution = resolve_transaction_accounts(transaction)
    accounts = resolution["accounts"]
    issues: list[dict[str, Any]] = list(resolution["issues"])

    raw_tx = transaction.get("transaction")
    raw_tx = raw_tx if isinstance(raw_tx, Mapping) else {}
    message = raw_tx.get("message")
    message = message if isinstance(message, Mapping) else {}
    top_level = message.get("instructions")
    if not isinstance(top_level, list):
        if top_level is not None:
            _append_issue(issues, "top_level_instructions_invalid")
        top_level = []

    rows = [
        _flatten_one_instruction(
            instruction=entry,
            accounts=accounts,
            registry=reg,
            scope="top_level",
            instruction_index=idx,
            inner_instruction_index=None,
            allow_opaque_tail=allow_opaque_tail,
        )
        for idx, entry in enumerate(top_level)
    ]

    meta = transaction.get("meta")
    meta = meta if isinstance(meta, Mapping) else {}
    inner_groups = meta.get("innerInstructions")
    if not isinstance(inner_groups, list):
        if inner_groups is not None:
            _append_issue(issues, "inner_instruction_groups_invalid")
        inner_groups = []

    seen_parents: set[int] = set()
    for group in inner_groups:
        if not isinstance(group, Mapping):
            _append_issue(issues, "inner_instruction_group_invalid")
            continue
        parent = _optional_int(group.get("index"))
        if parent is None:
            _append_issue(issues, "inner_instruction_parent_index_invalid")
            continue
        if parent < 0 or parent >= len(top_level):
            _append_issue(
                issues,
                "inner_instruction_parent_index_out_of_range",
                instruction_index=parent,
            )
        if parent in seen_parents:
            _append_issue(
                issues,
                "duplicate_inner_instruction_parent_group",
                instruction_index=parent,
            )
        seen_parents.add(parent)
        inner_items = group.get("instructions")
        if not isinstance(inner_items, list):
            _append_issue(issues, "inner_instructions_invalid", instruction_index=parent)
            continue
        for inner_idx, entry in enumerate(inner_items):
            rows.append(
                _flatten_one_instruction(
                    instruction=entry,
                    accounts=accounts,
                    registry=reg,
                    scope="inner",
                    instruction_index=parent,
                    inner_instruction_index=inner_idx,
                    allow_opaque_tail=allow_opaque_tail,
                )
            )

    for row in rows:
        issues.extend(row.pop("_issues"))

    return {
        "status": "flattened" if not issues else "flattened_with_errors",
        "reason_codes": _unique_reason_codes(issues),
        "issues": issues,
        "account_resolution": resolution,
        "instructions": rows,
    }


def decode_transaction_anchor_events(
    transaction: Mapping[str, Any],
    *,
    registry: ProtocolRegistry | None = None,
) -> dict[str, Any]:
    """Flatten a transaction and decode all recognized Pump.fun/PumpSwap CPI events."""
    reg = registry or load_registry()
    flattened = flatten_transaction_instructions(transaction, registry=reg)
    events: list[dict[str, Any]] = []
    for ix in flattened["instructions"]:
        program_id = ix["program_id"]
        expected_tag = reg.event_cpi_tags.get(program_id)
        raw_hex = ix["instruction_data_hex"]
        if not expected_tag or not raw_hex.startswith(expected_tag):
            continue
        decoded = decode_anchor_event(
            program_id,
            bytes.fromhex(raw_hex),
            registry=reg,
        )
        decoded.update(
            {
                "instruction_scope": ix["instruction_scope"],
                "instruction_index": ix["instruction_index"],
                "inner_instruction_index": ix["inner_instruction_index"],
                "stack_height": ix["stack_height"],
            }
        )
        events.append(decoded)

    event_reasons = sorted(
        {reason for row in events for reason in row.get("reason_codes") or []}
    )
    return {
        "status": (
            "decoded"
            if events and not event_reasons
            else "decoded_with_errors"
            if events
            else "no_anchor_events"
        ),
        "reason_codes": event_reasons,
        "flatten_reason_codes": flattened["reason_codes"],
        "events": events,
    }


def classify_pumpswap_actor(
    *,
    instruction_decode: Mapping[str, Any] | None,
    event_decode: Mapping[str, Any] | None = None,
    registry: ProtocolRegistry | None = None,
) -> dict[str, Any]:
    """Classify the actor role of a decoded PumpSwap instruction (+ optional event).

    Fails closed when called without a parent instruction: a PumpSwap ``BuyEvent``
    is a user-trade candidate only under ``buy`` / ``buy_exact_quote_in``; under
    ``boost_buy_and_burn`` it is a protocol-operated vault burn.
    """
    reg = registry or load_registry()
    ix = _unwrap_instruction_decode(instruction_decode)
    if ix is None:
        return _unclassified_actor(
            "event_without_parent_instruction"
            if event_decode is not None
            else "unclassified_instruction"
        )
    if ix.get("program_id") != PUMPSWAP_PROGRAM_ID or ix.get("decode_status") not in {
        "decoded",
        OPAQUE_TAIL_DECODE_STATUS,
    }:
        return _unclassified_actor("unclassified_instruction")

    ix_name = str(ix.get("instruction_name") or "")
    ix_spec = reg.instruction(
        PUMPSWAP_PROGRAM_ID,
        str(ix.get("instruction_discriminator_hex") or ""),
    )
    if ix_spec is None or ix_spec.name != ix_name:
        return _unclassified_actor("unclassified_instruction")

    rule = _ACTOR_RULES.get(ix_name)
    if rule is None:
        return _unclassified_actor("unclassified_instruction")

    event_name = ""
    if event_decode is not None:
        if (
            event_decode.get("program_id") != PUMPSWAP_PROGRAM_ID
            or event_decode.get("recognition_status") != "recognized"
            or event_decode.get("decode_status") != "decoded"
        ):
            return _unclassified_actor("unclassified_event")
        event_name = str(event_decode.get("event_name") or "")
        if event_name not in rule["allowed_event_names"]:
            return _unclassified_actor("parent_instruction_event_mismatch")

    return {
        "classification_status": "classified",
        "instruction_name": ix_name,
        "event_name": event_name,
        "actor_account_role": rule["actor_account_role"],
        "actor_class": rule["actor_class"],
        "economic_action": rule["economic_action"],
        "is_user_trade": rule["is_user_trade"],
        "reason_codes": [],
    }


def _unclassified_actor(reason: str) -> dict[str, Any]:
    return {
        "classification_status": "unclassified",
        "instruction_name": "",
        "event_name": "",
        "actor_account_role": "",
        "actor_class": "",
        "economic_action": "",
        "is_user_trade": False,
        "reason_codes": [reason],
    }


def _unwrap_instruction_decode(
    value: Mapping[str, Any] | None,
) -> Mapping[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    if isinstance(value.get("argument_decode"), Mapping):
        return value["argument_decode"]
    return value


def _is_complete_prefix_with_opaque_tail(
    decoded: Mapping[str, Any],
    spec: InstructionSpec,
    total_length: int,
) -> bool:
    if (
        decoded.get("decode_status") != "error"
        or decoded.get("reason_codes") != ["borsh_trailing_bytes"]
        or decoded.get("error_field")
        or decoded.get("error_offset") is not None
    ):
        return False
    tail_hex = str(decoded.get("trailing_bytes_hex") or "")
    if not tail_hex or len(tail_hex) % 2:
        return False
    try:
        tail_count = len(bytes.fromhex(tail_hex))
    except ValueError:
        return False
    field_rows = decoded.get("field_rows")
    args = decoded.get("decoded_args")
    if not isinstance(field_rows, list) or not isinstance(args, Mapping):
        return False
    expected_names = [f.name for f in spec.arguments]
    if [r.get("field_name") for r in field_rows] != expected_names:
        return False
    if set(args) != set(expected_names):
        return False
    if any(r.get("field_status") not in {"decoded", "absent_optional"} for r in field_rows):
        return False
    consumed = decoded.get("payload_bytes_consumed")
    return isinstance(consumed, int) and consumed + tail_count == total_length - 8


def _flatten_one_instruction(
    *,
    instruction: Any,
    accounts: list[dict[str, Any]],
    registry: ProtocolRegistry,
    scope: str,
    instruction_index: int,
    inner_instruction_index: int | None,
    allow_opaque_tail: bool,
) -> dict[str, Any]:
    issues: list[dict[str, Any]] = []
    if not isinstance(instruction, Mapping):
        _append_issue(issues, "instruction_object_invalid")
        instruction = {}

    program_id_index = _optional_int(instruction.get("programIdIndex"))
    direct_program_id = _pubkey_text(instruction.get("programId"))
    program_id = direct_program_id or _account_pubkey(accounts, program_id_index)
    if not program_id:
        _append_issue(issues, "instruction_program_id_unresolved")
    elif not is_valid_pubkey(program_id):
        _append_issue(issues, "instruction_program_id_invalid")

    stack_height = _optional_int(instruction.get("stackHeight"))
    if scope == "top_level" and stack_height is None:
        stack_height = 1
        stack_height_status = "inferred_top_level"
    elif stack_height is None:
        stack_height_status = "missing"
        _append_issue(issues, "inner_instruction_stack_height_missing")
    else:
        stack_height_status = "observed"

    encoded_text = str(instruction.get("data") or "")
    raw, coercion_issue = _coerce_instruction_data(encoded_text)
    if coercion_issue:
        _append_issue(issues, coercion_issue)

    discriminator = raw[:8].hex() if len(raw) >= 8 else ""
    if raw and len(raw) < 8 and program_id in {PUMPFUN_PROGRAM_ID, PUMPSWAP_PROGRAM_ID}:
        _append_issue(issues, "instruction_discriminator_missing")

    spec = registry.instruction(program_id, discriminator) if discriminator else None
    is_event_cpi = bool(
        discriminator and discriminator == registry.event_cpi_tags.get(program_id)
    )
    recognition_status = (
        "recognized"
        if spec
        else "anchor_event_cpi"
        if is_event_cpi
        else "unrecognized"
    )
    if (
        spec is None
        and program_id in {PUMPFUN_PROGRAM_ID, PUMPSWAP_PROGRAM_ID}
        and discriminator
        and not is_event_cpi
    ):
        _append_issue(issues, "protocol_instruction_discriminator_unrecognized")

    if spec is not None:
        arg_decode = decode_instruction_arguments(
            program_id,
            raw,
            registry=registry,
            allow_opaque_tail=allow_opaque_tail,
        )
    else:
        arg_decode = {
            "decode_status": (
                "not_attempted_anchor_event_cpi"
                if is_event_cpi
                else "not_attempted_unrecognized_instruction"
            ),
            "reason_codes": [],
        }

    for reason in arg_decode.get("reason_codes") or []:
        _append_issue(issues, reason, source="argument_decode")

    raw_accounts = instruction.get("accounts")
    if not isinstance(raw_accounts, list):
        if raw_accounts is not None:
            _append_issue(issues, "instruction_accounts_invalid")
        raw_accounts = []

    resolved_accounts: list[dict[str, Any]] = []
    for pos, raw_acc in enumerate(raw_accounts):
        account, acc_issue = _resolve_instruction_account(accounts, raw_acc)
        if acc_issue:
            _append_issue(issues, acc_issue, account_position=pos)
        role = (
            spec.account_names[pos]
            if spec is not None and pos < len(spec.account_names)
            else f"remaining_account_{pos - len(spec.account_names)}"
            if spec is not None
            else ""
        )
        resolved_accounts.append(
            {"position": pos, "role": role, "raw_reference": raw_acc, **account}
        )
    if spec is not None and len(resolved_accounts) < len(spec.account_names):
        _append_issue(issues, "instruction_required_accounts_missing")

    return {
        "instruction_scope": scope,
        "instruction_index": instruction_index,
        "inner_instruction_index": inner_instruction_index,
        "stack_height": stack_height,
        "stack_height_status": stack_height_status,
        "program_id": program_id,
        "program_id_index": program_id_index,
        "program_label": spec.program_label if spec else _program_label(program_id),
        "instruction_data_base58": encoded_text,
        "instruction_data_hex": raw.hex(),
        "instruction_data_length": len(raw),
        "instruction_discriminator_hex": discriminator,
        "instruction_name": spec.name if spec else "",
        "recognition_status": recognition_status,
        "resolved_accounts": resolved_accounts,
        "argument_decode": arg_decode,
        "reason_codes": _unique_reason_codes(issues),
        "_issues": issues,
    }


def _decode_fields(payload: bytes, fields: Sequence[FieldSpec]) -> dict[str, Any]:
    values: dict[str, Any] = {}
    field_rows: list[dict[str, Any]] = []
    offset = 0
    failure: _DecodeFailure | None = None
    for field in fields:
        start = offset
        try:
            value, offset, status = _decode_value(
                payload, offset, field.type_spec, field_path=field.name
            )
        except _DecodeFailure as exc:
            failure = exc
            break
        values[field.name] = value
        field_rows.append(
            {
                "field_name": field.name,
                "field_type": _type_label(field.type_spec),
                "field_offset": start,
                "field_byte_length": offset - start,
                "field_status": status,
                "field_value": value,
            }
        )

    reasons: list[str] = []
    trailing = b""
    if failure is not None:
        reasons.append(failure.reason_code)
    elif offset != len(payload):
        trailing = payload[offset:]
        reasons.append("borsh_trailing_bytes")

    return {
        "decode_status": "decoded" if not reasons else "error",
        "decoded_args": values,
        "field_rows": field_rows,
        "payload_bytes_consumed": offset,
        "trailing_bytes_hex": trailing.hex(),
        "error_field": failure.field_path if failure else "",
        "error_offset": failure.offset if failure else None,
        "error_detail": failure.detail if failure else "",
        "reason_codes": reasons,
    }


def _decode_value(
    payload: bytes,
    offset: int,
    type_spec: TypeSpec,
    *,
    field_path: str,
) -> tuple[Any, int, str]:
    kind = type_spec.kind
    if kind == "option_bool" and offset == len(payload):
        return (
            {"wire_present": False, "wire_byte": None, "value": None},
            offset,
            "absent_optional",
        )
    if kind in _PRIMITIVE_WIDTHS:
        width = _PRIMITIVE_WIDTHS[kind]
        _need(payload, offset, width, field_path)
        segment = payload[offset : offset + width]
        new_offset = offset + width
        if kind in {"u8", "u16", "u32", "u64"}:
            return int.from_bytes(segment, "little", signed=False), new_offset, "decoded"
        if kind in {"i64", "i128"}:
            return int.from_bytes(segment, "little", signed=True), new_offset, "decoded"
        if kind == "bool":
            val = segment[0]
            if val not in (0, 1):
                raise _DecodeFailure("borsh_invalid_bool", field_path, offset, str(val))
            return bool(val), new_offset, "decoded"
        if kind == "pubkey":
            return b58encode(segment), new_offset, "decoded"
        if kind == "option_bool":
            wire_byte = segment[0]
            if wire_byte not in (0, 1):
                raise _DecodeFailure(
                    "borsh_invalid_option_bool", field_path, offset, str(wire_byte)
                )
            return (
                {"wire_present": True, "wire_byte": wire_byte, "value": bool(wire_byte)},
                new_offset,
                "decoded",
            )
    if kind == "string":
        _need(payload, offset, 4, field_path)
        length = int.from_bytes(payload[offset : offset + 4], "little")
        if length > MAX_BORSH_STRING_BYTES:
            raise _DecodeFailure(
                "borsh_string_length_exceeds_limit", field_path, offset, str(length)
            )
        _need(payload, offset + 4, length, field_path)
        segment = payload[offset + 4 : offset + 4 + length]
        try:
            text = segment.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise _DecodeFailure(
                "borsh_invalid_utf8", field_path, offset + 4 + exc.start
            ) from exc
        return text, offset + 4 + length, "decoded"
    if kind == "vec_struct":
        _need(payload, offset, 4, field_path)
        count = int.from_bytes(payload[offset : offset + 4], "little")
        if count > MAX_BORSH_VECTOR_ITEMS:
            raise _DecodeFailure(
                "borsh_vector_length_exceeds_limit", field_path, offset, str(count)
            )
        cursor = offset + 4
        items: list[dict[str, Any]] = []
        for i in range(count):
            row: dict[str, Any] = {}
            for sub in type_spec.fields:
                val, cursor, _ = _decode_value(
                    payload, cursor, sub.type_spec, field_path=f"{field_path}[{i}].{sub.name}"
                )
                row[sub.name] = val
            items.append(row)
        return items, cursor, "decoded"
    raise _DecodeFailure("borsh_unsupported_type", field_path, offset, kind)


def _need(payload: bytes, offset: int, length: int, field_path: str) -> None:
    if offset < 0 or length < 0 or offset + length > len(payload):
        raise _DecodeFailure(
            "borsh_truncated",
            field_path,
            offset,
            f"need={length},available={max(0, len(payload) - offset)}",
        )


def _instruction_specs_from_doc(
    document: Mapping[str, Any],
    *,
    program_label: str,
    allow_opaque_tail: bool = True,
) -> list[InstructionSpec]:
    program_id = str(document.get("address") or "")
    raw_instructions = document.get("instructions")
    if not isinstance(raw_instructions, list):
        raise RegistryError(f"missing instructions list for {program_label}")
    specs: list[InstructionSpec] = []
    for raw in raw_instructions:
        name = str(raw.get("name") or "")
        discriminator = _discriminator_hex(raw)
        account_names = tuple(
            str(a.get("name") or "") if isinstance(a, Mapping) else str(a or "")
            for a in raw.get("accounts") or []
        )
        arguments = tuple(_field_spec(arg) for arg in raw.get("args") or [])
        specs.append(
            InstructionSpec(
                program_label=program_label,
                program_id=program_id,
                name=name,
                discriminator_hex=discriminator,
                account_names=account_names,
                arguments=arguments,
                allow_opaque_tail=allow_opaque_tail,
            )
        )
    return specs


def _inline_event_specs_from_doc(
    document: Mapping[str, Any], *, program_label: str
) -> list[EventSpec]:
    program_id = str(document.get("address") or "")
    return [
        EventSpec(
            program_label=program_label,
            program_id=program_id,
            name=str(raw["name"]),
            discriminator_hex=str(raw["discriminator_hex"]).lower(),
            fields=tuple(_field_spec(f) for f in raw["fields"]),
        )
        for raw in document.get("events") or []
    ]


def _anchor_event_specs_from_doc(
    document: Mapping[str, Any], *, program_label: str
) -> list[EventSpec]:
    program_id = str(document.get("address") or "")
    types_by_name = {
        str(t.get("name") or ""): t for t in document.get("types") or [] if isinstance(t, Mapping)
    }
    specs: list[EventSpec] = []
    for raw in document.get("events") or []:
        name = str(raw["name"])
        discriminator = _discriminator_hex(raw)
        fields = types_by_name[name]["type"]["fields"]
        specs.append(
            EventSpec(
                program_label=program_label,
                program_id=program_id,
                name=name,
                discriminator_hex=discriminator,
                fields=tuple(_field_spec(f) for f in fields),
            )
        )
    return specs


def _field_spec(raw: Mapping[str, Any]) -> FieldSpec:
    return FieldSpec(name=str(raw["name"]), type_spec=_type_spec(raw["type"]))


def _type_spec(value: Any) -> TypeSpec:
    if isinstance(value, str):
        normalized = "option_bool" if value == "OptionBool" else value
        if normalized not in {*list(_PRIMITIVE_WIDTHS), "string"}:
            raise RegistryError(f"unsupported primitive type: {value}")
        return TypeSpec(kind=normalized)
    if isinstance(value, Mapping):
        if "defined" in value:
            defined = value["defined"]
            name = str(defined.get("name") if isinstance(defined, Mapping) else defined)
            if name != "OptionBool":
                raise RegistryError(f"unsupported defined type: {name}")
            return TypeSpec(kind="option_bool")
        if "vec" in value and isinstance(value["vec"], Mapping):
            vec = value["vec"]
            return TypeSpec(
                kind="vec_struct",
                struct_name=str(vec["name"]),
                fields=tuple(_field_spec(f) for f in vec["fields"]),
            )
    raise RegistryError(f"unsupported type schema: {value!r}")


def _discriminator_hex(raw: Mapping[str, Any]) -> str:
    if isinstance(raw.get("discriminator_hex"), str):
        return raw["discriminator_hex"].lower()
    return bytes(raw["discriminator"]).hex()


def _coerce_instruction_data(data: Any) -> tuple[bytes, str]:
    if isinstance(data, (bytes, bytearray)):
        return bytes(data), ""
    if isinstance(data, str):
        if not data:
            return b"", ""
        try:
            return b58decode(data), ""
        except ValueError:
            return b"", "instruction_data_invalid_base58"
    return b"", "instruction_data_invalid_type"


def _resolve_instruction_account(
    accounts: list[dict[str, Any]], value: Any
) -> tuple[dict[str, Any], str]:
    if isinstance(value, Mapping):
        pubkey = _pubkey_text(value)
        return (
            {
                "account_index": None,
                "pubkey": pubkey,
                "source": "direct",
                "is_signer": bool(value.get("signer", False)),
                "is_writable": bool(value.get("writable", False)),
            },
            "" if is_valid_pubkey(pubkey) else "instruction_account_direct_pubkey_invalid",
        )
    if isinstance(value, str) and not value.isdigit():
        return (
            {
                "account_index": None,
                "pubkey": value,
                "source": "direct",
                "is_signer": False,
                "is_writable": False,
            },
            "" if is_valid_pubkey(value) else "instruction_account_direct_pubkey_invalid",
        )
    idx = _optional_int(value)
    if idx is None or idx < 0 or idx >= len(accounts):
        return (
            {
                "account_index": idx,
                "pubkey": "",
                "source": "",
                "is_signer": False,
                "is_writable": False,
            },
            "instruction_account_index_out_of_range",
        )
    acc = accounts[idx]
    return (
        {
            "account_index": idx,
            "pubkey": acc["pubkey"],
            "source": acc["source"],
            "is_signer": acc["is_signer"],
            "is_writable": acc["is_writable"],
        },
        "",
    )


def _normalize_header(
    header: Any, static_count: int
) -> tuple[bool, tuple[int, int, int]]:
    if not isinstance(header, Mapping):
        return False, (0, 0, 0)
    req_sig = _optional_int(header.get("numRequiredSignatures"))
    ro_signed = _optional_int(header.get("numReadonlySignedAccounts"))
    ro_unsigned = _optional_int(header.get("numReadonlyUnsignedAccounts"))
    if req_sig is None or ro_signed is None or ro_unsigned is None:
        return False, (0, 0, 0)
    if (
        req_sig < 0
        or ro_signed < 0
        or ro_unsigned < 0
        or req_sig > static_count
        or ro_signed > req_sig
        or ro_unsigned > (static_count - req_sig)
    ):
        return False, (0, 0, 0)
    return True, (req_sig, ro_signed, ro_unsigned)


def _static_signer(index: int, header: tuple[int, int, int]) -> bool:
    return index < header[0]


def _static_writable(index: int, total: int, header: tuple[int, int, int]) -> bool:
    req_sig, ro_signed, ro_unsigned = header
    if index < req_sig:
        return index < (req_sig - ro_signed)
    return index < (total - ro_unsigned)


def _pubkey_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        return str(value.get("pubkey") or "")
    return ""


def _account_pubkey(accounts: Sequence[Mapping[str, Any]], idx: int | None) -> str:
    if idx is None or idx < 0 or idx >= len(accounts):
        return ""
    return str(accounts[idx].get("pubkey") or "")


def _optional_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _program_label(program_id: Any) -> str:
    if program_id == PUMPFUN_PROGRAM_ID:
        return "pumpfun"
    if program_id == PUMPSWAP_PROGRAM_ID:
        return "pumpswap"
    return "other"


def _type_label(type_spec: TypeSpec) -> str:
    if type_spec.kind == "vec_struct":
        return f"vec<{type_spec.struct_name}>"
    return type_spec.kind


def _append_issue(issues: list[dict[str, Any]], reason_code: str, **extra: Any) -> None:
    issues.append({"reason_code": reason_code, **extra})


def _unique_reason_codes(issues: Sequence[Mapping[str, Any]]) -> list[str]:
    return sorted({str(i["reason_code"]) for i in issues if i.get("reason_code")})
