"""Binary account decoders for Pump.fun, PumpSwap, SPL Token, and Token-2022.

All decoders are pure Python (stdlib only), fail closed into structured issue
lists, and preserve opaque trailing bytes rather than silently discarding them.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from functools import lru_cache
from importlib import resources
from typing import Any, Mapping

from .base58 import b58encode, is_valid_pubkey
from .constants import (
    BONDING_CURVE_DISCRIMINATOR,
    DISABLE_SELL_BIT,
    FEE_CONFIG_DISCRIMINATOR,
    MAX_ACCOUNT_BODY_BYTES,
    MAX_TOKEN_2022_TLV_DESCRIPTORS,
    PUMP_FEES_PROGRAM_ID,
    PUMP_GLOBAL_DISCRIMINATOR,
    PUMPFUN_PROGRAM_ID,
    PUMPSWAP_GLOBAL_CONFIG_DISCRIMINATOR,
    PUMPSWAP_POOL_DISCRIMINATOR,
    PUMPSWAP_PROGRAM_ID,
    SPL_TOKEN_PROGRAM_ID,
    TOKEN_2022_EXTENSION_TYPES,
    TOKEN_2022_PROGRAM_ID,
)

_TOKEN_FAMILIES = {
    SPL_TOKEN_PROGRAM_ID: "classic_spl_token",
    TOKEN_2022_PROGRAM_ID: "token_2022",
}

_FIXED_TYPE_WIDTHS = {
    "u8": 1,
    "u16": 2,
    "u32": 4,
    "u64": 8,
    "u128": 16,
    "i64": 8,
    "i128": 16,
    "bool": 1,
    "pubkey": 32,
}


class _DecodeFailure(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class _BinaryReader:
    def __init__(self, body: bytes, offset: int = 0) -> None:
        self.body = body
        self.offset = offset

    @property
    def remaining(self) -> int:
        return len(self.body) - self.offset

    def take(self, n: int) -> bytes:
        if n < 0 or n > self.remaining:
            raise _DecodeFailure("body_truncated")
        start = self.offset
        self.offset += n
        return self.body[start : self.offset]

    def u8(self) -> int:
        return self.take(1)[0]

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "little", signed=False)

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "little", signed=False)

    def u128(self) -> int:
        return int.from_bytes(self.take(16), "little", signed=False)

    def boolean(self) -> bool:
        val = self.u8()
        if val not in (0, 1):
            raise _DecodeFailure("invalid_boolean")
        return bool(val)

    def pubkey(self) -> str:
        return b58encode(self.take(32))

    def coption_pubkey(self) -> str | None:
        tag = self.u32()
        raw = self.take(32)
        if tag not in (0, 1):
            raise _DecodeFailure("invalid_coption_tag")
        return b58encode(raw) if tag == 1 else None

    def coption_u64(self) -> int | None:
        tag = self.u32()
        raw = self.take(8)
        if tag not in (0, 1):
            raise _DecodeFailure("invalid_coption_tag")
        return int.from_bytes(raw, "little", signed=False) if tag == 1 else None


class _IdlStructReader:
    def __init__(self, body: bytes, struct_defs: Mapping[str, list[dict[str, Any]]]) -> None:
        self.body = body
        self.struct_defs = struct_defs
        self.offset = 8
        self.field_spans: dict[str, tuple[int, int]] = {}

    def take(self, n: int) -> bytes:
        if self.offset + n > len(self.body):
            raise _DecodeFailure("body_truncated")
        start = self.offset
        self.offset += n
        return self.body[start : self.offset]

    def fixed_size(self, kind: Any) -> int:
        if isinstance(kind, str):
            return _FIXED_TYPE_WIDTHS[kind]
        if isinstance(kind, Mapping):
            if "defined" in kind:
                name = kind["defined"]["name"]
                return sum(self.fixed_size(f["type"]) for f in self.struct_defs[name])
            if "array" in kind:
                elem, count = kind["array"]
                return self.fixed_size(elem) * count
        raise _DecodeFailure("unsupported_idl_type")

    def read(self, kind: Any, path: str) -> Any:
        start = self.offset
        if isinstance(kind, str):
            raw = self.take(_FIXED_TYPE_WIDTHS[kind])
            if kind == "pubkey":
                value: Any = b58encode(raw)
            elif kind == "bool":
                if raw[0] not in (0, 1):
                    raise _DecodeFailure(f"invalid_boolean:{path}")
                value = bool(raw[0])
            else:
                value = int.from_bytes(raw, "little", signed=kind.startswith("i"))
        elif isinstance(kind, Mapping) and "defined" in kind:
            name = kind["defined"]["name"]
            value = {
                f["name"]: self.read(f["type"], f"{path}.{f['name']}")
                for f in self.struct_defs[name]
            }
        elif isinstance(kind, Mapping) and "array" in kind:
            elem, count = kind["array"]
            value = [self.read(elem, f"{path}[{i}]") for i in range(count)]
        elif isinstance(kind, Mapping) and "vec" in kind:
            count = int.from_bytes(self.take(4), "little", signed=False)
            elem_width = self.fixed_size(kind["vec"])
            if count > (len(self.body) - self.offset) // elem_width:
                raise _DecodeFailure(f"vector_count_exceeds_body:{path}")
            value = [self.read(kind["vec"], f"{path}[{i}]") for i in range(count)]
        else:
            raise _DecodeFailure(f"unsupported_idl_type:{path}")
        self.field_spans[path] = (start, self.offset)
        return value


@lru_cache(maxsize=1)
def _pumpswap_struct_defs() -> dict[str, list[dict[str, Any]]]:
    resource = resources.files("pumpfun_pumpswap_codec.idls").joinpath("pumpswap_full.json")
    doc = json.loads(resource.read_text(encoding="utf-8"))
    return {
        t["name"]: t["type"]["fields"]
        for t in doc.get("types", [])
        if t.get("type", {}).get("kind") == "struct"
    }


def _opaque_suffix(body: bytes, start: int) -> dict[str, Any]:
    tail = body[min(start, len(body)) :]
    return {
        "offset": min(start, len(body)),
        "bytes": len(tail),
        "sha256": hashlib.sha256(tail).hexdigest(),
        "data_hex": tail.hex(),
    }


def _strictly_increasing(values: list[int]) -> bool:
    return all(left < right for left, right in zip(values, values[1:]))


def decode_bonding_curve(data: bytes) -> dict[str, Any]:
    """Decode a 115-byte Pump.fun ``BondingCurve`` account."""
    known_end = 115
    issues: list[str] = []
    if len(data) > MAX_ACCOUNT_BODY_BYTES:
        return _failed_account("bonding_curve", data, ["body_exceeds_limit"])
    if len(data) >= 8 and data[:8] != BONDING_CURVE_DISCRIMINATOR:
        issues.append("discriminator_mismatch")
    if len(data) < known_end:
        issues.append("body_truncated")
    if issues:
        return _failed_account("bonding_curve", data, issues)

    reader = _BinaryReader(data[:known_end], offset=8)
    try:
        fields = {
            "virtual_token_reserves": reader.u64(),
            "virtual_quote_reserves": reader.u64(),
            "real_token_reserves": reader.u64(),
            "real_quote_reserves": reader.u64(),
            "token_total_supply": reader.u64(),
            "complete": reader.boolean(),
            "creator": reader.pubkey(),
            "is_mayhem_mode": reader.boolean(),
            "is_cashback_coin": reader.boolean(),
            "quote_mint": reader.pubkey(),
        }
    except _DecodeFailure as exc:
        return _failed_account("bonding_curve", data, [exc.code])

    suffix = _opaque_suffix(data, known_end)
    warnings = ["opaque_trailing_bytes"] if suffix["bytes"] else []
    return {
        "account_type": "bonding_curve",
        "status": "decoded",
        "fields": fields,
        "structural_issues": [],
        "warnings": warnings,
        "opaque_suffix": suffix,
        "bytes_consumed": known_end,
    }


def decode_pump_global(data: bytes) -> dict[str, Any]:
    """Decode a 1,045-byte Pump.fun ``Global`` account."""
    known_end = 1045
    issues: list[str] = []
    if len(data) > MAX_ACCOUNT_BODY_BYTES:
        return _failed_account("global", data, ["body_exceeds_limit"])
    if len(data) >= 8 and data[:8] != PUMP_GLOBAL_DISCRIMINATOR:
        issues.append("discriminator_mismatch")
    if len(data) < known_end:
        issues.append("body_truncated")
    if issues:
        return _failed_account("global", data, issues)

    reader = _BinaryReader(data[:known_end], offset=8)
    try:
        fields = {
            "initialized": reader.boolean(),
            "authority": reader.pubkey(),
            "fee_recipient": reader.pubkey(),
            "initial_virtual_token_reserves": reader.u64(),
            "initial_virtual_sol_reserves": reader.u64(),
            "initial_real_token_reserves": reader.u64(),
            "token_total_supply": reader.u64(),
            "fee_basis_points": reader.u64(),
            "withdraw_authority": reader.pubkey(),
            "enable_migrate": reader.boolean(),
            "pool_migration_fee": reader.u64(),
            "creator_fee_basis_points": reader.u64(),
            "fee_recipients": [reader.pubkey() for _ in range(7)],
            "set_creator_authority": reader.pubkey(),
            "admin_set_creator_authority": reader.pubkey(),
            "create_v2_enabled": reader.boolean(),
            "whitelist_pda": reader.pubkey(),
            "reserved_fee_recipient": reader.pubkey(),
            "mayhem_mode_enabled": reader.boolean(),
            "reserved_fee_recipients": [reader.pubkey() for _ in range(7)],
            "is_cashback_enabled": reader.boolean(),
            "buyback_fee_recipients": [reader.pubkey() for _ in range(8)],
            "buyback_basis_points": reader.u64(),
            "initial_virtual_quote_reserves": reader.u64(),
            "whitelisted_quote_mints": [reader.pubkey()],
        }
    except _DecodeFailure as exc:
        return _failed_account("global", data, [exc.code])

    suffix = _opaque_suffix(data, known_end)
    warnings = ["opaque_trailing_bytes"] if suffix["bytes"] else []
    return {
        "account_type": "global",
        "status": "decoded",
        "fields": fields,
        "structural_issues": [],
        "warnings": warnings,
        "opaque_suffix": suffix,
        "bytes_consumed": known_end,
    }


def decode_pool(data: bytes, *, layout: str = "v271") -> dict[str, Any]:
    """Decode a PumpSwap ``Pool`` account (layout ``'v271'`` or ``'v270'``).

    - ``v271`` (271 bytes): includes trailing ``is_holder_reward`` boolean.
    - ``v270`` (270 bytes): earlier schema omitting ``is_holder_reward``.
    """
    if layout not in ("v270", "v271"):
        raise ValueError(f"unsupported pool layout: {layout!r}; expected 'v270' or 'v271'")
    if len(data) > MAX_ACCOUNT_BODY_BYTES:
        return _failed_account("pool", data, ["body_exceeds_limit"])
    if len(data) < 8 or data[:8] != PUMPSWAP_POOL_DISCRIMINATOR:
        return _failed_account("pool", data, ["discriminator_mismatch"])

    defs = _pumpswap_struct_defs()
    pool_fields = list(defs["Pool"])
    if layout == "v270":
        pool_fields = [f for f in pool_fields if f["name"] != "is_holder_reward"]

    reader = _IdlStructReader(data, defs)
    fields: dict[str, Any] = {f["name"]: None for f in pool_fields}
    structural_issues: list[str] = []
    status = "decoded"
    try:
        for field in pool_fields:
            fields[field["name"]] = reader.read(field["type"], field["name"])
    except _DecodeFailure as exc:
        status = "partial" if exc.code == "body_truncated" else "malformed"
        structural_issues.append(exc.code)

    suffix = _opaque_suffix(data, reader.offset)
    warnings: list[str] = []
    if suffix["bytes"]:
        warnings.append("opaque_trailing_bytes")
    if layout == "v270":
        warnings.append("is_holder_reward_absent_from_v270_schema")
    if fields.get("is_holder_reward") is True:
        warnings.append("holder_reward_pool_fee_semantics_unmodeled")
    if fields.get("is_cashback_coin") is True:
        warnings.append("cashback_coin_semantics_unmodeled")

    return {
        "account_type": "pool",
        "layout": layout,
        "status": status,
        "fields": fields,
        "field_spans": reader.field_spans,
        "structural_issues": structural_issues,
        "warnings": sorted(set(warnings)),
        "opaque_suffix": suffix,
        "bytes_consumed": reader.offset,
    }


def decode_global_config(data: bytes) -> dict[str, Any]:
    """Decode a 949-byte PumpSwap ``GlobalConfig`` account."""
    if len(data) > MAX_ACCOUNT_BODY_BYTES:
        return _failed_account("global_config", data, ["body_exceeds_limit"])
    if len(data) < 8 or data[:8] != PUMPSWAP_GLOBAL_CONFIG_DISCRIMINATOR:
        return _failed_account("global_config", data, ["discriminator_mismatch"])

    defs = _pumpswap_struct_defs()
    config_fields = defs["GlobalConfig"]
    reader = _IdlStructReader(data, defs)
    fields: dict[str, Any] = {f["name"]: None for f in config_fields}
    structural_issues: list[str] = []
    status = "decoded"
    try:
        for field in config_fields:
            fields[field["name"]] = reader.read(field["type"], field["name"])
    except _DecodeFailure as exc:
        status = "partial" if exc.code == "body_truncated" else "malformed"
        structural_issues.append(exc.code)

    suffix = _opaque_suffix(data, reader.offset)
    warnings: list[str] = []
    if suffix["bytes"]:
        warnings.append("opaque_trailing_bytes")
    flags = fields.get("disable_flags")
    if isinstance(flags, int) and (flags & DISABLE_SELL_BIT):
        warnings.append("sell_disable_flag_set")

    return {
        "account_type": "global_config",
        "status": status,
        "fields": fields,
        "field_spans": reader.field_spans,
        "structural_issues": structural_issues,
        "warnings": sorted(set(warnings)),
        "opaque_suffix": suffix,
        "bytes_consumed": reader.offset,
    }


def decode_fee_config(
    data: bytes,
    *,
    allocation_gated: bool = True,
) -> dict[str, Any]:
    """Decode a Pump ``FeeConfig`` account.

    When ``allocation_gated=True`` (default, matching on-chain Pump program
    versioning), the field count is selected by account allocation size:
    - ``>= 4097`` bytes: ``post_exotic`` (6 fields, includes ``exotic_flat_fees``)
    - ``>= 4073`` bytes: ``post_stable`` (5 fields, includes ``stable_fee_tiers``)
    - ``>= 2512`` bytes: ``pre_stable`` (4 fields, ``fee_tiers`` only)

    Pass ``allocation_gated=False`` to decode compact/trimmed Borsh bodies
    (e.g., synthetic fixtures without zero-padded allocation space).
    """
    if len(data) > MAX_ACCOUNT_BODY_BYTES:
        return _failed_account("fee_config", data, ["body_exceeds_limit"])
    if len(data) < 8 or data[:8] != FEE_CONFIG_DISCRIMINATOR:
        return _failed_account("fee_config", data, ["discriminator_mismatch"])

    defs = _pumpswap_struct_defs()
    all_fields = defs["FeeConfig"]
    field_names = [f["name"] for f in all_fields]
    fields: dict[str, Any] = {name: None for name in field_names}

    version_label = "compact"
    if allocation_gated:
        if len(data) < 2512:
            return {
                "account_type": "fee_config",
                "fee_version": None,
                "status": "partial",
                "fields": fields,
                "field_spans": {},
                "structural_issues": ["fee_config_allocation_below_minimum_2512"],
                "warnings": [],
                "opaque_suffix": _opaque_suffix(data, 8),
                "bytes_consumed": 8,
            }
        if len(data) >= 4097:
            present_count, version_label = 6, "post_exotic"
        elif len(data) >= 4073:
            present_count, version_label = 5, "post_stable"
        else:
            present_count, version_label = 4, "pre_stable"
        selected_fields = all_fields[:present_count]
    else:
        selected_fields = all_fields

    reader = _IdlStructReader(data, defs)
    structural_issues: list[str] = []
    status = "decoded"
    try:
        for field in selected_fields:
            if not allocation_gated and reader.offset == len(data) and field["name"] in {
                "stable_fee_tiers",
                "exotic_flat_fees",
            }:
                break
            fields[field["name"]] = reader.read(field["type"], field["name"])
    except _DecodeFailure as exc:
        status = "partial" if exc.code == "body_truncated" else "malformed"
        structural_issues.append(exc.code)

    suffix = _opaque_suffix(data, reader.offset)
    warnings: list[str] = []
    if suffix["bytes"]:
        warnings.append("opaque_trailing_bytes")

    for tier_field in ("fee_tiers", "stable_fee_tiers"):
        tiers = fields.get(tier_field)
        if tiers is None:
            continue
        if tier_field == "fee_tiers" and not tiers:
            warnings.append("fee_tiers_empty")
        thresholds = [t["market_cap_lamports_threshold"] for t in tiers]
        if not _strictly_increasing(thresholds):
            warnings.append(f"{tier_field}_thresholds_not_strictly_increasing")

    return {
        "account_type": "fee_config",
        "fee_version": version_label,
        "status": status,
        "fields": fields,
        "field_spans": reader.field_spans,
        "structural_issues": structural_issues,
        "warnings": sorted(set(warnings)),
        "opaque_suffix": suffix,
        "bytes_consumed": reader.offset,
    }


def decode_spl_mint(
    data: bytes,
    *,
    owner: str = SPL_TOKEN_PROGRAM_ID,
) -> dict[str, Any]:
    """Decode a classic SPL Token (82B) or Token-2022 extended Mint account."""
    return _decode_spl_container(data, owner=owner, is_mint=True)


def decode_spl_token_account(
    data: bytes,
    *,
    owner: str = SPL_TOKEN_PROGRAM_ID,
) -> dict[str, Any]:
    """Decode a classic SPL Token (165B) or Token-2022 extended Token Account."""
    return _decode_spl_container(data, owner=owner, is_mint=False)


def _decode_spl_container(
    data: bytes,
    *,
    owner: str,
    is_mint: bool,
) -> dict[str, Any]:
    account_type_label = "spl_mint" if is_mint else "spl_token_account"
    base_length = 82 if is_mint else 165
    family = _TOKEN_FAMILIES.get(owner)
    if family is None:
        return _failed_account(account_type_label, data, ["unsupported_token_program_owner"])
    if len(data) > MAX_ACCOUNT_BODY_BYTES:
        return _failed_account(account_type_label, data, ["body_exceeds_limit"])
    if len(data) < base_length:
        return _failed_account(account_type_label, data, ["body_length_mismatch"])

    if family == "token_2022" and len(data) == 355:
        return {
            "account_type": account_type_label,
            "token_program_family": family,
            "status": "malformed",
            "fields": {},
            "token_2022": {"container_kind": "rejected_multisig_length_collision"},
            "base_fields_qualified": False,
            "extension_structure_qualified": False,
            "structural_issues": ["token_2022_multisig_length_collision"],
            "warnings": [],
            "opaque_suffix": _opaque_suffix(data, 0),
            "bytes_consumed": 0,
        }

    structural_issues: list[str] = []
    warnings: list[str] = []
    fields, base_issues, base_warnings = (
        _decode_mint_base(data[:base_length])
        if is_mint
        else _decode_token_account_base(data[:base_length])
    )
    structural_issues.extend(base_issues)
    warnings.extend(base_warnings)
    base_qualified = bool(fields) and not base_issues

    if family == "classic_spl_token":
        if len(data) != base_length:
            structural_issues.append("body_length_mismatch")
        return {
            "account_type": account_type_label,
            "token_program_family": family,
            "status": "decoded" if not structural_issues else "malformed",
            "fields": fields,
            "token_2022": None,
            "base_fields_qualified": base_qualified and not structural_issues,
            "extension_structure_qualified": not structural_issues,
            "structural_issues": sorted(set(structural_issues)),
            "warnings": sorted(set(warnings)),
            "opaque_suffix": _opaque_suffix(data, base_length),
            "bytes_consumed": base_length,
        }

    if len(data) == base_length:
        return {
            "account_type": account_type_label,
            "token_program_family": family,
            "status": "decoded" if not structural_issues else "malformed",
            "fields": fields,
            "token_2022": {
                "container_kind": "base_only",
                "account_type_byte": None,
                "extensions": [],
            },
            "base_fields_qualified": base_qualified,
            "extension_structure_qualified": not structural_issues,
            "structural_issues": sorted(set(structural_issues)),
            "warnings": sorted(set(warnings)),
            "opaque_suffix": _opaque_suffix(data, base_length),
            "bytes_consumed": base_length,
        }

    if len(data) < 166:
        structural_issues.append("body_length_mismatch")
        return {
            "account_type": account_type_label,
            "token_program_family": family,
            "status": "partial" if base_qualified else "malformed",
            "fields": fields,
            "token_2022": {"container_kind": "truncated_extended"},
            "base_fields_qualified": base_qualified,
            "extension_structure_qualified": False,
            "structural_issues": sorted(set(structural_issues)),
            "warnings": sorted(set(warnings)),
            "opaque_suffix": _opaque_suffix(data, base_length),
            "bytes_consumed": base_length,
        }

    if is_mint and any(data[82:165]):
        structural_issues.append("token_2022_mint_padding_nonzero")

    acc_type_byte = data[165]
    expected_byte = 1 if is_mint else 2
    if acc_type_byte not in (0, 1, 2):
        structural_issues.append("token_2022_account_type_invalid")
    elif acc_type_byte != expected_byte:
        structural_issues.append("token_2022_account_type_mismatch")

    expected_base = "mint" if is_mint else "account"
    extensions, end_offset, tlv_issues = _parse_token_2022_tlv(data, expected_base)
    structural_issues.extend(tlv_issues)
    if extensions:
        warnings.append("token_2022_extensions_present")

    ext_ok = not any(code.startswith("token_2022_") for code in structural_issues)
    status = "decoded" if not structural_issues else "partial" if base_qualified else "malformed"
    return {
        "account_type": account_type_label,
        "token_program_family": family,
        "status": status,
        "fields": fields,
        "token_2022": {
            "container_kind": "extended",
            "account_type_byte": acc_type_byte,
            "account_type_name": {0: "uninitialized", 1: "mint", 2: "account"}.get(
                acc_type_byte
            ),
            "extensions": extensions,
        },
        "base_fields_qualified": base_qualified,
        "extension_structure_qualified": ext_ok,
        "structural_issues": sorted(set(structural_issues)),
        "warnings": sorted(set(warnings)),
        "opaque_suffix": _opaque_suffix(data, end_offset),
        "bytes_consumed": end_offset,
    }


def _decode_mint_base(base: bytes) -> tuple[dict[str, Any], list[str], list[str]]:
    reader = _BinaryReader(base)
    try:
        fields = {
            "mint_authority": reader.coption_pubkey(),
            "supply_raw": reader.u64(),
            "decimals": reader.u8(),
            "is_initialized": reader.boolean(),
            "freeze_authority": reader.coption_pubkey(),
        }
    except _DecodeFailure as exc:
        return {}, [exc.code], []
    warnings = ["base_state_uninitialized"] if not fields["is_initialized"] else []
    return fields, [], warnings


def _decode_token_account_base(
    base: bytes,
) -> tuple[dict[str, Any], list[str], list[str]]:
    reader = _BinaryReader(base)
    try:
        mint = reader.pubkey()
        owner = reader.pubkey()
        amount = reader.u64()
        delegate = reader.coption_pubkey()
        state_ord = reader.u8()
        if state_ord not in (0, 1, 2):
            raise _DecodeFailure("invalid_token_account_state")
        is_native = reader.coption_u64()
        delegated_amount = reader.u64()
        close_authority = reader.coption_pubkey()
    except _DecodeFailure as exc:
        return {}, [exc.code], []

    state_name = ("uninitialized", "initialized", "frozen")[state_ord]
    fields = {
        "mint": mint,
        "owner": owner,
        "amount_raw": amount,
        "delegate": delegate,
        "state": state_name,
        "state_ordinal": state_ord,
        "is_native": is_native is not None,
        "is_native_rent_exempt_reserve": is_native,
        "delegated_amount_raw": delegated_amount,
        "close_authority": close_authority,
    }
    warnings: list[str] = []
    if state_ord == 0:
        warnings.append("base_state_uninitialized")
    elif state_ord == 2:
        warnings.append("token_account_frozen")
    return fields, [], warnings


def _parse_token_2022_tlv(
    body: bytes, expected_base: str
) -> tuple[list[dict[str, Any]], int, list[str]]:
    descriptors: list[dict[str, Any]] = []
    issues: list[str] = []
    seen: set[int] = set()
    offset = 166

    while offset < len(body):
        remaining = len(body) - offset
        if remaining < 2:
            issues.append("token_2022_unused_or_terminal_bytes")
            break
        type_id = int.from_bytes(body[offset : offset + 2], "little")
        if type_id == 0:
            # Type 0 marks uninitialized/terminal TLV padding.
            break
        info = TOKEN_2022_EXTENSION_TYPES.get(type_id)
        if info is None:
            issues.append("token_2022_unknown_extension_type")
            break
        if remaining < 4:
            issues.append("token_2022_tlv_header_truncated")
            break
        if len(descriptors) >= MAX_TOKEN_2022_TLV_DESCRIPTORS:
            issues.append("token_2022_extension_descriptor_limit_exceeded")
            break
        length = int.from_bytes(body[offset + 2 : offset + 4], "little")
        val_start = offset + 4
        val_end = val_start + length
        if val_end > len(body):
            issues.append("token_2022_tlv_value_truncated")
            break

        ext_name, ext_base = info
        val_bytes = body[val_start:val_end]
        descriptors.append(
            {
                "type_id": type_id,
                "type_name": ext_name,
                "offset": offset,
                "value_length": length,
                "value_hex": val_bytes.hex(),
                "value_sha256": hashlib.sha256(val_bytes).hexdigest(),
            }
        )
        if ext_base != expected_base:
            issues.append("token_2022_extension_base_mismatch")
        if type_id in seen:
            issues.append("token_2022_duplicate_extension_type")
        seen.add(type_id)
        offset = val_end

    return descriptors, offset, issues


def decode_rpc_account(
    role: str,
    address: str,
    account_info: Mapping[str, Any] | None,
    *,
    pool_layout: str = "v271",
    fee_allocation_gated: bool = True,
) -> dict[str, Any]:
    """Decode one Solana RPC ``getAccountInfo`` / ``getMultipleAccounts`` entry."""
    role_owners: dict[str, tuple[str, ...]] = {
        "bonding_curve": (PUMPFUN_PROGRAM_ID,),
        "global": (PUMPFUN_PROGRAM_ID,),
        "pool": (PUMPSWAP_PROGRAM_ID,),
        "global_config": (PUMPSWAP_PROGRAM_ID,),
        "fee_config": (PUMP_FEES_PROGRAM_ID,),
        "base_mint": (SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID),
        "quote_mint": (SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID),
        "base_vault": (SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID),
        "quote_vault": (SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID),
    }
    base_result: dict[str, Any] = {
        "role": role,
        "address": address,
        "owner": None,
        "lamports": None,
        "space": None,
        "status": "malformed",
        "fields": {},
        "structural_issues": [],
        "warnings": [],
    }
    if role not in role_owners:
        base_result["structural_issues"] = ["unsupported_role"]
        return base_result
    if not is_valid_pubkey(address):
        base_result["structural_issues"] = ["invalid_account_address"]
        return base_result
    if account_info is None:
        base_result["status"] = "missing"
        base_result["structural_issues"] = ["account_not_found"]
        return base_result
    if not isinstance(account_info, Mapping):
        base_result["structural_issues"] = ["account_info_not_object"]
        return base_result

    owner = account_info.get("owner")
    lamports = account_info.get("lamports")
    space = account_info.get("space")
    base_result.update(owner=owner, lamports=lamports, space=space)

    if owner not in role_owners[role]:
        base_result["structural_issues"] = ["account_owner_mismatch"]
        return base_result
    if (
        account_info.get("executable") is not False
        or type(lamports) is not int
        or lamports < 0
    ):
        base_result["structural_issues"] = ["nonexecutable_account_metadata_invalid"]
        return base_result

    raw_data = account_info.get("data")
    if (
        not isinstance(raw_data, list)
        or len(raw_data) != 2
        or raw_data[1] != "base64"
        or not isinstance(raw_data[0], str)
    ):
        base_result["structural_issues"] = ["base64_account_data_required"]
        return base_result
    try:
        body = base64.b64decode(raw_data[0], validate=True)
    except (ValueError, binascii.Error):
        base_result["structural_issues"] = ["invalid_base64_account_data"]
        return base_result
    if space is not None and space != len(body):
        base_result["structural_issues"] = ["declared_space_differs_from_body"]
        return base_result

    if role == "bonding_curve":
        decoded = decode_bonding_curve(body)
    elif role == "global":
        decoded = decode_pump_global(body)
    elif role == "pool":
        decoded = decode_pool(body, layout=pool_layout)
    elif role == "global_config":
        decoded = decode_global_config(body)
    elif role == "fee_config":
        decoded = decode_fee_config(body, allocation_gated=fee_allocation_gated)
    elif role in ("base_mint", "quote_mint"):
        decoded = decode_spl_mint(body, owner=str(owner))
    else:
        decoded = decode_spl_token_account(body, owner=str(owner))

    return {**base_result, **decoded}


def _failed_account(
    account_type: str, data: bytes, issues: list[str]
) -> dict[str, Any]:
    return {
        "account_type": account_type,
        "status": "malformed",
        "fields": {},
        "structural_issues": sorted(set(issues)),
        "warnings": [],
        "opaque_suffix": _opaque_suffix(data, 0),
        "bytes_consumed": 0,
    }
