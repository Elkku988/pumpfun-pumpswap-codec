"""Exact integer PumpSwap AMM quote, fee-tier, and price-impact arithmetic.

All calculations use exact Python integers (no floating-point rounding) and
follow the ceiling fee convention ``(amount * bps + 9999) // 10000``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from .accounts import decode_rpc_account
from .base58 import derive_canonical_pool_creator
from .constants import (
    DISABLE_BUY_BIT,
    DISABLE_SELL_BIT,
    I128_MAX,
    I128_MIN,
    KNOWN_DISABLE_FLAGS_MASK,
    MAYHEM_FIXED_SUPPLY_RAW,
    PUMP_FEES_PROGRAM_ID,
    PUMPSWAP_FEE_CONFIG,
    PUMPSWAP_GLOBAL_CONFIG,
    PUMPSWAP_PROGRAM_ID,
    SPL_TOKEN_PROGRAM_ID,
    SYSTEM_PROGRAM_ZERO,
    TOKEN_2022_PROGRAM_ID,
    U64_MAX,
    WSOL_MINT,
)

REQUIRED_RPC_ROLES = (
    "pool",
    "base_vault",
    "quote_vault",
    "base_mint",
    "quote_mint",
    "global_config",
    "fee_config",
)
_RATE_KEYS = ("lp_fee_bps", "protocol_fee_bps", "creator_fee_bps")


@dataclass(frozen=True, slots=True)
class PoolState:
    """Normalized integer AMM state for exact PumpSwap buy/sell quoting."""

    base_reserve: int
    real_quote_reserve: int
    virtual_quote_reserve: int
    lp_fee_bps: int
    protocol_fee_bps: int
    creator_fee_bps: int
    creator_active: bool = True
    disable_flags: int = 0

    def validate(self) -> list[str]:
        reasons: list[str] = []
        if type(self.base_reserve) is not int or not (1 <= self.base_reserve <= U64_MAX):
            reasons.append("invalid_base_reserve")
        if type(self.real_quote_reserve) is not int or not (
            1 <= self.real_quote_reserve <= U64_MAX
        ):
            reasons.append("invalid_real_quote_reserve")
        if type(self.virtual_quote_reserve) is not int or not (
            I128_MIN <= self.virtual_quote_reserve <= I128_MAX
        ):
            reasons.append("invalid_virtual_quote_reserve")
        if (
            not reasons
            and self.real_quote_reserve + self.virtual_quote_reserve <= 0
        ):
            reasons.append("nonpositive_effective_quote_reserve")
        for name in ("lp_fee_bps", "protocol_fee_bps", "creator_fee_bps"):
            val = getattr(self, name)
            if type(val) is not int or val < 0:
                reasons.append(f"invalid_{name}")
        if type(self.creator_active) is not bool:
            reasons.append("creator_active_must_be_bool")
        if type(self.disable_flags) is not int or not (
            0 <= self.disable_flags <= KNOWN_DISABLE_FLAGS_MASK
        ):
            reasons.append("invalid_disable_flags")
        return reasons

    @property
    def effective_quote_reserve(self) -> int:
        return self.real_quote_reserve + self.virtual_quote_reserve


def ceil_bps(amount: int, bps: int) -> int:
    """Compute ``ceil(amount * bps / 10_000)`` in exact integer arithmetic."""
    return (amount * bps + 9999) // 10000


def compute_fee_rates(
    pool_fields: Mapping[str, Any],
    global_config_fields: Mapping[str, Any],
    fee_config_fields: Mapping[str, Any],
    *,
    base_supply: int,
    base_reserve: int,
    real_quote_reserve: int,
    virtual_quote_reserve: int,
) -> dict[str, Any]:
    """Select PumpSwap LP, protocol, and creator fee bps for a pool snapshot.

    Rules:
    - Canonical Pump.fun-migrated pools (where ``pool.creator`` matches the
      ``["pool-authority", base_mint]`` PDA under Pump.fun) use tiered
      ``fee_config.fee_tiers`` indexed by implied market cap.
    - Non-canonical pools use ``fee_config.flat_fees``.
    - In Mayhem mode, implied market cap uses the fixed supply ``10**15``
      instead of ``base_supply``.
    - When ``global_config.creator_fee_configurable`` is True and
      ``pool.creator_fee_bps > 0``, the pool-level creator fee overrides the
      schedule's creator fee.
    """
    for key in ("creator", "base_mint", "is_mayhem_mode", "creator_fee_bps"):
        if key not in pool_fields:
            raise ValueError(f"missing pool field: {key}")
    if type(pool_fields["is_mayhem_mode"]) is not bool:
        raise ValueError("pool.is_mayhem_mode must be bool")
    if type(global_config_fields.get("creator_fee_configurable")) is not bool:
        raise ValueError("global_config.creator_fee_configurable must be bool")
    for name, val in (
        ("base_supply", base_supply),
        ("base_reserve", base_reserve),
        ("real_quote_reserve", real_quote_reserve),
        ("virtual_quote_reserve", virtual_quote_reserve),
        ("pool.creator_fee_bps", pool_fields["creator_fee_bps"]),
    ):
        if type(val) is not int:
            raise ValueError(f"{name} must be int")
    if (
        base_reserve <= 0
        or base_supply <= 0
        or real_quote_reserve < 0
        or real_quote_reserve + virtual_quote_reserve < 0
        or pool_fields["creator_fee_bps"] < 0
    ):
        raise ValueError("fee input domain invalid")

    canonical_creator, bump = derive_canonical_pool_creator(pool_fields["base_mint"])
    is_canonical = canonical_creator == pool_fields["creator"]
    supply_basis = (
        MAYHEM_FIXED_SUPPLY_RAW if pool_fields["is_mayhem_mode"] else base_supply
    )
    market_cap_lamports = (
        (real_quote_reserve + virtual_quote_reserve) * supply_basis // base_reserve
    )

    selected_threshold: int | None = None
    if not is_canonical:
        selected = fee_config_fields.get("flat_fees")
    else:
        tiers = fee_config_fields.get("fee_tiers")
        if not isinstance(tiers, list) or not tiers:
            raise ValueError("fee_config.fee_tiers missing or empty")
        thresholds = [t.get("market_cap_lamports_threshold") for t in tiers]
        if any(type(v) is not int or v < 0 for v in thresholds) or thresholds != sorted(
            set(thresholds)
        ):
            raise ValueError("fee_tiers thresholds must be strictly increasing non-negative ints")
        chosen = next(
            (t for t in reversed(tiers) if market_cap_lamports >= t["market_cap_lamports_threshold"]),
            tiers[0],
        )
        selected = chosen["fees"]
        selected_threshold = chosen["market_cap_lamports_threshold"]

    if not isinstance(selected, Mapping) or any(
        type(selected.get(k)) is not int or selected[k] < 0 for k in _RATE_KEYS
    ):
        raise ValueError("selected fee rates missing or invalid")

    rates = {k: selected[k] for k in _RATE_KEYS}
    creator_override = bool(
        global_config_fields["creator_fee_configurable"]
        and pool_fields["creator_fee_bps"] > 0
    )
    if creator_override:
        rates["creator_fee_bps"] = pool_fields["creator_fee_bps"]

    return {
        "rates": rates,
        "is_canonical_pool": is_canonical,
        "canonical_creator": canonical_creator,
        "canonical_creator_bump": bump,
        "market_cap_lamports": market_cap_lamports,
        "supply_basis_raw": supply_basis,
        "selected_tier_threshold": selected_threshold,
        "creator_override_applied": creator_override,
    }


def compute_price_impact_bps(
    state: PoolState,
    *,
    side: str,
    base_amount: int,
    internal_quote: int,
    max_impact_bps: int | None = None,
) -> dict[str, Any]:
    """Compute exact rational price impact (fees excluded) relative to spot price."""
    if side not in ("buy", "sell"):
        raise ValueError("side must be 'buy' or 'sell'")
    if type(base_amount) is not int or base_amount <= 0:
        raise ValueError("base_amount must be a positive int")
    if type(internal_quote) is not int or internal_quote < 0:
        raise ValueError("internal_quote must be a non-negative int")

    effective = state.effective_quote_reserve
    denom = effective * base_amount
    if side == "buy":
        num = internal_quote * state.base_reserve - denom
    else:
        num = denom - internal_quote * state.base_reserve

    bps_floor = (num * 10000 // denom) if denom > 0 else 0
    within_limit = (
        None
        if max_impact_bps is None
        else (num >= 0 and num * 10000 <= max_impact_bps * denom)
    )
    return {
        "side": side,
        "numerator": num,
        "denominator": denom,
        "impact_bps_floor": bps_floor,
        "max_impact_bps": max_impact_bps,
        "within_limit": within_limit,
    }


def quote_sell_base_in(
    state: PoolState,
    base_in: int,
    *,
    max_impact_bps: int | None = None,
) -> dict[str, Any]:
    """Exact integer PumpSwap ``sellBaseInput`` quote."""
    reasons = state.validate()
    if reasons:
        return {"status": "invalid_state", "reason_codes": reasons}
    if type(base_in) is not int or base_in <= 0:
        return {"status": "invalid_input", "reason_codes": ["base_in_must_be_positive_int"]}
    if state.base_reserve + base_in > U64_MAX:
        return {"status": "rejected", "reason_codes": ["post_credit_base_reserve_exceeds_u64"]}
    if state.disable_flags & DISABLE_SELL_BIT:
        return {"status": "rejected", "reason_codes": ["sell_disabled"]}

    gross = state.effective_quote_reserve * base_in // (state.base_reserve + base_in)
    lp_fee = ceil_bps(gross, state.lp_fee_bps)
    protocol_fee = ceil_bps(gross, state.protocol_fee_bps)
    creator_fee = ceil_bps(gross, state.creator_fee_bps) if state.creator_active else 0
    venue_debit = gross - lp_fee
    user_quote_out = gross - lp_fee - protocol_fee - creator_fee

    payload = {
        "base_in": base_in,
        "internal_gross_quote": gross,
        "lp_fee": lp_fee,
        "protocol_fee": protocol_fee,
        "creator_fee": creator_fee,
        "venue_quote_debit": venue_debit,
        "user_quote_out": user_quote_out,
        "impact": compute_price_impact_bps(
            state,
            side="sell",
            base_amount=base_in,
            internal_quote=gross,
            max_impact_bps=max_impact_bps,
        ),
    }
    if state.real_quote_reserve < venue_debit:
        return {
            "status": "rejected",
            "reason_codes": ["insufficient_real_quote_reserve"],
            **payload,
        }
    if user_quote_out < 0:
        return {"status": "rejected", "reason_codes": ["negative_user_output"], **payload}
    if max_impact_bps is not None and not payload["impact"]["within_limit"]:
        return {"status": "rejected", "reason_codes": ["impact_exceeds_limit"], **payload}
    return {"status": "ok", "reason_codes": [], **payload}


def quote_buy_exact_quote_in(
    state: PoolState,
    quote_in: int,
    *,
    max_impact_bps: int | None = None,
) -> dict[str, Any]:
    """Exact integer PumpSwap ``buyQuoteInput`` (exact spendable quote in) quote."""
    reasons = state.validate()
    if reasons:
        return {"status": "invalid_state", "reason_codes": reasons}
    if type(quote_in) is not int or quote_in <= 0:
        return {"status": "invalid_input", "reason_codes": ["quote_in_must_be_positive_int"]}
    if state.real_quote_reserve + quote_in > U64_MAX:
        return {"status": "rejected", "reason_codes": ["quote_reserve_overflow"]}
    if state.disable_flags & DISABLE_BUY_BIT:
        return {"status": "rejected", "reason_codes": ["buy_disabled"]}

    total_bps = (
        state.lp_fee_bps
        + state.protocol_fee_bps
        + (state.creator_fee_bps if state.creator_active else 0)
    )
    before = quote_in * 10000 // (10000 + total_bps)
    lp_fee = ceil_bps(before, state.lp_fee_bps)
    protocol_fee = ceil_bps(before, state.protocol_fee_bps)
    creator_fee = ceil_bps(before, state.creator_fee_bps) if state.creator_active else 0
    total_fees = lp_fee + protocol_fee + creator_fee

    correction = max(0, before + total_fees - quote_in)
    internal = before - correction
    curve_input = internal - 1
    if curve_input <= 0:
        return {
            "status": "rejected",
            "reason_codes": ["budget_too_small_for_positive_curve_input"],
            "quote_in": quote_in,
            "internal_quote": internal,
            "budget_correction": correction,
        }

    base_out = state.base_reserve * curve_input // (state.effective_quote_reserve + curve_input)
    if not (0 < base_out < state.base_reserve):
        return {
            "status": "rejected",
            "reason_codes": ["base_output_outside_reserve_domain"],
            "quote_in": quote_in,
            "base_out": base_out,
        }

    impact = compute_price_impact_bps(
        state,
        side="buy",
        base_amount=base_out,
        internal_quote=internal,
        max_impact_bps=max_impact_bps,
    )
    payload = {
        "quote_in": quote_in,
        "base_out": base_out,
        "internal_quote": internal,
        "curve_input": curve_input,
        "lp_fee": lp_fee,
        "protocol_fee": protocol_fee,
        "creator_fee": creator_fee,
        "budget_correction": correction,
        "budget_remainder": quote_in - internal - total_fees,
        "impact": impact,
    }
    if max_impact_bps is not None and not impact["within_limit"]:
        return {"status": "rejected", "reason_codes": ["impact_exceeds_limit"], **payload}
    return {"status": "ok", "reason_codes": [], **payload}


def quote_buy_exact_base_out(
    state: PoolState,
    base_out: int,
    *,
    max_impact_bps: int | None = None,
) -> dict[str, Any]:
    """Exact integer PumpSwap ``buyBaseInput`` (exact base tokens out) quote."""
    reasons = state.validate()
    if reasons:
        return {"status": "invalid_state", "reason_codes": reasons}
    if type(base_out) is not int or base_out <= 0:
        return {"status": "invalid_input", "reason_codes": ["base_out_must_be_positive_int"]}
    if state.disable_flags & DISABLE_BUY_BIT:
        return {"status": "rejected", "reason_codes": ["buy_disabled"]}
    if base_out >= state.base_reserve:
        return {"status": "rejected", "reason_codes": ["base_target_depletes_reserve"]}

    b = state.base_reserve
    internal = (state.effective_quote_reserve * base_out + (b - base_out) - 1) // (
        b - base_out
    )
    lp_fee = ceil_bps(internal, state.lp_fee_bps)
    protocol_fee = ceil_bps(internal, state.protocol_fee_bps)
    creator_fee = ceil_bps(internal, state.creator_fee_bps) if state.creator_active else 0
    gross_quote_in = internal + lp_fee + protocol_fee + creator_fee
    if gross_quote_in > U64_MAX:
        return {"status": "rejected", "reason_codes": ["quote_amount_exceeds_u64"]}

    impact = compute_price_impact_bps(
        state,
        side="buy",
        base_amount=base_out,
        internal_quote=internal,
        max_impact_bps=max_impact_bps,
    )
    payload = {
        "base_out": base_out,
        "internal_quote": internal,
        "lp_fee": lp_fee,
        "protocol_fee": protocol_fee,
        "creator_fee": creator_fee,
        "gross_quote_in": gross_quote_in,
        "impact": impact,
    }
    if max_impact_bps is not None and not impact["within_limit"]:
        return {"status": "rejected", "reason_codes": ["impact_exceeds_limit"], **payload}
    return {"status": "ok", "reason_codes": [], **payload}


def quote_from_rpc_accounts(
    roles: Mapping[str, str],
    rpc_accounts: Mapping[str, Mapping[str, Any] | None],
    *,
    base_in: int | None = None,
    pool_layout: str = "v271",
    fee_allocation_gated: bool = True,
) -> dict[str, Any]:
    """Decode a 7-account PumpSwap RPC snapshot and compute a sell quote.

    ``roles`` maps each name in ``REQUIRED_RPC_ROLES`` to its Base58 address.
    ``rpc_accounts`` maps each address to its Solana RPC ``account_info`` dict.
    When ``base_in`` is omitted, defaults to ``base_reserve // 1000`` (0.1% of pool).
    """
    if set(roles) != set(REQUIRED_RPC_ROLES) or len(set(roles.values())) != 7:
        return {
            "status": "invalid_input",
            "reason_codes": ["exact_seven_distinct_roles_required"],
            "decoded_accounts": {},
        }

    decoded = {
        role: decode_rpc_account(
            role,
            address,
            rpc_accounts.get(address),
            pool_layout=pool_layout,
            fee_allocation_gated=fee_allocation_gated,
        )
        for role, address in roles.items()
    }

    reasons: list[str] = []
    for role, item in decoded.items():
        if role in ("pool", "global_config", "fee_config"):
            if item["status"] != "decoded":
                reasons.append(f"{role}_not_decoded")
        else:
            if not item.get("base_fields_qualified"):
                reasons.append(f"{role}_base_fields_unqualified")
            elif not item.get("extension_structure_qualified") or item["structural_issues"]:
                reasons.append(f"{role}_extension_structure_unqualified")
    if reasons:
        return {
            "status": "unqualified_accounts",
            "reason_codes": sorted(set(reasons)),
            "decoded_accounts": decoded,
        }

    p = decoded["pool"]["fields"]
    g = decoded["global_config"]["fields"]
    f = decoded["fee_config"]["fields"]
    bv = decoded["base_vault"]["fields"]
    qv = decoded["quote_vault"]["fields"]
    bm = decoded["base_mint"]["fields"]
    qm = decoded["quote_mint"]["fields"]

    for field, role in (
        ("base_mint", "base_mint"),
        ("quote_mint", "quote_mint"),
        ("pool_base_token_account", "base_vault"),
        ("pool_quote_token_account", "quote_vault"),
    ):
        if p.get(field) != roles[role]:
            reasons.append(f"pool_role_mismatch:{field}")
    if roles["global_config"] != PUMPSWAP_GLOBAL_CONFIG or roles["fee_config"] != PUMPSWAP_FEE_CONFIG:
        reasons.append("nonstandard_config_account_address")
    if roles["quote_mint"] != WSOL_MINT:
        reasons.append("quote_mint_not_wsol")
    for role, expected_owner in (
        ("pool", PUMPSWAP_PROGRAM_ID),
        ("global_config", PUMPSWAP_PROGRAM_ID),
        ("fee_config", PUMP_FEES_PROGRAM_ID),
        ("quote_vault", SPL_TOKEN_PROGRAM_ID),
        ("quote_mint", SPL_TOKEN_PROGRAM_ID),
    ):
        if decoded[role]["owner"] != expected_owner:
            reasons.append(f"{role}_owner_mismatch")
    if decoded["base_vault"]["owner"] != decoded["base_mint"]["owner"]:
        reasons.append("base_vault_mint_program_mismatch")
    if decoded["base_mint"]["owner"] not in (SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID):
        reasons.append("base_token_program_unsupported")

    for prefix, vault in (("base", bv), ("quote", qv)):
        if vault.get("mint") != roles[f"{prefix}_mint"] or vault.get("owner") != roles["pool"]:
            reasons.append(f"{prefix}_vault_authority_or_mint_mismatch")
        if vault.get("state") != "initialized":
            reasons.append(f"{prefix}_vault_not_initialized_unfrozen")
    if not bm.get("is_initialized") or not qm.get("is_initialized") or qm.get("decimals") != 9:
        reasons.append("mint_initialization_or_wsol_decimals_invalid")
    if not qv.get("is_native"):
        reasons.append("quote_vault_not_native_wsol")
    if p.get("is_cashback_coin") is True or p.get("is_holder_reward") is True:
        reasons.append("reward_or_cashback_pool_outside_standard_model")

    if reasons:
        return {
            "status": "unqualified_accounts",
            "reason_codes": sorted(set(reasons)),
            "decoded_accounts": decoded,
        }

    b = bv["amount_raw"]
    r = qv["amount_raw"]
    v = p["virtual_quote_reserves"]
    try:
        fee_lookup = compute_fee_rates(
            p,
            g,
            f,
            base_supply=bm["supply_raw"],
            base_reserve=b,
            real_quote_reserve=r,
            virtual_quote_reserve=v,
        )
    except ValueError as exc:
        return {
            "status": "fee_lookup_failed",
            "reason_codes": [str(exc)],
            "decoded_accounts": decoded,
        }

    rates = fee_lookup["rates"]
    state = PoolState(
        base_reserve=b,
        real_quote_reserve=r,
        virtual_quote_reserve=v,
        lp_fee_bps=rates["lp_fee_bps"],
        protocol_fee_bps=rates["protocol_fee_bps"],
        creator_fee_bps=rates["creator_fee_bps"],
        creator_active=(p["coin_creator"] != SYSTEM_PROGRAM_ZERO),
        disable_flags=g["disable_flags"],
    )
    qty = (b // 1000) if base_in is None else base_in
    quote = quote_sell_base_in(state, qty)
    return {
        "status": quote["status"],
        "reason_codes": quote["reason_codes"],
        "state": state,
        "fee_lookup": fee_lookup,
        "quote": quote,
        "decoded_accounts": decoded,
    }
