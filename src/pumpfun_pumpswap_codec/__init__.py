"""Zero-dependency Python codec for Pump.fun & PumpSwap transactions, accounts, and AMM quotes."""

from .accounts import (
    decode_bonding_curve,
    decode_fee_config,
    decode_global_config,
    decode_pool,
    decode_pump_global,
    decode_rpc_account,
    decode_spl_mint,
    decode_spl_token_account,
)
from .amm import (
    PoolState,
    ceil_bps,
    compute_fee_rates,
    compute_price_impact_bps,
    quote_buy_exact_base_out,
    quote_buy_exact_quote_in,
    quote_from_rpc_accounts,
    quote_sell_base_in,
)
from .base58 import (
    b58decode,
    b58encode,
    create_program_address,
    derive_canonical_pool_creator,
    find_program_address,
    is_on_ed25519_curve,
    is_valid_pubkey,
)
from .constants import (
    ANCHOR_EVENT_CPI_TAG_HEX,
    PUMP_FEES_PROGRAM_ID,
    PUMPFUN_PROGRAM_ID,
    PUMPSWAP_FEE_CONFIG,
    PUMPSWAP_GLOBAL_CONFIG,
    PUMPSWAP_PROGRAM_ID,
    SPL_TOKEN_PROGRAM_ID,
    TOKEN_2022_PROGRAM_ID,
    WSOL_MINT,
)
from .instructions import (
    OPAQUE_TAIL_DECODE_STATUS,
    ProtocolRegistry,
    RegistryError,
    classify_pumpswap_actor,
    decode_anchor_event,
    decode_instruction_arguments,
    decode_transaction_anchor_events,
    flatten_transaction_instructions,
    load_registry,
    resolve_transaction_accounts,
)

__all__ = [
    # Constants
    "ANCHOR_EVENT_CPI_TAG_HEX",
    "OPAQUE_TAIL_DECODE_STATUS",
    "PUMPFUN_PROGRAM_ID",
    "PUMPSWAP_PROGRAM_ID",
    "PUMP_FEES_PROGRAM_ID",
    "PUMPSWAP_GLOBAL_CONFIG",
    "PUMPSWAP_FEE_CONFIG",
    "SPL_TOKEN_PROGRAM_ID",
    "TOKEN_2022_PROGRAM_ID",
    "WSOL_MINT",
    # Base58 & PDA
    "b58encode",
    "b58decode",
    "is_valid_pubkey",
    "is_on_ed25519_curve",
    "create_program_address",
    "find_program_address",
    "derive_canonical_pool_creator",
    # Instructions & Events
    "ProtocolRegistry",
    "RegistryError",
    "load_registry",
    "resolve_transaction_accounts",
    "decode_instruction_arguments",
    "decode_anchor_event",
    "flatten_transaction_instructions",
    "decode_transaction_anchor_events",
    "classify_pumpswap_actor",
    # Accounts
    "decode_bonding_curve",
    "decode_pump_global",
    "decode_pool",
    "decode_global_config",
    "decode_fee_config",
    "decode_spl_mint",
    "decode_spl_token_account",
    "decode_rpc_account",
    # AMM Math
    "PoolState",
    "ceil_bps",
    "compute_fee_rates",
    "compute_price_impact_bps",
    "quote_sell_base_in",
    "quote_buy_exact_quote_in",
    "quote_buy_exact_base_out",
    "quote_from_rpc_accounts",
]
