"""Program IDs, discriminators, and protocol constants for Pump.fun and PumpSwap."""

from __future__ import annotations

from types import MappingProxyType

# Core Solana / SPL program IDs
SPL_TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
WSOL_MINT = "So11111111111111111111111111111111111111112"
SYSTEM_PROGRAM_ZERO = "11111111111111111111111111111111"

# Pump.fun / PumpSwap / Pump Fees program IDs and well-known PDAs
PUMPFUN_PROGRAM_ID = "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P"
PUMPSWAP_PROGRAM_ID = "pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"
PUMP_FEES_PROGRAM_ID = "pfeeUxB6jkeY1Hxd7CsFCAjcbHA9rWtchMGdZ6VojVZ"
PUMPSWAP_GLOBAL_CONFIG = "ADyA8hdefvWN2dbGGWFotbzWxrAvLW83WG6QCVXvJKqw"
PUMPSWAP_FEE_CONFIG = "5PHirr8joyTMp9JMm6nW7hNDVyEYdkzDqazxPD7RaTjx"

# Anchor Event CPI 8-byte tag (`emit_cpi!`)
ANCHOR_EVENT_CPI_TAG_HEX = "e445a52e51cb9a1d"

# Account discriminators (first 8 bytes of Anchor account data)
BONDING_CURVE_DISCRIMINATOR = bytes.fromhex("17b7f83760d8ac60")
PUMP_GLOBAL_DISCRIMINATOR = bytes.fromhex("a7e8e8b1c86c727f")
PUMPSWAP_POOL_DISCRIMINATOR = bytes.fromhex("f19a6d0411b16dbc")
PUMPSWAP_GLOBAL_CONFIG_DISCRIMINATOR = bytes.fromhex("95089ccaa0fcb0d9")
FEE_CONFIG_DISCRIMINATOR = bytes.fromhex("8f3492bbdb7b4c9b")

# PumpSwap GlobalConfig.disable_flags bitmasks
DISABLE_CREATE_POOL_BIT = 1 << 0
DISABLE_DEPOSIT_BIT = 1 << 1
DISABLE_WITHDRAW_BIT = 1 << 2
DISABLE_BUY_BIT = 1 << 3
DISABLE_SELL_BIT = 1 << 4
KNOWN_DISABLE_FLAGS_MASK = 0b11111

# Integer limits & decoding safety bounds
U64_MAX = (1 << 64) - 1
I128_MIN = -(1 << 127)
I128_MAX = (1 << 127) - 1
MAX_INSTRUCTION_DATA_BYTES = 256 * 1024
MAX_EVENT_DATA_BYTES = 1024 * 1024
MAX_ACCOUNT_BODY_BYTES = 1024 * 1024
MAX_BORSH_STRING_BYTES = 16 * 1024
MAX_BORSH_VECTOR_ITEMS = 1024
MAX_TOKEN_2022_TLV_DESCRIPTORS = 4096

# Mayhem mode fixed virtual supply used in PumpSwap market-cap tiering
MAYHEM_FIXED_SUPPLY_RAW = 10**15

# SPL Token-2022 extension type registry: type_id -> (name, base_kind)
TOKEN_2022_EXTENSION_TYPES: MappingProxyType[int, tuple[str, str]] = MappingProxyType(
    {
        1: ("transfer_fee_config", "mint"),
        2: ("transfer_fee_amount", "account"),
        3: ("mint_close_authority", "mint"),
        4: ("confidential_transfer_mint", "mint"),
        5: ("confidential_transfer_account", "account"),
        6: ("default_account_state", "mint"),
        7: ("immutable_owner", "account"),
        8: ("memo_transfer", "account"),
        9: ("non_transferable", "mint"),
        10: ("interest_bearing_config", "mint"),
        11: ("cpi_guard", "account"),
        12: ("permanent_delegate", "mint"),
        13: ("non_transferable_account", "account"),
        14: ("transfer_hook", "mint"),
        15: ("transfer_hook_account", "account"),
        16: ("confidential_transfer_fee_config", "mint"),
        17: ("confidential_transfer_fee_amount", "account"),
        18: ("metadata_pointer", "mint"),
        19: ("token_metadata", "mint"),
        20: ("group_pointer", "mint"),
        21: ("token_group", "mint"),
        22: ("group_member_pointer", "mint"),
        23: ("token_group_member", "mint"),
        24: ("confidential_mint_burn", "mint"),
        25: ("scaled_ui_amount", "mint"),
        26: ("pausable", "mint"),
        27: ("pausable_account", "account"),
    }
)
