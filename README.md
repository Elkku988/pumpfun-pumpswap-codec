# pumpfun-pumpswap-codec

A zero-dependency Python library for decoding **Pump.fun** and **PumpSwap** Solana transactions, Anchor `emit_cpi!` events, binary account states (including **SPL Token-2022 TLV** extensions), and exact integer AMM quotes.

Designed around **fail-closed decoding**: malformed payloads, unknown discriminators, truncated buffers, and opaque trailing bytes return structured reason codes instead of silently dropping data or guessing field meanings.

## Features

* **Zero runtime dependencies** — pure Python 3.10+ standard library, including Base58 and Ed25519 Solana PDA derivation (`find_program_address`).
* **Instructions & Anchor CPI Events (`instructions.py`)**
  * Decodes Pump.fun (`create`, `create_v2`, `buy`, `buy_v2`, `buy_exact_sol_in`, `buy_exact_quote_in_v2`, `sell`, `sell_v2`, `migrate`, `migrate_v2`) and PumpSwap (`create_pool`, `buy`, `buy_exact_quote_in`, `sell`, `init_boost`, `boost_buy_and_burn`).
  * Flattens legacy and v0 transactions (`accountKeys` + `meta.loadedAddresses` + `meta.innerInstructions` with `stackHeight`).
  * Decodes Anchor Event-CPI payloads (`TradeEvent`, `BuyEvent`, `SellEvent`, `InitBoostEvent`, `BoostBuyAndBurnEvent`).
  * Distinguishes ordinary user trades from protocol-operated `boost_buy_and_burn` vault burns via `classify_pumpswap_actor()`.
* **Binary Account Decoders (`accounts.py`)**
  * Pump.fun `BondingCurve` (115B) and `Global` (1,045B).
  * PumpSwap `Pool` (both 270-byte and 271-byte layouts), `GlobalConfig` (949B), and versioned `FeeConfig` (`pre_stable`, `post_stable`, `post_exotic`).
  * Classic SPL Token and Token-2022 `Mint` / `TokenAccount` with full TLV extension enumeration and the 355-byte multisig length-collision guard.
* **Exact Integer AMM & Fee Math (`amm.py`)**
  * Ceiling-rounded LP, protocol, and creator fees (`(amount * bps + 9999) // 10000`).
  * Canonical vs. non-canonical pool fee-tier selection (including Mayhem fixed `10**15` supply cap and configurable creator fee overrides).
  * Exact `sellBaseInput`, `buyQuoteInput`, `buyBaseInput`, and rational price-impact checks.

## Installation

```bash
pip install -e .
```

Run tests (zero external packages required; includes retained Solana mainnet transaction, Pool account, and opaque-tail fixtures, and automatically cross-checks PDA derivation against `solders` if installed):

```bash
python -m unittest discover -s tests -v
```

## Quickstart

### 1. Decode an instruction or Anchor CPI event

```python
from pumpfun_pumpswap_codec import (
    PUMPFUN_PROGRAM_ID,
    decode_instruction_arguments,
    decode_transaction_anchor_events,
    classify_pumpswap_actor,
)

# Accepts raw bytes or Base58 string
result = decode_instruction_arguments(PUMPFUN_PROGRAM_ID, raw_instruction_bytes)
print(result["instruction_name"], result["decode_status"], result["decoded_args"])

# Flatten a Solana RPC getTransaction/getBlock JSON object and extract CPI events
events = decode_transaction_anchor_events(rpc_transaction)
for ev in events["events"]:
    print(ev["event_name"], ev["decoded_fields"])
```

### 2. Decode binary accounts (PumpSwap Pool, FeeConfig, Token-2022)

```python
from pumpfun_pumpswap_codec import (
    TOKEN_2022_PROGRAM_ID,
    decode_fee_config,
    decode_pool,
    decode_rpc_account,
    decode_spl_mint,
)

pool = decode_pool(pool_bytes, layout="v271")
fee_cfg = decode_fee_config(fee_config_bytes)  # auto-gates on 2512 / 4073 / 4097 bytes
mint = decode_spl_mint(mint_bytes, owner=TOKEN_2022_PROGRAM_ID)

# Or decode directly from a Solana RPC getAccountInfo / getMultipleAccounts dict
rpc_pool = decode_rpc_account("pool", pool_address, rpc_account_info)
```

### 3. Quote PumpSwap swaps in exact integer arithmetic

```python
from pumpfun_pumpswap_codec import (
    PoolState,
    quote_buy_exact_quote_in,
    quote_sell_base_in,
)

state = PoolState(
    base_reserve=1_000_000_000_000,
    real_quote_reserve=100_000_000_000,  # 100 SOL in lamports
    virtual_quote_reserve=0,
    lp_fee_bps=20,
    protocol_fee_bps=5,
    creator_fee_bps=5,
    creator_active=True,
)

buy = quote_buy_exact_quote_in(state, quote_in=100_000_000, max_impact_bps=100)
sell = quote_sell_base_in(state, base_in=buy["base_out"])
print("Base out:", buy["base_out"], "-> Sell back (lamports):", sell["user_quote_out"])
```

End-to-end quoting from a 7-account RPC snapshot (`pool`, `base_vault`, `quote_vault`, `base_mint`, `quote_mint`, `global_config`, `fee_config`) is available via `quote_from_rpc_accounts(roles, rpc_accounts)`.

## Package Layout

```text
src/pumpfun_pumpswap_codec/
├── constants.py      # Program IDs, discriminators, disable flags, Token-2022 extension IDs
├── base58.py         # Pure-Python Base58 and Ed25519 Solana PDA derivation
├── instructions.py   # Borsh instruction decoder, tx flattener, Anchor Event-CPI, actor classifier
├── accounts.py       # BondingCurve, Global, Pool, GlobalConfig, FeeConfig, SPL/Token-2022 TLV
├── amm.py            # Integer-exact PumpSwap buy/sell/fee-tier and price-impact math
└── idls/             # Bundled Anchor JSON IDLs
```

See [PROTOCOL_NOTES.md](PROTOCOL_NOTES.md) for a concise field guide to the Pump.fun and PumpSwap edge cases handled by this package.
