# Protocol Notes

Real-world Pump.fun and PumpSwap implementation quirks handled explicitly by `pumpfun-pumpswap-codec`.

## 1. Backwards-Compatible Omitted `OptionBool` Arguments
Several Pump.fun and PumpSwap instructions end with a trailing `OptionBool` argument (e.g., `track_volume`). Older or client-generated transactions omit that trailing byte entirely. Rather than failing with `borsh_truncated`, `instructions.py` decodes an end-of-buffer `OptionBool` as `{"wire_present": False, "wire_byte": None, "value": None}`.

## 2. Opaque Trailing Instruction Bytes
On-chain Pump.fun/PumpSwap instructions occasionally carry trailing bytes beyond the pinned IDL fields. Silently ignoring them risks hiding protocol upgrades, while rejecting the whole instruction breaks parsing of valid prefixes. By default, when every known IDL field decodes cleanly on a standard instruction, `decode_instruction_arguments()` returns `decode_status="decoded_with_opaque_tail"` with `opaque_trailing_bytes_hex` preserved verbatim. Boost instructions (`init_boost`, `boost_buy_and_burn`) remain strict.

## 3. A PumpSwap `BuyEvent` Is Not Automatically a User Trade
PumpSwap's `boost_buy_and_burn` instruction emits **both** a `BuyEvent` and a `BoostBuyAndBurnEvent`, burning the base output from a protocol-operated boost vault. Naive event indexers that treat every `BuyEvent` as trader demand misclassify protocol burns as user buys. `classify_pumpswap_actor()` fails closed without a decoded parent instruction and tags `boost_buy_and_burn` as `actor_class="protocol_operator"` (`is_user_trade=False`).

## 4. PumpSwap `Pool` 270-Byte vs. 271-Byte Layouts & Signed `i128` Virtual Reserves
* `Pool.virtual_quote_reserves` is a **signed `i128`** (16 bytes), not `u64` or `i64`. Effective quote reserves (`real_quote_reserve + virtual_quote_reserve`) must be checked separately from real SOL vault liquidity (`real_quote_reserve >= venue_quote_debit`).
* Newer `Pool` accounts are 271 bytes and append `is_holder_reward: bool`; earlier 270-byte accounts omit it. `decode_pool()` requires explicit layout selection (`"v271"` or `"v270"`) rather than guessing silently from buffer length.

## 5. `FeeConfig` Allocation-Gated Versioning
On-chain `FeeConfig` accounts determine which trailing fields exist from account allocation size:
* `< 2512` bytes: below minimum versioned allocation (`status="partial"` in allocation-gated mode)
* `2512–4072` bytes: `pre_stable` (4 fields: `bump`, `admin`, `flat_fees`, `fee_tiers`)
* `4073–4096` bytes: `post_stable` (5 fields: adds `stable_fee_tiers`)
* `>= 4097` bytes: `post_exotic` (6 fields: adds `exotic_flat_fees`)

## 6. Canonical Pool Fee Tiering & Mayhem Mode Supply Cap
* PumpSwap applies tiered `fee_config.fee_tiers` (indexed by implied market cap) only when `pool.creator` matches the canonical Pump.fun PDA `["pool-authority", base_mint]` under `6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P`. Non-canonical pools fall back to `fee_config.flat_fees`.
* In **Mayhem mode** (`pool.is_mayhem_mode == True`), market cap for fee-tier lookup uses the fixed supply `10**15` rather than the snapshot mint supply.
* When `global_config.creator_fee_configurable` is `True` and `pool.creator_fee_bps > 0`, the pool's `creator_fee_bps` overrides the schedule's creator fee.

## 7. SPL Token-2022 TLV Framing & 355-Byte Multisig Collision
* Extended Token-2022 accounts place an `AccountType` discriminator at byte `165` (`1` = Mint, `2` = Account) and TLV extension headers `(u16 type_id, u16 length)` starting at byte `166`. For extended mints, bytes `82..165` must be zero-padded.
* A 355-byte Token-2022 account collides with the SPL Multisig account length and is explicitly rejected (`token_2022_multisig_length_collision`).
