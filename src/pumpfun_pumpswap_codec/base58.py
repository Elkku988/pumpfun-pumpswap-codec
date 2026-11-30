"""Pure-Python Base58 encoding and Solana Ed25519 PDA derivation."""

from __future__ import annotations

import hashlib
from typing import Sequence

from .constants import PUMPFUN_PROGRAM_ID

_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_INDEX = {char: idx for idx, char in enumerate(_ALPHABET)}

# Ed25519 prime field constants: p = 2^255 - 19, d = -121665 / 121666 mod p
_ED25519_P = (1 << 255) - 19
_ED25519_D = (-121665 * pow(121666, -1, _ED25519_P)) % _ED25519_P
_PDA_MARKER = b"ProgramDerivedAddress"


def b58encode(data: bytes | bytearray | memoryview) -> str:
    """Encode raw bytes into canonical Bitcoin/Solana Base58."""
    raw = bytes(data)
    leading_zeros = len(raw) - len(raw.lstrip(b"\x00"))
    number = int.from_bytes(raw, "big", signed=False)
    chars: list[str] = []
    while number:
        number, rem = divmod(number, 58)
        chars.append(_ALPHABET[rem])
    return "1" * leading_zeros + "".join(reversed(chars))


def b58decode(text: str) -> bytes:
    """Decode a Base58 string into raw bytes."""
    if not isinstance(text, str) or not text:
        raise ValueError("base58 input must be a non-empty string")
    number = 0
    for char in text:
        try:
            digit = _INDEX[char]
        except KeyError as exc:
            raise ValueError(f"invalid base58 character: {char!r}") from exc
        number = number * 58 + digit
    leading_zeros = len(text) - len(text.lstrip("1"))
    payload = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * leading_zeros + payload


def is_valid_pubkey(value: object) -> bool:
    """Return True iff value is a canonical 32-byte Base58 Solana public key."""
    if not isinstance(value, str) or not (32 <= len(value) <= 44):
        return False
    try:
        raw = b58decode(value)
    except ValueError:
        return False
    return len(raw) == 32 and b58encode(raw) == value


def is_on_ed25519_curve(raw: bytes) -> bool:
    """Return True if 32 bytes decompress to a valid point on Ed25519.

    Matches curve25519-dalek's CompressedEdwardsY::decompress() behavior used by
    Solana's Pubkey::create_program_address.
    """
    if len(raw) != 32:
        raise ValueError("expected exactly 32 bytes")
    p = _ED25519_P
    sign_bit = raw[31] >> 7
    y = (int.from_bytes(raw, "little") & ((1 << 255) - 1)) % p
    y2 = (y * y) % p
    u = (y2 - 1) % p
    v = (_ED25519_D * y2 + 1) % p

    # Compute x^2 = u / v mod p; check quadratic residuosity via Euler's criterion.
    if v == 0:
        return False
    if u == 0:
        # x = 0 is valid only when sign bit is 0.
        return sign_bit == 0

    x2 = (u * pow(v, -1, p)) % p
    # For p = 5 mod 8, x2 is a square iff x2^((p - 1) / 2) == 1 mod p.
    return pow(x2, (p - 1) // 2, p) == 1


def create_program_address(seeds: Sequence[bytes], program_id: str) -> str:
    """Derive a Solana program-derived address (PDA) for exact seeds."""
    if len(seeds) > 16:
        raise ValueError("Solana PDAs accept at most 16 seeds")
    for seed in seeds:
        if len(seed) > 32:
            raise ValueError("each PDA seed must be at most 32 bytes")
    program_bytes = b58decode(program_id)
    if len(program_bytes) != 32:
        raise ValueError("program_id must decode to 32 bytes")

    hasher = hashlib.sha256()
    for seed in seeds:
        hasher.update(seed)
    hasher.update(program_bytes)
    hasher.update(_PDA_MARKER)
    candidate = hasher.digest()

    if is_on_ed25519_curve(candidate):
        raise ValueError("derived address falls on the Ed25519 curve")
    return b58encode(candidate)


def find_program_address(seeds: Sequence[bytes], program_id: str) -> tuple[str, int]:
    """Find the canonical PDA and bump seed (255 down to 0) for seeds and program."""
    for bump in range(255, -1, -1):
        try:
            address = create_program_address([*seeds, bytes([bump])], program_id)
            return address, bump
        except ValueError:
            continue
    raise ValueError("unable to find a valid off-curve program derived address")


def derive_canonical_pool_creator(base_mint: str) -> tuple[str, int]:
    """Derive Pump.fun's canonical pool-authority PDA for a base mint."""
    mint_bytes = b58decode(base_mint)
    if len(mint_bytes) != 32:
        raise ValueError("base_mint must decode to 32 bytes")
    return find_program_address([b"pool-authority", mint_bytes], PUMPFUN_PROGRAM_ID)
