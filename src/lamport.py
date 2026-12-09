"""
lamport.py
----------
Core implementation of the Lamport One-Time Signature (OTS) scheme using SHA-256.

Algorithm Overview (Lamport, 1979):
    Let H = SHA-256 (output length n = 256 bits = 32 bytes).
    1. Key Generation:
       - Generate 256 pairs of random 256-bit secret values:
             SK = [(x_{0,0}, x_{0,1}), (x_{1,0}, x_{1,1}), ..., (x_{255,0}, x_{255,1})]
         Total private key size = 256 * 2 * 32 = 16,384 bytes (16 KiB).
       - Compute the corresponding public key by hashing every secret value once:
             PK = [(H(x_{0,0}), H(x_{0,1})), ..., (H(x_{255,0}), H(x_{255,1}))]
         Total public key size = 256 * 2 * 32 = 16,384 bytes (16 KiB).
    2. Signing a message M:
       - Compute the 256-bit message digest d = SHA-256(M), viewed as bits b_0, b_1, ..., b_255
         (big-endian bit order: MSB of byte 0 is b_0).
       - For each bit index i in 0..255, reveal x_{i, b_i} from SK.
       - The signature is the list of 256 revealed 32-byte preimages:
             SIG = [x_{0, b_0}, x_{1, b_1}, ..., x_{255, b_255}]
         Total signature size = 256 * 32 = 8,192 bytes (8 KiB).
       - Mark SK as USED so it can never sign a second message.
    3. Verification of (M, SIG, PK):
       - Compute d = SHA-256(M) and extract bits b_0..b_255.
       - For every bit index i in 0..255, verify that:
             H(SIG[i]) == PK[i][b_i]
       - Accept if and only if all 256 hashes match (using constant-time comparison).

Note:
    SHA-256 is provided by Python's standard library `hashlib` (permitted by project rules).
    All key generation, bit extraction, signing, verification, state enforcement, and
    serialization logic are implemented from scratch here.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


HASH_BITS = 256
HASH_BYTES = 32  # 256 bits / 8


class KeyReuseError(RuntimeError):
    """Raised when an application attempts to reuse a one-time Lamport private key."""


def sha256(data: bytes) -> bytes:
    """Compute the 32-byte SHA-256 digest of the given byte string."""
    return hashlib.sha256(data).digest()


def bytes_to_bits(digest: bytes) -> List[int]:
    """
    Convert a byte sequence into a list of individual bits (0 or 1),
    ordered from Most Significant Bit (MSB) to Least Significant Bit (LSB)
    within each byte.

    Example:
        b'\\xba' (0b10111010) -> [1, 0, 1, 1, 1, 0, 1, 0]
    """
    bits: List[int] = []
    for byte in digest:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


@dataclass
class LamportPublicKey:
    """Represents a 256-bit Lamport OTS public key (256 pairs of 32-byte SHA-256 hashes)."""

    pairs: List[Tuple[bytes, bytes]]

    def __post_init__(self) -> None:
        if len(self.pairs) != HASH_BITS:
            raise ValueError(f"Expected {HASH_BITS} hash pairs, got {len(self.pairs)}.")
        for i, (h0, h1) in enumerate(self.pairs):
            if len(h0) != HASH_BYTES or len(h1) != HASH_BYTES:
                raise ValueError(f"Public key pair {i} does not contain 32-byte hashes.")

    def to_bytes(self) -> bytes:
        """Serialize the public key deterministically into 16,384 raw bytes."""
        chunks = bytearray(HASH_BITS * 2 * HASH_BYTES)
        offset = 0
        for h0, h1 in self.pairs:
            chunks[offset : offset + HASH_BYTES] = h0
            offset += HASH_BYTES
            chunks[offset : offset + HASH_BYTES] = h1
            offset += HASH_BYTES
        return bytes(chunks)

    @classmethod
    def from_bytes(cls, raw: bytes) -> "LamportPublicKey":
        """Deserialize a 16,384-byte public key back into a LamportPublicKey object."""
        expected_len = HASH_BITS * 2 * HASH_BYTES
        if len(raw) != expected_len:
            raise ValueError(f"Invalid public key length: expected {expected_len}, got {len(raw)}.")
        pairs: List[Tuple[bytes, bytes]] = []
        offset = 0
        for _ in range(HASH_BITS):
            h0 = raw[offset : offset + HASH_BYTES]
            offset += HASH_BYTES
            h1 = raw[offset : offset + HASH_BYTES]
            offset += HASH_BYTES
            pairs.append((h0, h1))
        return cls(pairs=pairs)

    def fingerprint(self) -> str:
        """Return a short SHA-256 hex fingerprint of the serialized public key."""
        return sha256(self.to_bytes()).hex()

    @property
    def size_bytes(self) -> int:
        return HASH_BITS * 2 * HASH_BYTES


@dataclass
class LamportPrivateKey:
    """
    Represents a 256-bit Lamport OTS private key (256 pairs of 32-byte secrets).

    Tracks one-time usage state (`used`) to prevent catastrophic key reuse.
    """

    pairs: List[Tuple[bytes, bytes]]
    used: bool = False
    signed_digest_hex: Optional[str] = None

    def __post_init__(self) -> None:
        if len(self.pairs) != HASH_BITS:
            raise ValueError(f"Expected {HASH_BITS} secret pairs, got {len(self.pairs)}.")
        for i, (s0, s1) in enumerate(self.pairs):
            if len(s0) != HASH_BYTES or len(s1) != HASH_BYTES:
                raise ValueError(f"Private key pair {i} does not contain 32-byte secrets.")

    @property
    def size_bytes(self) -> int:
        return HASH_BITS * 2 * HASH_BYTES


@dataclass
class LamportSignature:
    """Represents a Lamport OTS signature (256 revealed 32-byte secret blocks = 8,192 bytes)."""

    blocks: List[bytes]

    def __post_init__(self) -> None:
        if len(self.blocks) != HASH_BITS:
            raise ValueError(f"Expected {HASH_BITS} signature blocks, got {len(self.blocks)}.")
        for i, blk in enumerate(self.blocks):
            if len(blk) != HASH_BYTES:
                raise ValueError(f"Signature block {i} must be {HASH_BYTES} bytes.")

    def to_bytes(self) -> bytes:
        """Serialize the signature into 8,192 raw bytes."""
        return b"".join(self.blocks)

    @classmethod
    def from_bytes(cls, raw: bytes) -> "LamportSignature":
        """Deserialize an 8,192-byte signature back into a LamportSignature object."""
        expected_len = HASH_BITS * HASH_BYTES
        if len(raw) != expected_len:
            raise ValueError(f"Invalid signature length: expected {expected_len}, got {len(raw)}.")
        blocks = [raw[i : i + HASH_BYTES] for i in range(0, expected_len, HASH_BYTES)]
        return cls(blocks=blocks)

    @property
    def size_bytes(self) -> int:
        return HASH_BITS * HASH_BYTES


@dataclass
class SigningTrace:
    """Captures intermediate values during Lamport signing for demonstration and inspection."""

    message_len: int
    digest_bytes: bytes
    digest_hex: str
    digest_bits: List[int]
    sample_steps: List[dict] = field(default_factory=list)


@dataclass
class VerificationTrace:
    """Captures intermediate values during Lamport verification for demonstration and inspection."""

    digest_hex: str
    digest_bits: List[int]
    valid: bool
    matched_count: int
    mismatched_indices: List[int]
    sample_steps: List[dict] = field(default_factory=list)


class LamportOTS:
    """
    Lamport One-Time Signature Scheme over SHA-256.

    Supports:
        - Cryptographically secure random key generation via OS CSPRNG (`secrets`).
        - Deterministic seed-derived key generation for reproducible known-value test vectors.
        - One-time key state enforcement (raises `KeyReuseError` if reused).
        - Optional detailed execution traces showing intermediate hashes and bit selections.
    """

    @staticmethod
    def generate_keypair(seed: Optional[bytes] = None) -> Tuple[LamportPrivateKey, LamportPublicKey]:
        """
        Generate a fresh (private_key, public_key) pair.

        Args:
            seed: Optional deterministic seed. When None (default in production),
                  each of the 512 secret 32-byte blocks is generated independently
                  using `secrets.token_bytes(32)`. When provided (for deterministic
                  testing or Merkle tree derivation), each block is derived via
                  domain-separated SHA-256:
                      sk[i][b] = SHA-256(b"LAMPORT-SK|" || seed || uint16(i) || uint8(b))

        Returns:
            Tuple of (LamportPrivateKey, LamportPublicKey).
        """
        sk_pairs: List[Tuple[bytes, bytes]] = []
        pk_pairs: List[Tuple[bytes, bytes]] = []

        if seed is None:
            # Production path: cryptographically secure OS randomness for every block
            for _ in range(HASH_BITS):
                s0 = secrets.token_bytes(HASH_BYTES)
                s1 = secrets.token_bytes(HASH_BYTES)
                sk_pairs.append((s0, s1))
                pk_pairs.append((sha256(s0), sha256(s1)))
        else:
            # Deterministic derivation path for reproducible test vectors and seed-backed trees
            prefix = b"LAMPORT-SK|" + seed
            for i in range(HASH_BITS):
                s0 = sha256(prefix + struct.pack(">HB", i, 0))
                s1 = sha256(prefix + struct.pack(">HB", i, 1))
                sk_pairs.append((s0, s1))
                pk_pairs.append((sha256(s0), sha256(s1)))

        return LamportPrivateKey(pairs=sk_pairs), LamportPublicKey(pairs=pk_pairs)

    @staticmethod
    def sign(
        message: bytes,
        private_key: LamportPrivateKey,
        *,
        allow_unsafe_reuse: bool = False,
        return_trace: bool = False,
        sample_count: int = 6,
    ) -> Tuple[LamportSignature, Optional[SigningTrace]]:
        """
        Sign a byte message using a Lamport private key.

        Args:
            message: Arbitrary-length byte string to sign.
            private_key: Unused LamportPrivateKey instance.
            allow_unsafe_reuse: MUST remain False in normal operation. Only set to True
                                inside the educational key-reuse attack demonstration.
            return_trace: If True, returns a SigningTrace with intermediate bit/hash details.
            sample_count: Number of initial bit positions to include in the trace preview.

        Returns:
            (signature, trace_or_None)

        Raises:
            KeyReuseError: If `private_key.used` is True and `allow_unsafe_reuse` is False.
        """
        if private_key.used and not allow_unsafe_reuse:
            raise KeyReuseError(
                "Security violation prevented: this Lamport one-time private key has already "
                f"been used to sign digest {private_key.signed_digest_hex[:16]}... "
                "Reusing a one-time key exposes secret preimages and enables forgery."
            )

        # Step 1: Hash the message with SHA-256 to obtain a 256-bit digest
        digest = sha256(message)
        bits = bytes_to_bits(digest)

        # Step 2: For each bit b_i (i = 0..255), select sk[i][b_i]
        sig_blocks: List[bytes] = []
        sample_steps: List[dict] = []
        for i, bit in enumerate(bits):
            chosen_secret = private_key.pairs[i][bit]
            sig_blocks.append(chosen_secret)
            if return_trace and i < sample_count:
                sample_steps.append(
                    {
                        "bit_index": i,
                        "digest_bit": bit,
                        "selected_slot": f"SK[{i}][{bit}]",
                        "revealed_secret_hex": chosen_secret.hex(),
                        "expected_pk_hash_hex": sha256(chosen_secret).hex(),
                    }
                )

        # Step 3: Permanently mark the one-time key as spent
        private_key.used = True
        private_key.signed_digest_hex = digest.hex()

        signature = LamportSignature(blocks=sig_blocks)
        trace = (
            SigningTrace(
                message_len=len(message),
                digest_bytes=digest,
                digest_hex=digest.hex(),
                digest_bits=bits,
                sample_steps=sample_steps,
            )
            if return_trace
            else None
        )
        return signature, trace

    @staticmethod
    def verify(
        message: bytes,
        signature: LamportSignature,
        public_key: LamportPublicKey,
        *,
        return_trace: bool = False,
        sample_count: int = 6,
    ) -> Tuple[bool, Optional[VerificationTrace]]:
        """
        Verify a Lamport signature against a message and public key.

        Verification checks all 256 positions (no early exit) using `hmac.compare_digest`
        to avoid trivial timing leakage and to report complete diagnostics in traces.

        Args:
            message: The message bytes whose signature is being checked.
            signature: The 256-block LamportSignature.
            public_key: The signer's LamportPublicKey.
            return_trace: If True, returns a VerificationTrace with detailed match metrics.
            sample_count: Number of initial bit positions to include in the trace preview.

        Returns:
            (is_valid, trace_or_None)
        """
        digest = sha256(message)
        bits = bytes_to_bits(digest)

        matched_count = 0
        mismatched_indices: List[int] = []
        sample_steps: List[dict] = []

        for i, bit in enumerate(bits):
            computed_hash = sha256(signature.blocks[i])
            expected_hash = public_key.pairs[i][bit]
            is_match = hmac.compare_digest(computed_hash, expected_hash)

            if is_match:
                matched_count += 1
            else:
                mismatched_indices.append(i)

            if return_trace and i < sample_count:
                sample_steps.append(
                    {
                        "bit_index": i,
                        "digest_bit": bit,
                        "pk_slot": f"PK[{i}][{bit}]",
                        "computed_hash_hex": computed_hash.hex(),
                        "expected_pk_hash_hex": expected_hash.hex(),
                        "match": is_match,
                    }
                )

        is_valid = matched_count == HASH_BITS and len(mismatched_indices) == 0
        trace = (
            VerificationTrace(
                digest_hex=digest.hex(),
                digest_bits=bits,
                valid=is_valid,
                matched_count=matched_count,
                mismatched_indices=mismatched_indices,
                sample_steps=sample_steps,
            )
            if return_trace
            else None
        )
        return is_valid, trace
