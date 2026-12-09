"""
merkle_tree.py
--------------
Optional Extension: Stateful Merkle Signature Scheme (MSS) built on top of our
Lamport One-Time Signature (OTS) implementation using SHA-256.

Why Merkle Trees?
    Plain Lamport OTS has two major operational limitations for software updates:
      1. One-time use: a single keypair can only sign ONE release.
      2. Large public key: shipping a 16 KiB public key for every future release
         is impractical inside a client binary.

    Ralph Merkle (1989/1990) solved both problems by arranging N = 2^h independent
    one-time public keys as the leaves of a binary hash tree:
      - Leaf node i:      L_i = SHA-256(0x00 || serialize(PK_i))
      - Internal node:    N   = SHA-256(0x01 || left_child || right_child)
      - Master Public Key: The single 32-byte root hash of the tree!

    To sign message #i (strictly incrementing i = 0, 1, ..., 2^h - 1):
      - Sign the message with leaf private key SK_i -> LamportSignature.
      - Attach leaf index i, leaf public key PK_i, and the h sibling hashes along
        the authentication path from L_i up to the Merkle root.
    To verify:
      1. Verify the Lamport signature on the message using PK_i.
      2. Hash PK_i into L_i = SHA-256(0x00 || PK_i).
      3. Reconstruct the root hash using leaf index i and the h authentication-path siblings.
      4. Confirm computed_root == trusted 32-byte master public key.

Domain Separation:
    Prefixing leaf hashes with 0x00 and internal node hashes with 0x01 prevents
    second-preimage tree-structure confusion attacks (the same principle used in
    RFC 6962 Certificate Transparency and modern stateful hash-based schemes).
"""

from __future__ import annotations

import hmac
import secrets
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from .lamport import (
    HASH_BYTES,
    LamportOTS,
    LamportPrivateKey,
    LamportPublicKey,
    LamportSignature,
    sha256,
)


LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


class TreeExhaustedError(RuntimeError):
    """Raised when all 2^h one-time leaf keys in a Merkle tree have been consumed."""


def hash_leaf(public_key: LamportPublicKey) -> bytes:
    """Compute the domain-separated 32-byte leaf hash for a Lamport public key."""
    return sha256(LEAF_PREFIX + public_key.to_bytes())


def hash_internal(left: bytes, right: bytes) -> bytes:
    """Compute the domain-separated 32-byte parent hash from two 32-byte children."""
    if len(left) != HASH_BYTES or len(right) != HASH_BYTES:
        raise ValueError("Internal Merkle nodes must combine two 32-byte child hashes.")
    return sha256(NODE_PREFIX + left + right)


@dataclass
class MerkleSignature:
    """
    Self-contained stateful Merkle-Lamport signature.

    Wire size:
        4 bytes (leaf_index)
      + 16,384 bytes (leaf Lamport public key)
      + 8,192 bytes (Lamport signature)
      + 32 * h bytes (authentication path sibling hashes)
    """

    leaf_index: int
    leaf_public_key: LamportPublicKey
    lamport_signature: LamportSignature
    auth_path: List[bytes]  # Sibling hashes from bottom level (level 0) up to height - 1

    @property
    def tree_height(self) -> int:
        return len(self.auth_path)

    @property
    def size_bytes(self) -> int:
        return (
            4
            + self.leaf_public_key.size_bytes
            + self.lamport_signature.size_bytes
            + len(self.auth_path) * HASH_BYTES
        )

    def to_bytes(self) -> bytes:
        """Serialize the Merkle signature into a compact binary wire format."""
        header = struct.pack(">II", self.leaf_index, len(self.auth_path))
        return (
            header
            + self.leaf_public_key.to_bytes()
            + self.lamport_signature.to_bytes()
            + b"".join(self.auth_path)
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "MerkleSignature":
        """Deserialize a binary MerkleSignature back into a structured object."""
        if len(raw) < 8:
            raise ValueError("Merkle signature buffer too short.")
        leaf_index, height = struct.unpack(">II", raw[:8])
        pk_len = 256 * 2 * HASH_BYTES
        sig_len = 256 * HASH_BYTES
        expected_len = 8 + pk_len + sig_len + height * HASH_BYTES
        if len(raw) != expected_len:
            raise ValueError(f"Invalid Merkle signature length: expected {expected_len}, got {len(raw)}.")

        pos = 8
        pk = LamportPublicKey.from_bytes(raw[pos : pos + pk_len])
        pos += pk_len
        sig = LamportSignature.from_bytes(raw[pos : pos + sig_len])
        pos += sig_len
        auth_path = [
            raw[pos + i * HASH_BYTES : pos + (i + 1) * HASH_BYTES] for i in range(height)
        ]
        return cls(
            leaf_index=leaf_index,
            leaf_public_key=pk,
            lamport_signature=sig,
            auth_path=auth_path,
        )


@dataclass
class MerkleVerificationTrace:
    """Intermediate details captured during Merkle-Lamport verification."""

    leaf_index: int
    lamport_valid: bool
    leaf_hash_hex: str
    path_steps: List[dict] = field(default_factory=list)
    computed_root_hex: str = ""
    expected_root_hex: str = ""
    root_match: bool = False
    overall_valid: bool = False


class MerkleSignatureScheme:
    """
    Stateful Merkle Signature Scheme (MSS) using SHA-256 and Lamport OTS leaves.

    A tree of height `h` supports `2^h` unique signatures under a single 32-byte
    master public key (the Merkle root).
    """

    def __init__(
        self,
        height: int,
        master_seed: Optional[bytes] = None,
        initial_index: int = 0,
    ) -> None:
        if height < 1 or height > 12:
            raise ValueError("Tree height must be between 1 and 12 for laptop simulation.")
        self.height = height
        self.num_leaves = 1 << height
        if not (0 <= initial_index <= self.num_leaves):
            raise ValueError(f"initial_index must be in [0, {self.num_leaves}].")

        self.master_seed = master_seed if master_seed is not None else secrets.token_bytes(32)
        self.next_index = initial_index

        self.private_keys: List[LamportPrivateKey] = []
        self.public_keys: List[LamportPublicKey] = []
        self.levels: List[List[bytes]] = []

        self._build_tree()

        # Mark already-consumed leaves when restoring from persisted state
        for i in range(self.next_index):
            self.private_keys[i].used = True

    def _derive_leaf_seed(self, leaf_index: int) -> bytes:
        """Deterministically derive an independent 32-byte seed for leaf `leaf_index`."""
        return sha256(b"MSS-LEAF|" + self.master_seed + struct.pack(">I", leaf_index))

    def _build_tree(self) -> None:
        """Generate all 2^h Lamport leaf keypairs and build all Merkle tree levels bottom-up."""
        leaf_hashes: List[bytes] = []
        for idx in range(self.num_leaves):
            leaf_seed = self._derive_leaf_seed(idx)
            sk, pk = LamportOTS.generate_keypair(seed=leaf_seed)
            self.private_keys.append(sk)
            self.public_keys.append(pk)
            leaf_hashes.append(hash_leaf(pk))

        # Level 0 holds the 2^h leaf hashes; level `height` holds the single 32-byte root
        self.levels = [leaf_hashes]
        current = leaf_hashes
        for _ in range(self.height):
            parent_level: List[bytes] = []
            for j in range(0, len(current), 2):
                parent_level.append(hash_internal(current[j], current[j + 1]))
            self.levels.append(parent_level)
            current = parent_level

    @property
    def root_public_key(self) -> bytes:
        """Return the 32-byte Merkle root (the master public key)."""
        return self.levels[-1][0]

    @property
    def root_hex(self) -> str:
        return self.root_public_key.hex()

    @property
    def remaining_signatures(self) -> int:
        return self.num_leaves - self.next_index

    def get_auth_path(self, leaf_index: int) -> List[bytes]:
        """Compute the authentication path (list of `height` sibling hashes) for `leaf_index`."""
        if not (0 <= leaf_index < self.num_leaves):
            raise IndexError(f"Leaf index {leaf_index} out of bounds for {self.num_leaves} leaves.")
        path: List[bytes] = []
        idx = leaf_index
        for level in range(self.height):
            sibling_idx = idx ^ 1  # Flip LSB to get left/right sibling
            path.append(self.levels[level][sibling_idx])
            idx >>= 1
        return path

    def sign(self, message: bytes) -> MerkleSignature:
        """
        Sign `message` using the next unused Lamport leaf keypair and advance state.

        Raises:
            TreeExhaustedError: If all 2^h one-time leaves have already been used.
        """
        if self.next_index >= self.num_leaves:
            raise TreeExhaustedError(
                f"Merkle tree exhausted: all {self.num_leaves} one-time signing slots "
                f"(height={self.height}) have been used. Generate and distribute a new tree."
            )

        leaf_idx = self.next_index
        # Advance state counter BEFORE returning to enforce strict monotonicity
        self.next_index += 1

        sk = self.private_keys[leaf_idx]
        pk = self.public_keys[leaf_idx]
        lamport_sig, _ = LamportOTS.sign(message, sk)
        auth_path = self.get_auth_path(leaf_idx)

        return MerkleSignature(
            leaf_index=leaf_idx,
            leaf_public_key=pk,
            lamport_signature=lamport_sig,
            auth_path=auth_path,
        )

    @staticmethod
    def verify(
        message: bytes,
        signature: MerkleSignature,
        expected_root: bytes,
        *,
        return_trace: bool = False,
    ) -> Tuple[bool, Optional[MerkleVerificationTrace]]:
        """
        Verify a Merkle-Lamport signature against `message` and the trusted 32-byte `expected_root`.

        Steps:
            1. Validate index bounds against tree height.
            2. Verify the inner Lamport signature against `signature.leaf_public_key`.
            3. Hash `signature.leaf_public_key` into the leaf node `L_i`.
            4. Climb the Merkle tree using `signature.auth_path` and `signature.leaf_index`.
            5. Compare the reconstructed root with `expected_root` in constant time.
        """
        height = signature.tree_height
        max_leaves = 1 << height
        if not (0 <= signature.leaf_index < max_leaves):
            trace = (
                MerkleVerificationTrace(
                    leaf_index=signature.leaf_index,
                    lamport_valid=False,
                    leaf_hash_hex="",
                    expected_root_hex=expected_root.hex(),
                    overall_valid=False,
                )
                if return_trace
                else None
            )
            return False, trace

        # Step 1: Verify the Lamport one-time signature
        lamport_valid, _ = LamportOTS.verify(
            message, signature.lamport_signature, signature.leaf_public_key
        )

        # Step 2: Recompute the Merkle root from the leaf public key and authentication path
        current_hash = hash_leaf(signature.leaf_public_key)
        leaf_hash_hex = current_hash.hex()
        idx = signature.leaf_index
        path_steps: List[dict] = []

        for level, sibling in enumerate(signature.auth_path):
            if idx % 2 == 0:
                left, right = current_hash, sibling
                side = "RIGHT"
            else:
                left, right = sibling, current_hash
                side = "LEFT"
            next_hash = hash_internal(left, right)
            if return_trace:
                path_steps.append(
                    {
                        "level": level,
                        "node_index": idx,
                        "sibling_side": side,
                        "sibling_hash_hex": sibling.hex(),
                        "parent_hash_hex": next_hash.hex(),
                    }
                )
            current_hash = next_hash
            idx >>= 1

        root_match = hmac.compare_digest(current_hash, expected_root)
        overall_valid = lamport_valid and root_match

        trace = (
            MerkleVerificationTrace(
                leaf_index=signature.leaf_index,
                lamport_valid=lamport_valid,
                leaf_hash_hex=leaf_hash_hex,
                path_steps=path_steps,
                computed_root_hex=current_hash.hex(),
                expected_root_hex=expected_root.hex(),
                root_match=root_match,
                overall_valid=overall_valid,
            )
            if return_trace
            else None
        )
        return overall_valid, trace
