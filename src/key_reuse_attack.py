"""
key_reuse_attack.py
-------------------
Educational demonstration explaining WHY a Lamport one-time signature (OTS)
private key must NEVER be used to sign more than one message.

Security Analysis:
    - A single Lamport signature reveals 256 out of 512 secret blocks (exactly 50%),
      one per bit position i according to bit b_i of H(m_1).
      An attacker cannot forge a different message m* unless H(m*) == H(m_1)
      (which requires breaking SHA-256 second-preimage resistance, ~2^256 work).

    - If the signer REUSES the same private key to sign a second distinct message m_2:
      Whenever bit i differs between H(m_1) and H(m_2), the attacker learns BOTH
      SK[i][0] AND SK[i][1] for position i!
      Because SHA-256 outputs look uniformly random, H(m_1) and H(m_2) differ in
      approximately 128 out of 256 bit positions (~50% of all pairs become completely
      exposed, meaning ~75% of all 512 private key blocks are now known to the attacker).

    - Consequence:
      1. After 2 signatures, the number of "locked" bits (where only one secret is
         known) drops from 256 to ~128. Forging a brand-new message only needs to
         match those ~128 locked bits (cost drops exponentially from 2^256 to ~2^128).
      2. After k signatures with the same key, the probability that a random bit
         position still has an unrevealed secret is (1/2)^(k-1), so after just
         8-10 reused signatures, almost EVERY pair (both 0 and 1 secrets) is exposed
         and an attacker can forge ANY arbitrary malicious software update instantly!

    This module demonstrates BOTH:
      (A) Exact leakage analysis on a real 256-bit SHA-256 Lamport key reused across
          2, 3, 4, and 8 messages (showing how remaining security bits collapse).
      (B) A concrete, live end-to-end FORGERY ATTACK on a reduced 16-bit pedagogical
          Lamport scheme (using the first 16 bits of SHA-256) where reusing a key
          twice allows an attacker to forge a valid signature on a completely new
          unauthorized message ("FAKE UPDATE: install_backdoor.exe") WITHOUT ever
          having access to the private key!
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .lamport import HASH_BYTES, LamportOTS, LamportPrivateKey, LamportPublicKey, bytes_to_bits, sha256


@dataclass
class LeakageReport:
    """Statistics describing private key exposure after k signatures with the same key."""

    num_signatures: int
    total_secret_blocks: int
    revealed_blocks: int
    fully_compromised_pairs: int
    remaining_locked_bits: int
    exposure_percent: float
    estimated_forgery_work_bits: int


def analyze_full_256bit_reuse(messages: List[bytes], seed: bytes = b"REUSE-DEMO-SEED") -> List[LeakageReport]:
    """
    Simulate an attacker observing signatures of `messages` all produced with
    the SAME 256-bit Lamport private key (intentionally overriding the reuse guard
    for educational analysis).
    """
    sk, pk = LamportOTS.generate_keypair(seed=seed)
    known: List[Dict[int, bytes]] = [{} for _ in range(256)]
    reports: List[LeakageReport] = []

    for count, msg in enumerate(messages, start=1):
        sig, _ = LamportOTS.sign(msg, sk, allow_unsafe_reuse=True)
        # Verify the signature is genuinely valid against pk
        valid, _ = LamportOTS.verify(msg, sig, pk)
        assert valid, "Signature must verify against public key."

        bits = bytes_to_bits(sha256(msg))
        for i, b in enumerate(bits):
            known[i][b] = sig.blocks[i]

        revealed = sum(len(slot) for slot in known)
        both_known = sum(1 for slot in known if len(slot) == 2)
        locked = 256 - both_known

        reports.append(
            LeakageReport(
                num_signatures=count,
                total_secret_blocks=512,
                revealed_blocks=revealed,
                fully_compromised_pairs=both_known,
                remaining_locked_bits=locked,
                exposure_percent=(revealed / 512) * 100.0,
                estimated_forgery_work_bits=locked,
            )
        )
    return reports


@dataclass
class ForgeryDemoResult:
    """Outcome of the live forgery attack on a 16-bit pedagogical Lamport instance."""

    bit_length: int
    legit_msg_1: bytes
    legit_msg_2: bytes
    compromised_positions: int
    locked_positions: int
    forged_message: bytes
    attempts_needed: int
    forgery_verified_valid: bool


def demonstrate_live_forgery_reduced_bits(bit_length: int = 16) -> ForgeryDemoResult:
    """
    Demonstrate an actual existential/selective forgery after reusing a Lamport key twice.

    Uses the first `bit_length` (16) bits of SHA-256 so the brute-force search over
    the remaining ~8 locked bits completes in milliseconds on a laptop, making the
    consequence of key reuse tangible during the live class demo.
    """
    # 1. Signer generates a reduced-width Lamport keypair
    sk = [(secrets.token_bytes(HASH_BYTES), secrets.token_bytes(HASH_BYTES)) for _ in range(bit_length)]
    pk = [(sha256(s0), sha256(s1)) for s0, s1 in sk]

    def reduced_bits(msg: bytes) -> List[int]:
        return bytes_to_bits(sha256(msg))[:bit_length]

    def sign_reduced(msg: bytes) -> List[bytes]:
        return [sk[i][b] for i, b in enumerate(reduced_bits(msg))]

    def verify_reduced(msg: bytes, sig_blocks: List[bytes]) -> bool:
        bits = reduced_bits(msg)
        return all(sha256(sig_blocks[i]) == pk[i][bits[i]] for i in range(bit_length))

    # 2. Signer carelessly reuses the SAME key on two legitimate release notes
    msg_1 = b"Release v1.0.1 - Official Security Patch (SHA-256 verified)"
    msg_2 = b"Release v1.0.2 - Official UI Bugfix (SHA-256 verified)"
    sig_1 = sign_reduced(msg_1)
    sig_2 = sign_reduced(msg_2)

    # 3. Attacker harvests revealed secret preimages ONLY from public signatures (never sees sk!)
    stolen: List[Dict[int, bytes]] = [{} for _ in range(bit_length)]
    for msg, sig in [(msg_1, sig_1), (msg_2, sig_2)]:
        for i, b in enumerate(reduced_bits(msg)):
            stolen[i][b] = sig[i]

    compromised = sum(1 for slot in stolen if len(slot) == 2)
    locked = bit_length - compromised

    # 4. Attacker varies a benign metadata nonce inside a simulated fake update payload
    #    until every bit of its digest matches a secret already stolen from sig_1 / sig_2.
    forged_msg = b""
    forged_sig: List[bytes] = []
    attempts = 0
    while True:
        attempts += 1
        candidate = (
            f"UNAUTHORIZED_FAKE_UPDATE_SIMULATION|payload=benign_test|nonce={attempts}".encode("utf-8")
        )
        cand_bits = reduced_bits(candidate)
        if all(cand_bits[i] in stolen[i] for i in range(bit_length)):
            forged_msg = candidate
            forged_sig = [stolen[i][cand_bits[i]] for i in range(bit_length)]
            break

    # 5. Victim's verifier checks the forged message using the authentic public key -> PASSES!
    is_valid = verify_reduced(forged_msg, forged_sig)

    return ForgeryDemoResult(
        bit_length=bit_length,
        legit_msg_1=msg_1,
        legit_msg_2=msg_2,
        compromised_positions=compromised,
        locked_positions=locked,
        forged_message=forged_msg,
        attempts_needed=attempts,
        forgery_verified_valid=is_valid,
    )
