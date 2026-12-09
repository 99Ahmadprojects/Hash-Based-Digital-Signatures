"""
update_simulator.py
-------------------
Real-World Scenario Simulator for Project 3: Hash-Based Digital Signatures.

Scenario:
    A software company signs its software updates so end-users can verify that
    downloaded updates are genuine and quantum-safe. Because hash-based one-time
    keys must never be reused and signatures are relatively large, the system
    must carefully balance quantum-safe security, download size, and key-state
    management.

Simulated Stakeholders (all running locally on a single laptop):
    1. Software Company Signing Authority (`SigningAuthority`):
       - Generates a Stateful Merkle-Lamport tree (e.g., height h=4 -> 16 releases).
       - Exports ONLY the 32-byte Merkle Root Public Key to embed inside client software.
       - Persists its leaf counter (`state.json`) to enforce strict one-time key discipline.
       - Signs synthetic (benign) software update packages.
    2. Update Server / CDN (`UpdateServer`):
       - Stores signed release artifacts (update package + binary signature + metadata).
       - Tracks bandwidth overhead (signature bytes as % of package size).
       - Supports simulating an adversarial server/MITM tampering incident (modifying a
         single byte or swapping the package with a benign "simulated fake update" file).
    3. End-User Update Client (`UpdateClient`):
       - Holds ONLY the 32-byte trusted Merkle Root Public Key pinned at installation.
       - Downloads the release artifact and verifies both the Lamport OTS signature and
         the Merkle authentication path before permitting installation.
       - Rejects and quarantines any tampered or forged update package.

Ethical Note:
    All simulated software updates and "fake updates" are purely benign text/byte
    placeholders created locally for educational testing. No malware or real personal
    data is ever created or used.
"""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .lamport import sha256
from .merkle_tree import MerkleSignature, MerkleSignatureScheme, MerkleVerificationTrace


@dataclass
class ReleaseRecord:
    """Metadata published alongside a signed software update package."""

    version: str
    filename: str
    payload_bytes: int
    signature_bytes: int
    leaf_index: int
    payload_sha256: str
    sign_time_ms: float
    overhead_percent: float


@dataclass
class VerificationResult:
    """Result returned by the simulated End-User Update Client."""

    version: str
    accepted: bool
    reason: str
    verify_time_ms: float
    leaf_index: int
    trace: Optional[MerkleVerificationTrace] = None


class SigningAuthority:
    """Simulates the Software Company's offline build and release signing service."""

    def __init__(self, state_dir: Path, tree_height: int = 4, master_seed: Optional[bytes] = None) -> None:
        self.state_dir = state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.state_dir / "signing_authority_state.json"

        self.mss = MerkleSignatureScheme(height=tree_height, master_seed=master_seed)
        self._persist_state()

    def _persist_state(self) -> None:
        """
        Persist the current leaf index atomically to disk.
        In production, this state must reside in a tamper-resistant HSM with
        monotonic counters so a VM snapshot rollback can never cause leaf reuse.
        """
        state_payload = {
            "scheme": "Merkle-Lamport-SHA256",
            "tree_height": self.mss.height,
            "total_slots": self.mss.num_leaves,
            "next_unused_index": self.mss.next_index,
            "remaining_slots": self.mss.remaining_signatures,
            "root_public_key_hex": self.mss.root_hex,
        }
        tmp_path = self.state_file.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(state_payload, indent=2), encoding="utf-8")
        tmp_path.replace(self.state_file)

    @property
    def trusted_root_key(self) -> bytes:
        """32-byte master public key embedded into every end-user software client."""
        return self.mss.root_public_key

    def sign_update_package(self, version: str, payload: bytes) -> Tuple[MerkleSignature, ReleaseRecord]:
        """
        Sign a software update binary bound to its version header.
        Binding `version || payload` prevents rollback or cross-version replay attacks.
        """
        signed_envelope = f"VERSION:{version}|SIZE:{len(payload)}|".encode("utf-8") + payload

        t0 = time.perf_counter()
        signature = self.mss.sign(signed_envelope)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        # Immediately flush updated state counter after signing
        self._persist_state()

        sig_bytes = signature.to_bytes()
        overhead_pct = (len(sig_bytes) / max(len(payload), 1)) * 100.0

        record = ReleaseRecord(
            version=version,
            filename=f"update_{version}.bin",
            payload_bytes=len(payload),
            signature_bytes=len(sig_bytes),
            leaf_index=signature.leaf_index,
            payload_sha256=sha256(payload).hex(),
            sign_time_ms=elapsed_ms,
            overhead_percent=overhead_pct,
        )
        return signature, record


class UpdateServer:
    """Simulates the Update Server / CDN hosting signed release bundles."""

    def __init__(self, repo_dir: Path) -> None:
        self.repo_dir = repo_dir
        self.repo_dir.mkdir(parents=True, exist_ok=True)
        self.catalog: Dict[str, ReleaseRecord] = {}

    def publish_release(
        self, version: str, payload: bytes, signature: MerkleSignature, record: ReleaseRecord
    ) -> Tuple[Path, Path]:
        """Store the update package and its detached Merkle-Lamport signature file."""
        pkg_path = self.repo_dir / record.filename
        sig_path = self.repo_dir / f"update_{version}.sig.json"

        pkg_path.write_bytes(payload)
        sig_doc = {
            "version": version,
            "algorithm": "Merkle-Lamport-SHA256",
            "leaf_index": signature.leaf_index,
            "tree_height": signature.tree_height,
            "signature_size_bytes": len(signature.to_bytes()),
            "signature_b64": base64.b64encode(signature.to_bytes()).decode("ascii"),
        }
        sig_path.write_text(json.dumps(sig_doc, indent=2), encoding="utf-8")
        self.catalog[version] = record
        return pkg_path, sig_path

    def fetch_release(self, version: str) -> Tuple[bytes, MerkleSignature]:
        """Simulate a client downloading an update package and its signature from the CDN."""
        pkg_path = self.repo_dir / f"update_{version}.bin"
        sig_path = self.repo_dir / f"update_{version}.sig.json"
        payload = pkg_path.read_bytes()
        sig_doc = json.loads(sig_path.read_text(encoding="utf-8"))
        sig_raw = base64.b64decode(sig_doc["signature_b64"])
        return payload, MerkleSignature.from_bytes(sig_raw)

    def simulate_tampering_1byte(self, version: str) -> None:
        """
        Simulate a supply-chain compromise or MITM attack flipping a single bit
        inside the hosted update binary without possessing the company's private key.
        """
        pkg_path = self.repo_dir / f"update_{version}.bin"
        data = bytearray(pkg_path.read_bytes())
        data[len(data) // 2] ^= 0x01  # Flip 1 bit in the middle of the update binary
        pkg_path.write_bytes(bytes(data))

    def simulate_fake_update_substitution(self, version: str) -> None:
        """
        Simulate an attacker replacing the hosted release with a benign placeholder
        representing an unauthorized fake update while reusing the legitimate signature.
        """
        pkg_path = self.repo_dir / f"update_{version}.bin"
        fake_payload = (
            b"[SIMULATED UNAUTHORIZED UPDATE - BENIGN TEST FILE ONLY]\n"
            b"This payload was NOT signed by the software vendor.\n"
        ) * 120
        pkg_path.write_bytes(fake_payload)


class UpdateClient:
    """Simulates an end-user's laptop checking and installing software updates."""

    def __init__(self, pinned_root_key: bytes) -> None:
        if len(pinned_root_key) != 32:
            raise ValueError("Pinned Merkle root public key must be exactly 32 bytes.")
        self.pinned_root_key = pinned_root_key
        self.installed_versions: List[str] = []

    def verify_and_install(
        self, version: str, payload: bytes, signature: MerkleSignature, *, return_trace: bool = False
    ) -> VerificationResult:
        """
        Download-time cryptographic gate:
        Reconstructs the signed envelope, verifies the Lamport OTS and Merkle path
        against the 32-byte pinned root key, and installs ONLY if valid.
        """
        signed_envelope = f"VERSION:{version}|SIZE:{len(payload)}|".encode("utf-8") + payload

        t0 = time.perf_counter()
        is_valid, trace = MerkleSignatureScheme.verify(
            signed_envelope,
            signature,
            self.pinned_root_key,
            return_trace=return_trace,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if is_valid:
            self.installed_versions.append(version)
            reason = (
                f"ACCEPTED: Lamport OTS + Merkle path (leaf #{signature.leaf_index}) "
                "match pinned 32-byte root public key."
            )
        else:
            if trace is not None and not trace.lamport_valid:
                reason = (
                    "REJECTED: Lamport signature verification FAILED — package contents "
                    "were modified or forged after signing."
                )
            elif trace is not None and not trace.root_match:
                reason = (
                    "REJECTED: Merkle authentication path FAILED — leaf public key does "
                    "not belong to the vendor's trusted root key."
                )
            else:
                reason = "REJECTED: Cryptographic signature verification failed."

        return VerificationResult(
            version=version,
            accepted=is_valid,
            reason=reason,
            verify_time_ms=elapsed_ms,
            leaf_index=signature.leaf_index,
            trace=trace,
        )


def make_synthetic_update_payload(version: str, target_bytes: int) -> bytes:
    """Create a deterministic, completely benign synthetic software update binary."""
    header = (
        f"=== SYNTHETIC SOFTWARE UPDATE PACKAGE {version} ===\n"
        f"Vendor: Simulated QuantumSafe SoftCorp\n"
        f"Note: Benign deterministic test data for academic cryptography demo.\n"
    ).encode("utf-8")
    if len(header) >= target_bytes:
        return header[:target_bytes]
    # Fill remaining bytes with deterministic SHA-256 stream blocks
    out = bytearray(header)
    counter = 0
    while len(out) < target_bytes:
        out.extend(sha256(f"{version}|block|{counter}".encode("utf-8")))
        counter += 1
    return bytes(out[:target_bytes])
