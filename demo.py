"""
demo.py
-------
Complete, classroom-ready demonstration runner for Project 3: Hash-Based Digital Signatures.

Covers every required Part B & Task-3 Demo item:
  1. Core Lamport OTS (SHA-256): inputs, intermediate SHA-256 digest bits, selected
     secret blocks, verification hash checks, and exact byte sizes.
  2. Tampering Failure Demo: shows that modifying even a single character of the
     signed message causes verification to fail across ~50% of all 256 bit checks.
  3. Why One-Time Keys Must Never Be Reused:
     - Shows automatic `KeyReuseError` guard enforcement.
     - Displays exact key-exposure growth when a 256-bit key is reused 2, 3, 4, and 8 times.
     - Runs a live forgery attack on a 16-bit pedagogical Lamport instance proving that
       reusing a key twice enables forging a brand-new unauthorized update.
  4. Optional Extension: Stateful Merkle Signature Scheme (MSS, height h=3 -> 8 updates)
     showing a single 32-byte Master Public Key and step-by-step authentication path climb.
  5. Real-World Scenario Simulation: QuantumSafe SoftCorp software update delivery
     (Software Company -> Update Server -> End-User Client) across genuine updates,
     a 1-bit MITM binary tamper, and a simulated unauthorized update substitution.
  6. Known-Value Test Vector Verification (official NIST FIPS 180-4 SHA-256 vectors +
     deterministic Lamport OTS & Merkle Tree test vectors).

Usage:
    python demo.py            # Runs all demonstration modules cleanly
    python demo.py --section lamport
    python demo.py --section merkle
    python demo.py --section scenario
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.key_reuse_attack import (
    analyze_full_256bit_reuse,
    demonstrate_live_forgery_reduced_bits,
)
from src.lamport import KeyReuseError, LamportOTS
from src.merkle_tree import MerkleSignatureScheme
from src.update_simulator import (
    SigningAuthority,
    UpdateClient,
    UpdateServer,
    make_synthetic_update_payload,
)
from tests.test_vectors import run_all_tests_standalone


def banner(title: str) -> None:
    print("\n" + "=" * 76)
    print(f"  {title}")
    print("=" * 76)


def demo_lamport_and_tampering() -> None:
    banner("DEMO 1: LAMPORT ONE-TIME SIGNATURE (SHA-256) & TAMPERING FAILURE")

    message = b"QuantumSafe SoftCorp Update v1.0.0 | Build 2026-11-25 | Official Release"
    print(f"Input Message ({len(message)} bytes):")
    print(f"  {message.decode('utf-8')}")

    # Step 1: Key generation
    sk, pk = LamportOTS.generate_keypair()
    print("\n[Step 1] Key Generation:")
    print(f"  Private Key : 256 pairs x 2 x 32 B = {sk.size_bytes:,} bytes (16 KiB)")
    print(f"  Public Key  : 256 pairs x 2 x 32 B = {pk.size_bytes:,} bytes (16 KiB)")
    print(f"  PK SHA-256 Fingerprint: {pk.fingerprint()[:32]}...")

    # Step 2: Signing with intermediate trace
    sig, sign_trace = LamportOTS.sign(message, sk, return_trace=True, sample_count=6)
    assert sign_trace is not None
    bit_preview = "".join(str(b) for b in sign_trace.digest_bits[:32])
    print("\n[Step 2] Signing Intermediate Steps:")
    print(f"  SHA-256(Message): {sign_trace.digest_hex}")
    print(f"  First 32 Digest Bits: {bit_preview}...")
    print(f"  Signature Size  : 256 x 32 B = {sig.size_bytes:,} bytes (8 KiB)")
    print("\n  First 6 bit-to-secret selections:")
    print(f"  {'Bit i':<6} {'b_i':<4} {'Selected':<12} {'Revealed Secret (first 16 hex)':<32} {'H(Secret) == PK[i][b_i]'}")
    print("  " + "-" * 72)
    for st in sign_trace.sample_steps:
        print(
            f"  {st['bit_index']:<6} {st['digest_bit']:<4} {st['selected_slot']:<12} "
            f"{st['revealed_secret_hex'][:24]}...     {st['expected_pk_hash_hex'][:16]}..."
        )

    # Step 3: Verification of genuine message
    valid, ver_trace = LamportOTS.verify(message, sig, pk, return_trace=True, sample_count=4)
    assert ver_trace is not None
    print("\n[Step 3] Verification on Original Genuine Message:")
    print(f"  Digest Match Check: {ver_trace.matched_count}/256 hash pairs matched.")
    print(f"  Result            : {'VALID (SIGNATURE ACCEPTED)' if valid else 'INVALID'}")

    # Step 4: Verification of modified message (1 character change: 'v1.0.0' -> 'v1.0.1')
    tampered = b"QuantumSafe SoftCorp Update v1.0.1 | Build 2026-11-25 | Official Release"
    t_valid, t_trace = LamportOTS.verify(tampered, sig, pk, return_trace=True, sample_count=6)
    assert t_trace is not None
    print("\n[Step 4] Verification After Changing 1 Character ('v1.0.0' -> 'v1.0.1'):")
    print(f"  Tampered SHA-256  : {t_trace.digest_hex}")
    print(f"  Matched Positions : {t_trace.matched_count}/256")
    print(f"  Mismatched Count  : {len(t_trace.mismatched_indices)}/256 (~50% avalanche effect)")
    print(f"  First 10 Bad Bits : {t_trace.mismatched_indices[:10]}")
    print(f"  Result            : {'VALID' if t_valid else 'INVALID (TAMPERING DETECTED & REJECTED)'}")


def demo_key_reuse_danger() -> None:
    banner("DEMO 2: WHY A LAMPORT ONE-TIME KEY MUST NEVER BE USED TWICE")

    # Part A: Software guard prevents accidental reuse
    sk, _ = LamportOTS.generate_keypair()
    LamportOTS.sign(b"Official Release v1.0.0", sk)
    print("[Part A] Automatic One-Time State Guard Check:")
    try:
        LamportOTS.sign(b"Official Release v1.0.1", sk)
    except KeyReuseError as err:
        print(f"  Blocked second sign attempt -> KeyReuseError:\n  \"{err}\"")

    # Part B: Mathematical exposure table on full 256-bit SHA-256 Lamport key
    print("\n[Part B] What Happens If State Protection Fails (Full 256-bit Lamport Key):")
    msgs = [f"Software Update Release v1.0.{i}".encode("utf-8") for i in range(1, 9)]
    reports = analyze_full_256bit_reuse(msgs)
    print(
        f"  {'Sigs Made':<10} {'Secrets Revealed':<18} {'Both-Bit Pairs Lost':<21} "
        f"{'Locked Bits Left':<18} {'Key Exposed %'}"
    )
    print("  " + "-" * 72)
    for rep in [reports[0], reports[1], reports[2], reports[3], reports[7]]:
        print(
            f"  {rep.num_signatures:<10} {rep.revealed_blocks}/512{'':<10} "
            f"{rep.fully_compromised_pairs}/256{'':<13} "
            f"{rep.remaining_locked_bits} bits (2^{rep.estimated_forgery_work_bits}){'':<4} "
            f"{rep.exposure_percent:5.1f}%"
        )

    # Part C: Concrete live forgery on 16-bit pedagogical instance
    print("\n[Part C] Live Forgery Proof (Reduced 16-bit Pedagogical Lamport Instance):")
    forgery = demonstrate_live_forgery_reduced_bits(bit_length=16)
    print(f"  Legitimate Msg 1 : {forgery.legit_msg_1.decode('utf-8')}")
    print(f"  Legitimate Msg 2 : {forgery.legit_msg_2.decode('utf-8')}")
    print(
        f"  After 2 signatures: {forgery.compromised_positions}/16 bit pairs fully stolen, "
        f"only {forgery.locked_positions}/16 bits remain locked."
    )
    print(f"  Attacker searched {forgery.attempts_needed} candidate payloads without the private key...")
    print(f"  Forged Message   : {forgery.forged_message.decode('utf-8')}")
    print(
        f"  Verifier Result  : {'FORGERY ACCEPTED AS GENUINE!' if forgery.forgery_verified_valid else 'FAILED'}"
    )
    print("  Takeaway: Never reuse an OTS key; use a stateful Merkle tree (LMS/XMSS) or stateless SLH-DSA.")


def demo_merkle_extension() -> None:
    banner("DEMO 3: OPTIONAL EXTENSION — STATEFUL MERKLE TREE (MULTI-MESSAGE SIGNING)")

    mss = MerkleSignatureScheme(height=3)  # 2^3 = 8 one-time updates
    print(f"Initialized Stateful Merkle-Lamport Tree: height h = {mss.height} ({mss.num_leaves} signing slots)")
    print(f"  Single Master Public Key (Merkle Root, 32 bytes): {mss.root_hex}")
    print("  (Replaces 8 x 16,384 B = 131,072 B of individual Lamport public keys with just 32 B!)")

    releases = [
        b"Release v2.0.0 - Initial Quantum-Safe Build",
        b"Release v2.0.1 - TLS 1.3 Patch",
        b"Release v2.0.2 - Security Hardening",
    ]
    print("\nSigning 3 consecutive updates under the SAME 32-byte Merkle Root:")
    for msg in releases:
        msig = mss.sign(msg)
        ok, mtrace = MerkleSignatureScheme.verify(msg, msig, mss.root_public_key, return_trace=True)
        assert mtrace is not None
        print(
            f"\n  [Leaf #{msig.leaf_index}] Message: {msg.decode('utf-8')}\n"
            f"    Signature Wire Size : {len(msig.to_bytes()):,} bytes "
            f"(Leaf PK 16,384 B + Lamport Sig 8,192 B + Auth Path {msig.tree_height * 32} B + 8 B hdr)\n"
            f"    Lamport OTS Valid   : {mtrace.lamport_valid}\n"
            f"    Leaf Hash L_{msig.leaf_index}       : {mtrace.leaf_hash_hex[:32]}..."
        )
        for step in mtrace.path_steps:
            print(
                f"      Level {step['level']} -> combine with {step['sibling_side']:<5} sibling "
                f"{step['sibling_hash_hex'][:16]}... => {step['parent_hash_hex'][:16]}..."
            )
        print(
            f"    Recomputed Root     : {mtrace.computed_root_hex[:32]}...\n"
            f"    Root Match          : {mtrace.root_match}  ==>  OVERALL: {'ACCEPTED' if ok else 'REJECTED'}"
        )

    print(f"\nRemaining unused one-time signing slots in tree: {mss.remaining_signatures}/{mss.num_leaves}")


def demo_real_world_scenario() -> None:
    banner("DEMO 4: REAL-WORLD SCENARIO — QUANTUM-SAFE SOFTWARE UPDATE SYSTEM")

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        authority = SigningAuthority(base / "company_hsm", tree_height=4)  # 16 releases
        server = UpdateServer(base / "update_cdn")
        client = UpdateClient(pinned_root_key=authority.trusted_root_key)

        print("Stakeholders Initialized on Local Laptop:")
        print(f"  1. Software Company HSM : Merkle-Lamport (h=4, 16 slots), Root PK = {authority.trusted_root_key.hex()[:24]}...")
        print(f"  2. Update Server / CDN  : Simulated repository directory ({server.repo_dir.name})")
        print("  3. End-User Client      : Pinned 32-byte Merkle Root Public Key\n")

        scenarios = [
            ("v1.0.1", 100 * 1024, "none", "Genuine 100 KB Security Patch"),
            ("v1.0.2", 1_024 * 1024, "none", "Genuine 1 MB Feature Update"),
            ("v1.0.3", 500 * 1024, "tamper_1bit", "ATTACK: 1-Bit MITM Binary Modification"),
            ("v1.0.4", 500 * 1024, "fake_swap", "ATTACK: Fake Update Package Substitution"),
        ]

        print(f"  {'Version':<8} {'Scenario':<41} {'Leaf':<5} {'Overhead':<9} {'Client Decision'}")
        print("  " + "-" * 74)
        for ver, size_b, attack_mode, desc in scenarios:
            payload = make_synthetic_update_payload(ver, size_b)
            msig, rec = authority.sign_update_package(ver, payload)
            server.publish_release(ver, payload, msig, rec)

            if attack_mode == "tamper_1bit":
                server.simulate_tampering_1byte(ver)
            elif attack_mode == "fake_swap":
                server.simulate_fake_update_substitution(ver)

            dl_payload, dl_sig = server.fetch_release(ver)
            res = client.verify_and_install(ver, dl_payload, dl_sig, return_trace=True)
            decision = "INSTALLED" if res.accepted else "BLOCKED"
            print(
                f"  {ver:<8} {desc:<41} #{rec.leaf_index:<4} {rec.overhead_percent:6.2f}%   "
                f"{decision} ({res.verify_time_ms:.2f} ms)"
            )
            if not res.accepted:
                print(f"           -> {res.reason}")

        print(f"\nClient Installed Updates : {client.installed_versions}")
        print(
            f"Company State File Saved : next_unused_index={authority.mss.next_index}, "
            f"remaining_slots={authority.mss.remaining_signatures}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Project 3: Hash-Based Digital Signatures Demo")
    parser.add_argument(
        "--section",
        choices=["all", "lamport", "reuse", "merkle", "scenario", "vectors"],
        default="all",
        help="Run a specific demonstration section or all sections.",
    )
    args = parser.parse_args()

    if args.section in ("all", "lamport"):
        demo_lamport_and_tampering()
    if args.section in ("all", "reuse"):
        demo_key_reuse_danger()
    if args.section in ("all", "merkle"):
        demo_merkle_extension()
    if args.section in ("all", "scenario"):
        demo_real_world_scenario()
    if args.section in ("all", "vectors"):
        print()
        run_all_tests_standalone()


if __name__ == "__main__":
    main()
