"""
test_vectors.py
---------------
Automated verification suite testing our Lamport OTS and Merkle Signature Scheme
against:
  1. Official NIST FIPS 180-4 SHA-256 test vectors (including empty string, "abc",
     multi-block 448-bit string, and 1,000,000 repetitions of 'a').
  2. Independently recomputed deterministic Lamport OTS known-value test vector.
  3. Independently recomputed deterministic Merkle Tree (h=2, 4 leaves) test vector.
  4. Negative security tests (tampered message, tampered signature, tampered auth
     path, key reuse protection, tree exhaustion protection).
  5. Key reuse vulnerability & live reduced-bit forgery demonstration.
  6. End-to-end Software Update Scenario simulator verification.

Run either with pytest:
    pytest tests/test_vectors.py -v
Or directly with Python (zero external dependencies):
    python tests/test_vectors.py
"""

from __future__ import annotations

import hashlib
import struct
import sys
import tempfile
from pathlib import Path

# Allow running directly via `python tests/test_vectors.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.key_reuse_attack import (
    analyze_full_256bit_reuse,
    demonstrate_live_forgery_reduced_bits,
)
from src.lamport import (
    KeyReuseError,
    LamportOTS,
    LamportPublicKey,
    LamportSignature,
    bytes_to_bits,
    sha256,
)
from src.merkle_tree import (
    MerkleSignature,
    MerkleSignatureScheme,
    TreeExhaustedError,
    hash_internal,
    hash_leaf,
)
from src.update_simulator import (
    SigningAuthority,
    UpdateClient,
    UpdateServer,
    make_synthetic_update_payload,
)


# ---------------------------------------------------------------------------
# 1. Official NIST FIPS 180-4 SHA-256 Known-Answer Test Vectors
# ---------------------------------------------------------------------------

NIST_SHA256_VECTORS = [
    (
        "NIST FIPS 180-4 Empty String",
        b"",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "NIST FIPS 180-4 Short Message ('abc')",
        b"abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    ),
    (
        "NIST FIPS 180-4 Two-Block Message (448-bit)",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
    (
        "NIST FIPS 180-4 One Million 'a' Characters",
        b"a" * 1_000_000,
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
    ),
]


def test_nist_fips_180_4_sha256_vectors() -> None:
    """Confirm underlying SHA-256 matches all official NIST FIPS 180-4 test vectors."""
    for name, msg, expected_hex in NIST_SHA256_VECTORS:
        actual_hex = sha256(msg).hex()
        assert actual_hex == expected_hex, f"Mismatch for {name}: {actual_hex} != {expected_hex}"


def test_bit_extraction_matches_abc_digest() -> None:
    """Verify MSB-first bit unpacking on NIST 'abc' digest starting with 0xBA 0x78."""
    digest = sha256(b"abc")
    bits = bytes_to_bits(digest)
    assert len(bits) == 256
    # 0xBA = 10111010, 0x78 = 01111000
    assert bits[:16] == [1, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 1, 0, 0, 0]


# ---------------------------------------------------------------------------
# 2. Deterministic Known-Value Lamport OTS Test Vector
# ---------------------------------------------------------------------------


def test_deterministic_lamport_known_value_vector() -> None:
    """
    Independently derive all 512 secret blocks, 512 public hashes, and 256
    signature blocks for seed=b'RIPHAH-INFOSEC-LAMPORT-TV1' and message=b'abc',
    confirming exact byte-for-byte agreement with LamportOTS.
    """
    seed = b"RIPHAH-INFOSEC-LAMPORT-TV1"
    message = b"abc"

    # Expected NIST digest for "abc"
    expected_digest = bytes.fromhex(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    expected_bits = [int(ch) for ch in "".join(f"{b:08b}" for b in expected_digest)]

    # Run our LamportOTS implementation
    sk, pk = LamportOTS.generate_keypair(seed=seed)
    sig, trace = LamportOTS.sign(message, sk, return_trace=True)
    is_valid, vtrace = LamportOTS.verify(message, sig, pk, return_trace=True)

    assert is_valid is True
    assert trace is not None and trace.digest_bytes == expected_digest
    assert vtrace is not None and vtrace.matched_count == 256 and vtrace.mismatched_indices == []

    # Independently recompute every key block and signature block from raw hashlib
    for i in range(256):
        exp_s0 = hashlib.sha256(b"LAMPORT-SK|" + seed + struct.pack(">HB", i, 0)).digest()
        exp_s1 = hashlib.sha256(b"LAMPORT-SK|" + seed + struct.pack(">HB", i, 1)).digest()
        exp_p0 = hashlib.sha256(exp_s0).digest()
        exp_p1 = hashlib.sha256(exp_s1).digest()

        assert sk.pairs[i] == (exp_s0, exp_s1), f"SK mismatch at bit {i}"
        assert pk.pairs[i] == (exp_p0, exp_p1), f"PK mismatch at bit {i}"

        expected_sig_block = exp_s1 if expected_bits[i] == 1 else exp_s0
        assert sig.blocks[i] == expected_sig_block, f"Signature block mismatch at bit {i}"

    # Verify exact byte lengths
    assert sk.size_bytes == 16_384
    assert pk.size_bytes == 16_384
    assert sig.size_bytes == 8_192

    # Verify serialization round-trips
    assert LamportPublicKey.from_bytes(pk.to_bytes()).to_bytes() == pk.to_bytes()
    assert LamportSignature.from_bytes(sig.to_bytes()).to_bytes() == sig.to_bytes()


# ---------------------------------------------------------------------------
# 3. Lamport Security Properties (Tampering & Key Reuse Enforcement)
# ---------------------------------------------------------------------------


def test_lamport_tampered_message_and_signature_rejected() -> None:
    """Any 1-bit change in message or signature must cause verification to fail."""
    sk, pk = LamportOTS.generate_keypair()
    msg = b"Software Update v1.0.0 - Genuine Binary"
    sig, _ = LamportOTS.sign(msg, sk)

    assert LamportOTS.verify(msg, sig, pk)[0] is True

    # Flip 1 bit in message
    tampered_msg = bytearray(msg)
    tampered_msg[0] ^= 0x01
    ok_msg, vtrace = LamportOTS.verify(bytes(tampered_msg), sig, pk, return_trace=True)
    assert ok_msg is False
    assert vtrace is not None and len(vtrace.mismatched_indices) > 50  # ~128 bits expected

    # Flip 1 bit in signature
    bad_blocks = list(sig.blocks)
    corrupted_block = bytearray(bad_blocks[42])
    corrupted_block[0] ^= 0x01
    bad_blocks[42] = bytes(corrupted_block)
    tampered_sig = LamportSignature(blocks=bad_blocks)

    ok_sig, vtrace_sig = LamportOTS.verify(msg, tampered_sig, pk, return_trace=True)
    assert ok_sig is False
    assert vtrace_sig is not None and vtrace_sig.mismatched_indices == [42]


def test_lamport_key_reuse_blocked_by_guard() -> None:
    """Attempting to sign a second message with the same Lamport private key raises KeyReuseError."""
    sk, _ = LamportOTS.generate_keypair()
    LamportOTS.sign(b"First official update", sk)
    try:
        LamportOTS.sign(b"Second update using same key", sk)
        raise AssertionError("Expected KeyReuseError was not raised!")
    except KeyReuseError:
        pass


# ---------------------------------------------------------------------------
# 4. Deterministic Known-Value Merkle Tree (h=2, 4 leaves) Test Vector
# ---------------------------------------------------------------------------


def test_deterministic_merkle_tree_known_value_vector() -> None:
    """
    Independently compute all 4 leaves, 2 internal nodes, and Merkle root for
    height=2 and seed=b'RIPHAH-INFOSEC-MERKLE-TV1', verifying exact equality
    with MerkleSignatureScheme and testing all 4 signing slots + exhaustion.
    """
    master_seed = b"RIPHAH-INFOSEC-MERKLE-TV1"
    mss = MerkleSignatureScheme(height=2, master_seed=master_seed)

    # Independently derive the 4 leaf hashes from scratch
    manual_leaves = []
    for idx in range(4):
        leaf_seed = hashlib.sha256(b"MSS-LEAF|" + master_seed + struct.pack(">I", idx)).digest()
        _, leaf_pk = LamportOTS.generate_keypair(seed=leaf_seed)
        manual_leaves.append(hashlib.sha256(b"\x00" + leaf_pk.to_bytes()).digest())

    n01 = hashlib.sha256(b"\x01" + manual_leaves[0] + manual_leaves[1]).digest()
    n23 = hashlib.sha256(b"\x01" + manual_leaves[2] + manual_leaves[3]).digest()
    expected_root = hashlib.sha256(b"\x01" + n01 + n23).digest()

    assert mss.root_public_key == expected_root, "Merkle root mismatch against manual computation!"
    assert len(mss.root_public_key) == 32

    # Check exact authentication paths for all 4 leaves
    assert mss.get_auth_path(0) == [manual_leaves[1], n23]
    assert mss.get_auth_path(1) == [manual_leaves[0], n23]
    assert mss.get_auth_path(2) == [manual_leaves[3], n01]
    assert mss.get_auth_path(3) == [manual_leaves[2], n01]

    # Sign 4 distinct software releases and verify each against ONLY the 32-byte root
    for i in range(4):
        msg = f"Software Release v1.0.{i}".encode("utf-8")
        msig = mss.sign(msg)
        assert msig.leaf_index == i

        # Serialization round-trip
        restored = MerkleSignature.from_bytes(msig.to_bytes())
        valid, mtrace = MerkleSignatureScheme.verify(
            msg, restored, expected_root, return_trace=True
        )
        assert valid is True
        assert mtrace is not None and mtrace.root_match is True and mtrace.lamport_valid is True

        # Tampered message must fail
        assert MerkleSignatureScheme.verify(msg + b"!", restored, expected_root)[0] is False

        # Tampered authentication path must fail
        bad_path = list(restored.auth_path)
        bad_node = bytearray(bad_path[0])
        bad_node[0] ^= 0x80
        bad_path[0] = bytes(bad_node)
        bad_sig = MerkleSignature(
            leaf_index=restored.leaf_index,
            leaf_public_key=restored.leaf_public_key,
            lamport_signature=restored.lamport_signature,
            auth_path=bad_path,
        )
        assert MerkleSignatureScheme.verify(msg, bad_sig, expected_root)[0] is False

    # 5th signature must raise TreeExhaustedError
    assert mss.remaining_signatures == 0
    try:
        mss.sign(b"Software Release v1.0.4 (exceeds capacity)")
        raise AssertionError("Expected TreeExhaustedError was not raised!")
    except TreeExhaustedError:
        pass


# ---------------------------------------------------------------------------
# 5. Key Reuse Attack & Live Forgery Verification
# ---------------------------------------------------------------------------


def test_key_reuse_leakage_and_live_forgery() -> None:
    """Verify key-reuse leakage progression and live 16-bit forgery demonstration."""
    msgs = [f"Release patch #{i}".encode("utf-8") for i in range(1, 9)]
    reports = analyze_full_256bit_reuse(msgs)
    assert reports[0].revealed_blocks == 256
    assert reports[0].fully_compromised_pairs == 0
    # After 2 signatures, roughly ~128 pairs (between 90 and 170) are fully exposed
    assert 90 <= reports[1].fully_compromised_pairs <= 170
    # After 8 signatures, >95% of all 512 secret blocks are exposed
    assert reports[-1].exposure_percent > 95.0

    # Live forgery on 16-bit pedagogical Lamport instance succeeds against real verifier
    forgery = demonstrate_live_forgery_reduced_bits(bit_length=16)
    assert forgery.forgery_verified_valid is True


# ---------------------------------------------------------------------------
# 6. End-to-End Software Update Scenario Simulator Verification
# ---------------------------------------------------------------------------


def test_software_update_scenario_end_to_end() -> None:
    """Simulate Software Company -> Update Server -> End-User Client including attacks."""
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        authority = SigningAuthority(base / "authority", tree_height=3)
        server = UpdateServer(base / "cdn")
        client = UpdateClient(pinned_root_key=authority.trusted_root_key)

        # Genuine release v1.0.1 -> must be accepted
        payload_1 = make_synthetic_update_payload("v1.0.1", 64_000)
        sig_1, rec_1 = authority.sign_update_package("v1.0.1", payload_1)
        server.publish_release("v1.0.1", payload_1, sig_1, rec_1)
        dl_payload, dl_sig = server.fetch_release("v1.0.1")
        res_1 = client.verify_and_install("v1.0.1", dl_payload, dl_sig, return_trace=True)
        assert res_1.accepted is True

        # 1-byte tampered release v1.0.2 -> must be rejected
        payload_2 = make_synthetic_update_payload("v1.0.2", 64_000)
        sig_2, rec_2 = authority.sign_update_package("v1.0.2", payload_2)
        server.publish_release("v1.0.2", payload_2, sig_2, rec_2)
        server.simulate_tampering_1byte("v1.0.2")
        dl_p2, dl_s2 = server.fetch_release("v1.0.2")
        res_2 = client.verify_and_install("v1.0.2", dl_p2, dl_s2, return_trace=True)
        assert res_2.accepted is False

        # Fake update substitution v1.0.3 -> must be rejected
        payload_3 = make_synthetic_update_payload("v1.0.3", 64_000)
        sig_3, rec_3 = authority.sign_update_package("v1.0.3", payload_3)
        server.publish_release("v1.0.3", payload_3, sig_3, rec_3)
        server.simulate_fake_update_substitution("v1.0.3")
        dl_p3, dl_s3 = server.fetch_release("v1.0.3")
        res_3 = client.verify_and_install("v1.0.3", dl_p3, dl_s3, return_trace=True)
        assert res_3.accepted is False
        assert client.installed_versions == ["v1.0.1"]


def run_all_tests_standalone() -> None:
    """Run every test vector and print a clean pass/fail checklist."""
    tests = [
        ("NIST FIPS 180-4 SHA-256 Official Vectors (4 cases)", test_nist_fips_180_4_sha256_vectors),
        ("MSB-First Digest Bit Extraction ('abc')", test_bit_extraction_matches_abc_digest),
        ("Deterministic Known-Value Lamport OTS Vector", test_deterministic_lamport_known_value_vector),
        ("Lamport Tampered Message & Signature Rejection", test_lamport_tampered_message_and_signature_rejected),
        ("Lamport One-Time Key Reuse Guard Enforcement", test_lamport_key_reuse_blocked_by_guard),
        ("Deterministic Known-Value Merkle Tree (h=2) Vector", test_deterministic_merkle_tree_known_value_vector),
        ("Key Reuse Leakage Analysis & Live 16-bit Forgery", test_key_reuse_leakage_and_live_forgery),
        ("End-to-End Software Update Scenario Simulator", test_software_update_scenario_end_to_end),
    ]
    print("=" * 74)
    print("  PROJECT 3: KNOWN-VALUE TEST VECTORS & SECURITY VERIFICATION SUITE")
    print("=" * 74)
    passed = 0
    for label, fn in tests:
        fn()
        passed += 1
        print(f"  [PASS] {label}")
    print("-" * 74)
    print(f"  SUMMARY: {passed}/{len(tests)} verification checks PASSED.")
    print("=" * 74)


if __name__ == "__main__":
    run_all_tests_standalone()
