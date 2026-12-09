"""
benchmarks.py
-------------
Laptop Performance, Memory, and Bandwidth Overhead Evaluation Suite for Project 3:
Hash-Based Digital Signatures (Software Update Signing Scenario).

Measures on the local laptop:
  1. Standalone Lamport OTS (SHA-256):
     - KeyGen, Sign, Verify latency (mean & std dev across 50 runs)
     - Peak Python heap allocation (`tracemalloc`)
     - Exact key and signature sizes (16,384 B PK, 16,384 B SK, 8,192 B Sig)
  2. Stateful Merkle-Lamport MSS across tree heights h = 2, 3, 4, 5, 6, 7, 8
     (supporting 4 to 256 signed software releases under one 32-byte root key):
     - Tree KeyGen time (ms) and Peak Memory (KB / MB)
     - Per-release Sign time (ms) and Client Verify time (ms)
     - Exact signature size and public key size (always 32 bytes)
  3. Scenario Bandwidth Overhead Comparison across realistic update package sizes
     (50 KB config patch, 500 KB hotfix, 5 MB minor update, 50 MB major release),
     comparing our implementations against NIST FIPS 205 (SLH-DSA), NIST FIPS 204
     (ML-DSA), and classical ECDSA P-256.

Outputs:
  - `results/benchmark_results.json`
  - `results/fig1_lamport_merkle_architecture.png`
  - `results/fig2_merkle_performance.png`
  - `results/fig3_signature_size_tradeoff.png`
"""

from __future__ import annotations

import argparse
import json
import platform
import shutil
import statistics
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.lamport import LamportOTS
from src.merkle_tree import MerkleSignatureScheme
from src.update_simulator import make_synthetic_update_payload


def benchmark_lamport_ots(iterations: int = 50) -> Dict[str, Any]:
    """Measure standalone Lamport OTS KeyGen, Sign, and Verify times & peak memory."""
    sample_payload = make_synthetic_update_payload("v1.0.0", 1_048_576)  # 1 MiB update

    keygen_ms: List[float] = []
    sign_ms: List[float] = []
    verify_ms: List[float] = []

    tracemalloc.start()
    sk_mem, pk_mem = LamportOTS.generate_keypair()
    _, keygen_peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    tracemalloc.start()
    sig_mem, _ = LamportOTS.sign(sample_payload, sk_mem)
    _, sign_peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    tracemalloc.start()
    valid_mem, _ = LamportOTS.verify(sample_payload, sig_mem, pk_mem)
    _, verify_peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert valid_mem is True

    for _ in range(iterations):
        t0 = time.perf_counter()
        sk, pk = LamportOTS.generate_keypair()
        t1 = time.perf_counter()
        sig, _ = LamportOTS.sign(sample_payload, sk)
        t2 = time.perf_counter()
        ok, _ = LamportOTS.verify(sample_payload, sig, pk)
        t3 = time.perf_counter()
        assert ok is True

        keygen_ms.append((t1 - t0) * 1000.0)
        sign_ms.append((t2 - t1) * 1000.0)
        verify_ms.append((t3 - t2) * 1000.0)

    return {
        "iterations": iterations,
        "payload_bytes": len(sample_payload),
        "private_key_bytes": sk_mem.size_bytes,
        "public_key_bytes": pk_mem.size_bytes,
        "signature_bytes": sig_mem.size_bytes,
        "keygen_ms_mean": round(statistics.mean(keygen_ms), 3),
        "keygen_ms_stdev": round(statistics.stdev(keygen_ms), 3),
        "sign_ms_mean": round(statistics.mean(sign_ms), 3),
        "sign_ms_stdev": round(statistics.stdev(sign_ms), 3),
        "verify_ms_mean": round(statistics.mean(verify_ms), 3),
        "verify_ms_stdev": round(statistics.stdev(verify_ms), 3),
        "keygen_peak_kb": round(keygen_peak_bytes / 1024.0, 2),
        "sign_peak_kb": round(sign_peak_bytes / 1024.0, 2),
        "verify_peak_kb": round(verify_peak_bytes / 1024.0, 2),
    }


def benchmark_merkle_heights(heights: List[int]) -> List[Dict[str, Any]]:
    """Measure Stateful Merkle-Lamport MSS scaling across heights h = 2..8."""
    sample_payload = make_synthetic_update_payload("v2.0.0", 1_048_576)  # 1 MiB update
    rows: List[Dict[str, Any]] = []

    for h in heights:
        # Measure tree KeyGen time and peak RAM
        tracemalloc.start()
        t0 = time.perf_counter()
        mss = MerkleSignatureScheme(height=h)
        keygen_ms = (time.perf_counter() - t0) * 1000.0
        _, peak_mem_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # Average Sign & Verify across min(4, 2^h) leaves
        trials = min(4, mss.num_leaves)
        sign_times: List[float] = []
        verify_times: List[float] = []
        sig_wire_bytes = 0

        for _ in range(trials):
            ts0 = time.perf_counter()
            msig = mss.sign(sample_payload)
            ts1 = time.perf_counter()

            sig_wire_bytes = len(msig.to_bytes())

            tv0 = time.perf_counter()
            ok, _ = MerkleSignatureScheme.verify(sample_payload, msig, mss.root_public_key)
            tv1 = time.perf_counter()
            assert ok is True

            sign_times.append((ts1 - ts0) * 1000.0)
            verify_times.append((tv1 - tv0) * 1000.0)

        rows.append(
            {
                "height": h,
                "max_releases": mss.num_leaves,
                "root_public_key_bytes": len(mss.root_public_key),
                "signature_bytes": sig_wire_bytes,
                "auth_path_bytes": h * 32,
                "seed_only_sk_bytes": 32,
                "cached_tree_sk_kb": round((mss.num_leaves * 32_768 + (2 * mss.num_leaves - 1) * 32) / 1024.0, 1),
                "keygen_ms": round(keygen_ms, 2),
                "sign_ms_mean": round(statistics.mean(sign_times), 3),
                "verify_ms_mean": round(statistics.mean(verify_times), 3),
                "keygen_peak_mb": round(peak_mem_bytes / (1024.0 * 1024.0), 3),
            }
        )
    return rows


def compute_bandwidth_overhead() -> Dict[str, Any]:
    """
    Compare signature + client-pinned public key sizes and download bandwidth
    overhead (%) against standard post-quantum and classical signature schemes.

    Standard sizes from:
      - NIST FIPS 205 (2024): SLH-DSA-SHA2-128s (pk=32 B, sig=7,856 B),
                              SLH-DSA-SHA2-128f (pk=32 B, sig=17,088 B)
      - NIST FIPS 204 (2024): ML-DSA-44 (pk=1,312 B, sig=2,420 B)
      - Classical baseline:   ECDSA P-256 (pk=64 B, sig=64 B)
    """
    schemes = [
        {"name": "ECDSA P-256 (Classical)", "quantum_safe": False, "pk_bytes": 64, "sig_bytes": 64},
        {"name": "NIST ML-DSA-44 (FIPS 204)", "quantum_safe": True, "pk_bytes": 1_312, "sig_bytes": 2_420},
        {"name": "NIST SLH-DSA-128s (FIPS 205)", "quantum_safe": True, "pk_bytes": 32, "sig_bytes": 7_856},
        {"name": "Lamport OTS (Our Impl.)", "quantum_safe": True, "pk_bytes": 16_384, "sig_bytes": 8_192},
        {"name": "NIST SLH-DSA-128f (FIPS 205)", "quantum_safe": True, "pk_bytes": 32, "sig_bytes": 17_088},
        {"name": "Merkle-Lamport h=6 (Our Impl.)", "quantum_safe": True, "pk_bytes": 32, "sig_bytes": 24_776},
    ]

    package_sizes = [
        ("50 KB Patch", 50 * 1024),
        ("500 KB Hotfix", 500 * 1024),
        ("5 MB Update", 5 * 1024 * 1024),
        ("50 MB Release", 50 * 1024 * 1024),
    ]

    matrix: List[Dict[str, Any]] = []
    for sch in schemes:
        row: Dict[str, Any] = dict(sch)
        overheads = {}
        for label, size_b in package_sizes:
            overheads[label] = round((sch["sig_bytes"] / size_b) * 100.0, 4)
        row["overhead_pct"] = overheads
        matrix.append(row)

    return {"package_sizes": [p[0] for p in package_sizes], "schemes": matrix}


def generate_figures(results: Dict[str, Any], out_dir: Path) -> List[Path]:
    """Generate 3 publication-quality figures for the project report using matplotlib."""
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.patches as mpatches
        import matplotlib.pyplot as plt
    except ImportError:
        print("[WARN] matplotlib not installed; skipping chart generation.")
        return []

    plt.rcParams["font.family"] = "serif"
    plt.rcParams["font.serif"] = ["Times New Roman", "DejaVu Serif"]
    plt.rcParams["axes.edgecolor"] = "#555555"
    plt.rcParams["axes.linewidth"] = 0.8

    out_dir.mkdir(parents=True, exist_ok=True)
    saved: List[Path] = []

    # ------------------------------------------------------------------
    # Figure 1: Lamport OTS + Merkle Tree Software Update Architecture
    # ------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(10.2, 5.2), dpi=300)
    ax.set_xlim(0, 10.6)
    ax.set_ylim(0, 5.65)
    ax.axis("off")

    def draw_box(x: float, y: float, w: float, h: float, title: str, body: str, facecolor: str, edgecolor: str) -> None:
        rect = mpatches.FancyBboxPatch(
            (x, y),
            w,
            h,
            boxstyle="round,pad=0.08,rounding_size=0.12",
            facecolor=facecolor,
            edgecolor=edgecolor,
            linewidth=1.4,
        )
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h - 0.14, title, ha="center", va="top", fontsize=9.5, fontweight="bold", color="#1a1a1a")
        ax.text(x + w / 2, y + h / 2 - 0.14, body, ha="center", va="center", fontsize=8.0, color="#222222", linespacing=1.35)

    # Top Title Banner inside diagram
    ax.text(5.3, 5.45, "Quantum-Safe Software Update Pipeline (Lamport OTS + Stateful Merkle Tree)",
            ha="center", va="center", fontsize=11.5, fontweight="bold", color="#1b365d")

    # 3 Stakeholder Columns with generous horizontal spacing for arrow labels
    draw_box(0.20, 2.45, 2.85, 2.10,
             "1. Software Company (Offline)",
             "Master Seed -> 2^h Lamport Keys\nMerkle Tree Root = 32-byte PK\n\nSign Update M with Leaf SK[i]:\n  d = SHA-256(Ver || M)\n  Sig = [SK[i][b_0], ..., SK[i][b_255]]\nIncrement monotonic counter i -> i+1",
             "#e8f0fa", "#2b5b84")

    draw_box(3.88, 2.45, 2.84, 2.10,
             "2. Update Server / CDN",
             "Hosts Signed Release Bundle:\n  - update_vX.bin (payload)\n  - update_vX.sig.json (~24.8 KB):\n      * Leaf Index i\n      * Leaf Public Key PK[i] (16 KB)\n      * Lamport Sig (8 KB)\n      * Auth Path (h x 32 B)",
             "#f4f4f4", "#666666")

    draw_box(7.55, 2.45, 2.85, 2.10,
             "3. End-User Update Client",
             "Pinned Trust Anchor:\n  32-byte Merkle Root Public Key\n\nTwo-Stage Verification:\n  (a) Check SHA-256(Sig[k]) == PK[i][b_k]\n  (b) Rebuild Root via Auth Path\nAccept iff (a) AND (b) pass",
             "#e9f5ec", "#2d6a4f")

    # Bottom Merkle Tree Illustration Box
    draw_box(0.20, 0.20, 10.20, 1.92,
             "Stateful Merkle Tree Structure (Example: Height h = 2, 4 One-Time Releases under One 32-Byte Root)",
             "", "#fcfcfc", "#888888")

    # Draw miniature Merkle tree nodes inside the bottom box
    node_style = dict(boxstyle="round,pad=0.18", facecolor="#dce8f7", edgecolor="#2b5b84", linewidth=1.0)
    root_style = dict(boxstyle="round,pad=0.20", facecolor="#d8f3dc", edgecolor="#2d6a4f", linewidth=1.3)
    leaf_used = dict(boxstyle="round,pad=0.15", facecolor="#fde2e2", edgecolor="#a4161a", linewidth=1.0)
    leaf_free = dict(boxstyle="round,pad=0.15", facecolor="#eef2f7", edgecolor="#4a5568", linewidth=1.0)

    # Coordinates for tree nodes
    ax.text(5.30, 1.50, "Root = H(0x01 || N01 || N23)  [32 B Pinned PK]", ha="center", va="center", fontsize=8.0, fontweight="bold", bbox=root_style)
    ax.text(2.90, 1.00, "N01 = H(0x01 || L0 || L1)", ha="center", va="center", fontsize=7.6, bbox=node_style)
    ax.text(7.70, 1.00, "N23 = H(0x01 || L2 || L3)", ha="center", va="center", fontsize=7.6, bbox=node_style)

    ax.text(1.45, 0.48, "L0 = H(0x00 || PK0)\n[Used: v1.0.0]", ha="center", va="center", fontsize=7.2, bbox=leaf_used)
    ax.text(4.05, 0.48, "L1 = H(0x00 || PK1)\n[Used: v1.0.1]", ha="center", va="center", fontsize=7.2, bbox=leaf_used)
    ax.text(6.55, 0.48, "L2 = H(0x00 || PK2)\n[Next: v1.0.2]", ha="center", va="center", fontsize=7.2, bbox=leaf_free)
    ax.text(9.15, 0.48, "L3 = H(0x00 || PK3)\n[Unused]", ha="center", va="center", fontsize=7.2, bbox=leaf_free)

    # Tree edges
    for (x1, y1, x2, y2) in [
        (5.30, 1.36, 2.90, 1.13), (5.30, 1.36, 7.70, 1.13),
        (2.90, 0.87, 1.45, 0.67), (2.90, 0.87, 4.05, 0.67),
        (7.70, 0.87, 6.55, 0.67), (7.70, 0.87, 9.15, 0.67),
    ]:
        ax.plot([x1, x2], [y1, y2], color="#555555", linewidth=1.0)

    # Horizontal arrows between stakeholder boxes
    arrow_kw = dict(arrowstyle="-|>,head_width=0.25,head_length=0.4", color="#333333", linewidth=1.5)
    ax.annotate("", xy=(3.78, 3.50), xytext=(3.15, 3.50), arrowprops=arrow_kw)
    ax.annotate("", xy=(7.45, 3.50), xytext=(6.82, 3.50), arrowprops=arrow_kw)
    ax.text(3.46, 3.74, "Publish\nBundle", ha="center", va="bottom", fontsize=7.6, fontweight="bold", color="#333333")
    ax.text(7.13, 3.74, "Download\n(Untrusted)", ha="center", va="bottom", fontsize=7.6, fontweight="bold", color="#333333")

    # Clean orthogonal dashed bracket above boxes for Root Key Pinning
    ax.plot([1.62, 1.62, 8.98, 8.98], [4.65, 5.02, 5.02, 4.72], linestyle="--", color="#2d6a4f", linewidth=1.3)
    ax.annotate(
        "",
        xy=(8.98, 4.64),
        xytext=(8.98, 4.82),
        arrowprops=dict(arrowstyle="-|>,head_width=0.22,head_length=0.35", color="#2d6a4f", linewidth=1.3),
    )
    ax.text(
        5.30,
        5.02,
        "  One-time distribution of 32-byte Merkle Root Public Key (embedded in installer)  ",
        ha="center",
        va="center",
        fontsize=8.0,
        color="#1b4332",
        style="italic",
        bbox=dict(boxstyle="round,pad=0.15", facecolor="white", edgecolor="#2d6a4f", linewidth=0.7),
    )

    f1 = out_dir / "fig1_lamport_merkle_architecture.png"
    fig.tight_layout(pad=0.3)
    fig.savefig(f1, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    saved.append(f1)

    # ------------------------------------------------------------------
    # Figure 2: Measured Laptop Performance & Memory vs Merkle Tree Height
    # ------------------------------------------------------------------
    merkle_rows = results["merkle_benchmarks"]
    heights = [r["height"] for r in merkle_rows]
    leaves_labels = [f"h={r['height']}\n({r['max_releases']})" for r in merkle_rows]
    kg_ms = [r["keygen_ms"] for r in merkle_rows]
    sign_ms = [r["sign_ms_mean"] for r in merkle_rows]
    ver_ms = [r["verify_ms_mean"] for r in merkle_rows]
    mem_mb = [r["keygen_peak_mb"] for r in merkle_rows]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.6, 4.0), dpi=300)

    # Panel A: Latency (log scale so KeyGen and Sign/Verify are both clearly legible)
    x = list(range(len(heights)))
    ax1.plot(x, kg_ms, marker="o", linewidth=2.0, color="#1f4e79", label="Tree KeyGen (Offline)")
    ax1.plot(x, sign_ms, marker="s", linewidth=1.8, color="#c55a11", label="Per-Update Sign (1 MiB)")
    ax1.plot(x, ver_ms, marker="^", linewidth=1.8, color="#2e7d32", label="Client Verify (1 MiB)")
    ax1.set_yscale("log")
    ax1.set_xticks(x)
    ax1.set_xticklabels(leaves_labels, fontsize=8.5)
    ax1.set_ylabel("Execution Time (ms, log scale)", fontsize=9.5, fontweight="bold")
    ax1.set_xlabel("Merkle Tree Height (Max Signed Releases)", fontsize=9.5, fontweight="bold")
    ax1.set_title("(a) Measured Laptop Execution Latency", fontsize=10.5, fontweight="bold")
    ax1.grid(True, which="both", linestyle="--", alpha=0.45)
    ax1.legend(fontsize=8.2, loc="upper left", frameon=True)

    # Panel B: Peak Memory during KeyGen
    bars = ax2.bar(x, mem_mb, color="#4a7ebb", edgecolor="#1f4e79", width=0.58)
    for bar, val in zip(bars, mem_mb):
        ax2.text(bar.get_x() + bar.get_width() / 2, val + max(mem_mb) * 0.02, f"{val:.2f}",
                 ha="center", va="bottom", fontsize=7.8, fontweight="bold")
    ax2.set_xticks(x)
    ax2.set_xticklabels(leaves_labels, fontsize=8.5)
    ax2.set_ylabel("Peak Heap Memory (MB)", fontsize=9.5, fontweight="bold")
    ax2.set_xlabel("Merkle Tree Height (Max Signed Releases)", fontsize=9.5, fontweight="bold")
    ax2.set_title("(b) Key Generation Peak Memory Usage", fontsize=10.5, fontweight="bold")
    ax2.set_ylim(0, max(mem_mb) * 1.18)
    ax2.grid(True, axis="y", linestyle="--", alpha=0.45)

    f2 = out_dir / "fig2_merkle_performance.png"
    fig.tight_layout(pad=1.0)
    fig.savefig(f2, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    saved.append(f2)

    # ------------------------------------------------------------------
    # Figure 3: Signature Size Comparison & Update Bandwidth Overhead
    # ------------------------------------------------------------------
    bw = results["bandwidth_overhead"]
    sch_list = bw["schemes"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.8, 4.1), dpi=300)

    # Panel A: Horizontal bar chart of Signature Sizes (KB)
    short_names = [
        "ECDSA P-256\n(Classical)",
        "ML-DSA-44\n(FIPS 204)",
        "SLH-DSA-128s\n(FIPS 205)",
        "Lamport OTS\n(Our Impl.)",
        "SLH-DSA-128f\n(FIPS 205)",
        "Merkle-Lamport\nh=6 (Our Impl.)",
    ]
    sig_kb = [s["sig_bytes"] / 1024.0 for s in sch_list]
    colors = ["#888888", "#5b9bd5", "#2e7d32", "#ed7d31", "#388e3c", "#1f4e79"]
    y_pos = list(range(len(short_names)))
    bars = ax1.barh(y_pos, sig_kb, color=colors, edgecolor="#333333", height=0.6)
    ax1.set_yticks(y_pos)
    ax1.set_yticklabels(short_names, fontsize=8.3)
    ax1.invert_yaxis()
    ax1.set_xlabel("Signature Size (KiB)", fontsize=9.5, fontweight="bold")
    ax1.set_title("(a) Signature Size Across Schemes", fontsize=10.5, fontweight="bold")
    ax1.set_xlim(0, max(sig_kb) * 1.25)
    for bar, kb in zip(bars, sig_kb):
        ax1.text(kb + 0.4, bar.get_y() + bar.get_height() / 2, f"{kb:.2f} KiB",
                 va="center", ha="left", fontsize=8.0, fontweight="bold")
    ax1.grid(True, axis="x", linestyle="--", alpha=0.45)

    # Panel B: Download Overhead % vs Update Package Size (log y-axis)
    pkg_labels = bw["package_sizes"]
    px = list(range(len(pkg_labels)))
    highlight = [
        ("NIST ML-DSA-44 (FIPS 204)", "#5b9bd5", "o"),
        ("NIST SLH-DSA-128s (FIPS 205)", "#2e7d32", "s"),
        ("Lamport OTS (Our Impl.)", "#ed7d31", "D"),
        ("Merkle-Lamport h=6 (Our Impl.)", "#1f4e79", "^"),
    ]
    for sch_name, col, mk in highlight:
        row = next(s for s in sch_list if s["name"] == sch_name)
        vals = [row["overhead_pct"][lbl] for lbl in pkg_labels]
        ax2.plot(px, vals, marker=mk, linewidth=1.9, color=col, label=sch_name.replace(" (Our Impl.)", ""))

    ax2.set_yscale("log")
    ax2.set_xticks(px)
    ax2.set_xticklabels(pkg_labels, fontsize=8.3)
    ax2.set_ylabel("Signature Bandwidth Overhead (%, log scale)", fontsize=9.2, fontweight="bold")
    ax2.set_xlabel("Software Update Package Size", fontsize=9.5, fontweight="bold")
    ax2.set_title("(b) Network Overhead by Update Size", fontsize=10.5, fontweight="bold")
    ax2.axhline(1.0, color="#a4161a", linestyle=":", linewidth=1.1, label="1% Overhead Threshold")
    ax2.grid(True, which="both", linestyle="--", alpha=0.45)
    ax2.legend(fontsize=7.6, loc="upper right", frameon=True)

    f3 = out_dir / "fig3_signature_size_tradeoff.png"
    fig.tight_layout(pad=1.0)
    fig.savefig(f3, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    saved.append(f3)

    return saved


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Project 3 laptop benchmarks and generate plots.")
    parser.add_argument("--iterations", type=int, default=50, help="Lamport OTS timing iterations.")
    parser.add_argument("--export-report-figs", action="store_true", help="Copy figures to ../report/figures/.")
    args = parser.parse_args()

    results_dir = PROJECT_ROOT / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 74)
    print("  PROJECT 3: LAPTOP BENCHMARKING & SCENARIO EVALUATION SUITE")
    print("=" * 74)

    env_info = {
        "python_version": platform.python_version(),
        "os": f"{platform.system()} {platform.release()}",
        "machine": platform.machine(),
        "processor": platform.processor() or "x86_64 Laptop CPU",
    }
    print(f"Environment: Python {env_info['python_version']} on {env_info['os']} ({env_info['machine']})")

    print(f"\n[1/3] Benchmarking standalone Lamport OTS (SHA-256) over {args.iterations} iterations...")
    lamport_res = benchmark_lamport_ots(iterations=args.iterations)
    print(
        f"  KeyGen: {lamport_res['keygen_ms_mean']:.3f} +/- {lamport_res['keygen_ms_stdev']:.3f} ms | "
        f"Sign (1 MiB): {lamport_res['sign_ms_mean']:.3f} ms | "
        f"Verify (1 MiB): {lamport_res['verify_ms_mean']:.3f} ms | "
        f"Peak RAM: {lamport_res['keygen_peak_kb']:.1f} KB"
    )

    print("\n[2/3] Benchmarking Stateful Merkle-Lamport MSS for heights h = 2..8...")
    merkle_res = benchmark_merkle_heights([2, 3, 4, 5, 6, 7, 8])
    print(f"  {'Height':<7} {'Releases':<9} {'Root PK':<9} {'Sig Size':<10} {'KeyGen(ms)':<11} {'Sign(ms)':<10} {'Verify(ms)':<11} {'Peak(MB)':<9}")
    print("  " + "-" * 74)
    for r in merkle_res:
        print(
            f"  h={r['height']:<5} {r['max_releases']:<9} {r['root_public_key_bytes']} B     "
            f"{r['signature_bytes']:<10} {r['keygen_ms']:<11.2f} {r['sign_ms_mean']:<10.3f} "
            f"{r['verify_ms_mean']:<11.3f} {r['keygen_peak_mb']:<9.3f}"
        )

    print("\n[3/3] Computing software update download bandwidth overhead comparison...")
    bw_res = compute_bandwidth_overhead()
    for s in bw_res["schemes"]:
        ov = s["overhead_pct"]
        print(
            f"  {s['name']:<32} | Sig={s['sig_bytes']:>6} B | "
            f"50KB: {ov['50 KB Patch']:>6.2f}% | 500KB: {ov['500 KB Hotfix']:>5.2f}% | "
            f"5MB: {ov['5 MB Update']:>5.3f}% | 50MB: {ov['50 MB Release']:>6.4f}%"
        )

    payload = {
        "environment": env_info,
        "lamport_ots": lamport_res,
        "merkle_benchmarks": merkle_res,
        "bandwidth_overhead": bw_res,
    }
    json_path = results_dir / "benchmark_results.json"
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"\nSaved JSON metrics -> {json_path}")

    figs = generate_figures(payload, results_dir)
    for fp in figs:
        print(f"Saved figure       -> {fp}")

    if args.export_report_figs and figs:
        report_fig_dir = PROJECT_ROOT.parent / "report" / "figures"
        report_fig_dir.mkdir(parents=True, exist_ok=True)
        for fp in figs:
            shutil.copy2(fp, report_fig_dir / fp.name)
        print(f"Copied figures     -> {report_fig_dir}")


if __name__ == "__main__":
    main()
