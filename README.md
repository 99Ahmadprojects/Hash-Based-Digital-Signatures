# Hash-Based Digital Signatures (Part B Source Code)

**Course:** Information Security — Semester Project (Complex Computing Problem)  
**Institution:** Riphah International University, Islamabad
**Implementation:** Lamport One-Time Signature (OTS) with SHA-256 + Stateful Merkle Tree Extension + Quantum-Safe Software Update Simulator

---

## 1. Project Overview

This repository contains our from-scratch Python implementation of **Lamport One-Time Signatures (OTS)** using SHA-256 (`hashlib`), extended with a **Stateful Merkle Signature Scheme (MSS)** and a local **Software Update Delivery Simulator** modeling the three real-world stakeholders (Software Company Signing Authority, Update Server/CDN, and End-User Client) entirely on a standard laptop.

> **Important:** The core cryptographic algorithms (`lamport.py`, `merkle_tree.py`, `key_reuse_attack.py`, `update_simulator.py`), test vectors, and live demo rely **only on Python's built-in standard library** (`hashlib`, `secrets`, `hmac`, `struct`, `json`, `pathlib`, `time`, `tracemalloc`). Only SHA-256 is taken from `hashlib`, as explicitly permitted by the project guidelines.

---

## 2. Directory Structure

```text
part_b_code/
├── src/
│   ├── __init__.py
│   ├── lamport.py             # Core Lamport OTS (KeyGen, Sign, Verify, reuse guard, traces)
│   ├── merkle_tree.py         # Optional Extension: Stateful Merkle Tree (2^h updates, 32 B root PK)
│   ├── key_reuse_attack.py    # 256-bit reuse leakage analyzer + live 16-bit forgery proof
│   └── update_simulator.py    # Software Company, Update Server/CDN, and End-User Client simulator
├── tests/
│   └── test_vectors.py        # NIST FIPS 180-4 SHA-256 + Deterministic Lamport & Merkle test vectors
├── demo.py                    # Main classroom demonstration runner (all scenarios)
├── benchmarks.py              # Laptop latency, peak RAM, bandwidth overhead & figure generator
├── requirements.txt           # Optional packages (matplotlib for plots, pytest for test runner)
└── README.md                  # This file
```

---

## 3. Prerequisites

- **Python 3.9 or higher** (tested on Python 3.13 on Windows 11).
- No external packages are required to run `demo.py` or `tests/test_vectors.py`.
- *(Optional)* To regenerate the PNG benchmark charts in `benchmarks.py`, install `matplotlib`:
  ```bash
  pip install -r requirements.txt
  ```

---

## 4. How to Run

Open a terminal inside the extracted `part_b_code/` folder and run:

### A. Run the Complete Class Demonstration (Recommended)
```bash
python demo.py
```
This runs all 5 sections in sequence:
1. **Lamport OTS Sign & Verify** (inputs, SHA-256 digest bits, intermediate bit-to-secret mappings, output sizes) + **1-character tampering failure**.
2. **Why a One-Time Key Must Never Be Reused** (state guard error, 256-bit exposure progression across 2–8 signatures, and a live forgery attack on a 16-bit reduced instance).
3. **Optional Extension: Stateful Merkle Tree (`h = 3`, 8 updates)** under a single 32-byte Master Public Key with full authentication-path reconstruction.
4. **Real-World Software Update Scenario Simulation** (genuine patches accepted; 1-bit MITM modification and fake update substitution rejected).
5. **Known-Value Test Vector Verification Summary**.

You can also run any single section individually:
```bash
python demo.py --section lamport
python demo.py --section reuse
python demo.py --section merkle
python demo.py --section scenario
python demo.py --section vectors
```

### B. Run Known-Value Test Vectors & Automated Verification
Standalone (no external libraries):
```bash
python tests/test_vectors.py
```
Or via `pytest`:
```bash
pytest tests/test_vectors.py -v
```

### C. Run Laptop Benchmarks & Bandwidth Evaluation
```bash
python benchmarks.py
```
Outputs measured laptop execution times, peak memory usage, and bandwidth overhead to `results/benchmark_results.json` and generates 3 charts (`fig1_lamport_merkle_architecture.png`, `fig2_merkle_performance.png`, `fig3_signature_size_tradeoff.png`) inside `results/`.

---

## 5. Key Measurements Summary

| Component | Public Key Size | Signature Size | Key Design Highlight |
| :--- | :---: | :---: | :--- |
| Lamport OTS (SHA-256) | 16,384 B (16 KiB) | 8,192 B (8 KiB) | Quantum-safe one-time signature; strict reuse guard |
| Merkle-Lamport MSS (`h = 6`, 64 updates) | **32 B** (Root hash) | 24,776 B (~24.2 KiB) | 512x smaller client-pinned PK; signs 64 updates safely |

---

## 6. Ethical & Safety Compliance

- All simulated software update packages and "fake updates" are deterministic, completely benign synthetic byte files generated locally in temporary directories.
- No real malware, personal data, external servers, or extra hardware is used.
