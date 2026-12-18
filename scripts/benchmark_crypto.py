"""Micro-benchmark comparing legacy v1 Fernet vs v2 HKDF+AES-256-GCM+AAD."""

from __future__ import annotations

import os
import statistics
import sys
import time
from pathlib import Path

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dpia_as_code.security import FieldCipher, build_field_aad


def _bench_pair(label: str, size_bytes: int, iterations: int = 500) -> dict[str, float]:
    key = Fernet.generate_key().decode("ascii")
    fernet = Fernet(key.encode("ascii"))
    cipher = FieldCipher(key)
    aad = build_field_aad("assessments", "ASSESS-BENCH-001", "encrypted_report", "bench-sys")
    payload_str = ("A" * size_bytes)
    payload_bytes = payload_str.encode("utf-8")

    # Warmup
    for _ in range(25):
        t1 = fernet.encrypt(payload_bytes)
        fernet.decrypt(t1)
        t2 = cipher.encrypt_text(payload_str, aad=aad)
        cipher.decrypt_text(t2, aad=aad)

    t_v1_enc: list[float] = []
    t_v1_dec: list[float] = []
    t_v2_enc: list[float] = []
    t_v2_dec: list[float] = []

    for _ in range(iterations):
        s0 = time.perf_counter_ns()
        tok1 = fernet.encrypt(payload_bytes)
        s1 = time.perf_counter_ns()
        fernet.decrypt(tok1)
        s2 = time.perf_counter_ns()
        t_v1_enc.append((s1 - s0) / 1000.0)
        t_v1_dec.append((s2 - s1) / 1000.0)

        g0 = time.perf_counter_ns()
        tok2 = cipher.encrypt_text(payload_str, aad=aad)
        g1 = time.perf_counter_ns()
        cipher.decrypt_text(tok2, aad=aad)
        g2 = time.perf_counter_ns()
        t_v2_enc.append((g1 - g0) / 1000.0)
        t_v2_dec.append((g2 - g1) / 1000.0)

    def _p95(vals: list[float]) -> float:
        s = sorted(vals)
        return s[int(0.95 * (len(s) - 1))]

    return {
        "size_kb": size_bytes / 1024.0,
        "v1_enc_med_us": statistics.median(t_v1_enc),
        "v1_dec_med_us": statistics.median(t_v1_dec),
        "v2_enc_med_us": statistics.median(t_v2_enc),
        "v2_dec_med_us": statistics.median(t_v2_dec),
        "v2_enc_p95_us": _p95(t_v2_enc),
        "v2_dec_p95_us": _p95(t_v2_dec),
        "v1_token_len": float(len(fernet.encrypt(payload_bytes))),
        "v2_token_len": float(len(cipher.encrypt_text(payload_str, aad=aad))),
    }


def main() -> None:
    print(f"Python={sys.version.split()[0]} PID={os.getpid()}")
    print("| Payload | v1 Fernet Enc (med us) | v1 Fernet Dec (med us) | v2 AES-256-GCM+AAD Enc (med / p95 us) | v2 AES-256-GCM+AAD Dec (med / p95 us) | Token Len (v1 vs v2 bytes) |")
    print("|---:|---:|---:|---:|---:|---:|")
    for kb in (1, 10, 100):
        m = _bench_pair(f"{kb}KB", kb * 1024, iterations=400 if kb < 100 else 200)
        print(
            f"| {kb} KB | {m['v1_enc_med_us']:.1f} | {m['v1_dec_med_us']:.1f} "
            f"| {m['v2_enc_med_us']:.1f} / {m['v2_enc_p95_us']:.1f} "
            f"| {m['v2_dec_med_us']:.1f} / {m['v2_dec_p95_us']:.1f} "
            f"| {int(m['v1_token_len'])} vs {int(m['v2_token_len'])} |"
        )


if __name__ == "__main__":
    main()
