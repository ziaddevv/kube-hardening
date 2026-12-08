#!/usr/bin/env python3
"""
Phase 8 Hardware & Local Inference Capacity Assessment (Task 3 / Task 14).

Inspects live host CPU, RAM, swap, GPU VRAM, disk space, and Ollama availability
WITHOUT installing or downloading large models or destabilizing kind-security-lab.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _run(cmd: list[str]) -> str:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return res.stdout.strip() if res.returncode == 0 else ""
    except Exception:
        return ""


def collect_hardware_profile() -> dict[str, Any]:
    cpu_model = ""
    cpu_count = os.cpu_count() or 0
    for line in _run(["lscpu"]).splitlines():
        if line.startswith("Model name:"):
            cpu_model = line.split(":", 1)[1].strip()

    mem_total_mb = 0
    mem_avail_mb = 0
    swap_total_mb = 0
    swap_free_mb = 0
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            kv = {}
            for line in f:
                if ":" in line:
                    k, v = line.split(":", 1)
                    kv[k.strip()] = int(v.strip().split()[0])
            mem_total_mb = kv.get("MemTotal", 0) // 1024
            mem_avail_mb = kv.get("MemAvailable", 0) // 1024
            swap_total_mb = kv.get("SwapTotal", 0) // 1024
            swap_free_mb = kv.get("SwapFree", 0) // 1024
    except Exception:
        pass

    disk = shutil.disk_usage("/")
    disk_free_gb = round(disk.free / (1024**3), 1)
    disk_total_gb = round(disk.total / (1024**3), 1)

    gpu_info: dict[str, Any] | None = None
    smi = _run(["nvidia-smi", "--query-gpu=name,memory.total,memory.free,driver_version", "--format=csv,noheader,nounits"])
    if smi:
        parts = [p.strip() for p in smi.splitlines()[0].split(",")]
        if len(parts) >= 4:
            gpu_info = {
                "name": parts[0],
                "vram_total_mib": int(parts[1]),
                "vram_free_mib": int(parts[2]),
                "driver_version": parts[3],
            }

    ollama_path = shutil.which("ollama")
    ollama_models = _run(["ollama", "list"]).splitlines()[1:] if ollama_path else []

    recommendations = []
    vram_free = (gpu_info or {}).get("vram_free_mib", 0)
    if vram_free >= 7000 and mem_avail_mb >= 6000:
        recommendations.append("Safe to run 7B-8B Q4_K_M models (e.g., qwen2.5:7b-instruct-q4_K_M, llama3.1:8b-instruct-q4_K_M) locally alongside Kubernetes.")
    elif vram_free >= 3200:
        recommendations.append(
            f"Host GPU has {vram_free} MiB free VRAM and only {mem_avail_mb} MiB available RAM while kind-security-lab is running. "
            "7B-9B Q4 models (~4.7-6.5 GiB VRAM + KV cache) exceed available memory and risk OOM/swap thrashing."
        )
        recommendations.append(
            "Recommended local options: (a) run 3B-4B Q4_K_M (qwen2.5:3b-instruct-q4_K_M, ~3.2 GiB VRAM) only after verifying RAM headroom, "
            "or (b) point LLM_BASE_URL to an external >=8 GiB VRAM GPU server running Ollama/vLLM for 7B-8B Q4_K_M models."
        )
    else:
        recommendations.append("Insufficient GPU VRAM for local 7B+ inference; use external OpenAI-compatible GPU host.")

    return {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "cpu_model": cpu_model,
        "cpu_logical_cores": cpu_count,
        "ram_total_mib": mem_total_mb,
        "ram_available_mib": mem_avail_mb,
        "swap_total_mib": swap_total_mb,
        "swap_free_mib": swap_free_mb,
        "disk_total_gib": disk_total_gb,
        "disk_free_gib": disk_free_gb,
        "gpu": gpu_info,
        "ollama_installed": bool(ollama_path),
        "ollama_models_present": ollama_models,
        "local_inference_recommendations": recommendations,
    }


if __name__ == "__main__":
    profile = collect_hardware_profile()
    out_path = Path(__file__).resolve().parent.parent / "results" / "hardware_profile.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(profile, indent=2), encoding="utf-8")
    print(json.dumps(profile, indent=2))
