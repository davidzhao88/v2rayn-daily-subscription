#!/usr/bin/env python3
"""Test the current subscription from this Windows PC using local Xray + HTTPS."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import platform
import shutil
import sys
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SUB_URL = "https://raw.githubusercontent.com/davidzhao88/v2rayn-daily-subscription/main/output/v2rayn.txt"
XRAY_VERSION = "v26.11.9"
XRAY_DIR = ROOT / "tools" / "xray"
XRAY_EXE = XRAY_DIR / "xray.exe"
REPORT = ROOT / "local_test_report.json"
VERIFIED = ROOT / "local_verified.txt"


def download_xray() -> None:
    if XRAY_EXE.exists():
        return
    if platform.system() != "Windows" or platform.machine().lower() not in ("amd64", "x86_64"):
        raise RuntimeError("This helper currently supports 64-bit Windows only.")
    XRAY_DIR.mkdir(parents=True, exist_ok=True)
    url = f"https://github.com/XTLS/Xray-core/releases/download/{XRAY_VERSION}/Xray-windows-64.zip"
    archive = XRAY_DIR / "xray.zip"
    print(f"[DOWNLOAD] Xray-core {XRAY_VERSION}")
    req = urllib.request.Request(url, headers={"User-Agent": "local-subscription-check/1.0"})
    with urllib.request.urlopen(req, timeout=60) as response, archive.open("wb") as out:
        shutil.copyfileobj(response, out)
    with zipfile.ZipFile(archive) as zf:
        member = next((n for n in zf.namelist() if n.lower().endswith("/xray.exe") or n.lower() == "xray.exe"), None)
        if not member:
            raise RuntimeError("xray.exe was not found in the downloaded archive.")
        XRAY_EXE.write_bytes(zf.read(member))
    archive.unlink(missing_ok=True)


def read_nodes() -> list[str]:
    req = urllib.request.Request(SUB_URL, headers={"User-Agent": "local-subscription-check/1.0"})
    with urllib.request.urlopen(req, timeout=45) as response:
        raw = response.read(8 * 1024 * 1024)
    text = raw.decode("utf-8-sig", errors="replace").strip()
    if "://" not in text:
        compact = "".join(text.split())
        text = base64.urlsafe_b64decode(compact + "=" * ((-len(compact)) % 4)).decode("utf-8-sig", errors="replace")
    nodes = list(dict.fromkeys(line.strip() for line in text.splitlines()
                               if line.strip().lower().startswith(("vmess://", "vless://", "trojan://", "ss://"))))
    if not nodes:
        raise RuntimeError("No supported node links were found in the subscription.")
    return nodes


async def main() -> int:
    try:
        download_xray()
        nodes = read_nodes()
    except Exception as exc:
        print(f"[ERROR] {type(exc).__name__}: {exc}")
        return 2

    os.environ["XRAY_BIN"] = str(XRAY_EXE)
    # Import after setting XRAY_BIN so the shared probe uses the downloaded Windows binary.
    import xray_probe

    print(f"[INFO] Windows local test; nodes={len(nodes)}; Xray={XRAY_EXE}")
    print("[TEST] Each candidate is tested through a local SOCKS5 proxy against HTTPS HTTP 204.")
    passed, reasons = await xray_probe.test(nodes)

    passed_nodes = [node for node, _ in passed]
    VERIFIED.write_text("\n".join(passed_nodes) + ("\n" if passed_nodes else ""), encoding="utf-8")
    report = {
        "tested_at": datetime.now(timezone.utc).isoformat(),
        "machine": platform.platform(),
        "validation": "local_xray_proxy_https_204",
        "subscription_url": SUB_URL,
        "candidate_count": len(nodes),
        "passed_count": len(passed),
        "failed_count": len(nodes) - len(passed),
        "passed_latency_ms": {
            "min": min((lat for _, lat in passed), default=None),
            "median": sorted(lat for _, lat in passed)[len(passed)//2] if passed else None,
            "max": max((lat for _, lat in passed), default=None),
        },
        "results": dict(reasons),
        "verified_nodes_file": str(VERIFIED),
        "note": "Tests were run from this Windows PC and its current network. A pass confirms access to the configured HTTPS 204 endpoint at test time; it does not guarantee all websites or future availability."
    }
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\n========== LOCAL TEST SUMMARY ==========")
    print(f"Total candidates : {len(nodes)}")
    print(f"HTTPS passed     : {len(passed)}")
    print(f"Failed           : {len(nodes)-len(passed)}")
    print(f"Failure reasons  : {dict(reasons)}")
    print(f"Report           : {REPORT}")
    print(f"Verified nodes   : {VERIFIED}")
    print("========================================")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
