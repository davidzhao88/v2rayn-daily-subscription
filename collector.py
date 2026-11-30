#!/usr/bin/env python3
"""Collect public V2Ray/Xray URI subscriptions and publish a Base64 subscription."""
from __future__ import annotations
import base64
import os
import re
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
SOURCES = ROOT / "sources.txt"
OUTPUT = ROOT / "output" / "v2rayn.txt"
ALLOWED = ("vless://", "vmess://", "trojan://", "ss://")
MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_NODES = 5000
TIMEOUT = 20
USER_AGENT = "public-subscription-aggregator/1.0"

def decode_payload(raw: bytes) -> str:
    text = raw.decode("utf-8-sig", errors="ignore").strip()
    # If it already contains URI schemes, treat it as plain text.
    if re.search(r"(?im)^\s*(?:vless|vmess|trojan|ss)://", text):
        return text
    # Common subscription format: Base64 of newline-separated URIs.
    compact = re.sub(r"\s+", "", text)
    if compact and re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact):
        compact += "=" * ((4 - len(compact) % 4) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = decoder(compact).decode("utf-8-sig", errors="ignore")
                if re.search(r"(?im)^\s*(?:vless|vmess|trojan|ss)://", decoded):
                    return decoded
            except Exception:
                pass
    return text

def valid_uri(line: str) -> bool:
    line = line.strip()
    low = line.lower()
    if not low.startswith(ALLOWED):
        return False
    # Reject whitespace/control chars and obviously truncated values.
    if any(ch.isspace() or ord(ch) < 32 for ch in line):
        return False
    try:
        p = urlsplit(line)
        if p.scheme.lower() == "vmess":
            return len(p.netloc) > 5
        return bool(p.hostname and p.port and 1 <= p.port <= 65535)
    except Exception:
        return False

def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
        if response.status != 200:
            raise RuntimeError(f"HTTP {response.status}")
        data = response.read(MAX_SOURCE_BYTES + 1)
    if len(data) > MAX_SOURCE_BYTES:
        raise RuntimeError("source exceeds 8 MiB limit")
    return data

def main() -> int:
    urls = [
        line.strip() for line in SOURCES.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    seen = set()
    nodes = []
    successes = 0
    for url in urls:
        try:
            payload = decode_payload(fetch(url))
            found = 0
            for line in payload.splitlines():
                line = line.strip().lstrip("\ufeff")
                if valid_uri(line) and line not in seen:
                    seen.add(line)
                    nodes.append(line)
                    found += 1
                    if len(nodes) >= MAX_TOTAL_NODES:
                        break
            successes += 1
            print(f"[OK] {url}: {found} new nodes")
        except Exception as exc:
            print(f"[WARN] {url}: {type(exc).__name__}: {exc}", file=sys.stderr)
        if len(nodes) >= MAX_TOTAL_NODES:
            print(f"[INFO] reached cap of {MAX_TOTAL_NODES} nodes")
            break

    if not nodes:
        # Preserve the last known-good subscription rather than overwriting it empty.
        if OUTPUT.exists() and OUTPUT.stat().st_size:
            print("[ERROR] no valid nodes; kept previous output", file=sys.stderr)
        else:
            print("[ERROR] no valid nodes collected", file=sys.stderr)
        return 1

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    encoded = base64.b64encode(("\n".join(nodes) + "\n").encode("utf-8"))
    OUTPUT.write_bytes(encoded + b"\n")
    print(f"[DONE] {len(nodes)} unique nodes from {successes}/{len(urls)} sources")
    print(f"[DONE] wrote {OUTPUT.relative_to(ROOT)} ({OUTPUT.stat().st_size} bytes)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
