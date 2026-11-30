#!/usr/bin/env python3
"""Collect public V2Ray/Xray share links and validate their structure."""
from __future__ import annotations

import base64
import json
import re
import sys
import uuid
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

ROOT = Path(__file__).resolve().parent
SOURCES = ROOT / "sources.txt"
OUTPUT = ROOT / "output" / "v2rayn.txt"
REPORT = ROOT / "output" / "report.json"
SCHEMES = {"vless", "vmess", "trojan", "ss"}
MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_NODES = 10000
TIMEOUT = 25
USER_AGENT = "v2rayn-subscription-collector/2.0"
TRANSPORTS = {"tcp", "raw", "ws", "grpc", "http", "httpupgrade", "splithttp", "kcp", "quic"}


def b64decode_text(value: str) -> str:
    value = value.strip()
    value += "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value.encode("ascii")).decode("utf-8-sig")


def decode_payload(raw: bytes) -> str:
    text = raw.decode("utf-8-sig", errors="replace").strip()
    if re.search(r"(?im)^\s*(?:vless|vmess|trojan|ss)://", text):
        return text
    compact = re.sub(r"\s+", "", text)
    if compact and re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact):
        try:
            decoded = b64decode_text(compact)
            if re.search(r"(?im)^\s*(?:vless|vmess|trojan|ss)://", decoded):
                return decoded
        except Exception:
            pass
    return text


def valid_host_port(host: str | None, port: object) -> bool:
    try:
        return bool(host and host.strip() and 1 <= int(port) <= 65535)
    except (TypeError, ValueError):
        return False


def valid_vmess(line: str) -> bool:
    try:
        payload = line[len("vmess://"):].split("#", 1)[0]
        obj = json.loads(b64decode_text(payload))
        if not isinstance(obj, dict):
            return False
        uuid.UUID(str(obj.get("id") or obj.get("uuid") or ""))
        if not valid_host_port(obj.get("add") or obj.get("address"), obj.get("port")):
            return False
        if int(obj.get("aid", 0) or 0) < 0:
            return False
        return str(obj.get("net", "tcp")).lower() in TRANSPORTS
    except Exception:
        return False


def valid_ss(line: str) -> bool:
    try:
        payload = line[len("ss://"):].split("#", 1)[0]
        if "@" not in payload:
            decoded = b64decode_text(payload)
            credentials, endpoint = decoded.rsplit("@", 1)
            payload = credentials + "@" + endpoint
        parsed = urlsplit("ss://" + payload)
        if not valid_host_port(parsed.hostname, parsed.port):
            return False
        userinfo = parsed.netloc.rsplit("@", 1)[0]
        decoded = b64decode_text(userinfo) if ":" not in userinfo else unquote(userinfo)
        method, password = decoded.split(":", 1)
        return bool(method.strip() and password)
    except Exception:
        return False


def valid_uri(line: str) -> bool:
    line = line.strip().lstrip("\ufeff")
    if not line or any(ch.isspace() or ord(ch) < 32 for ch in line):
        return False
    scheme = line.split(":", 1)[0].lower() if ":" in line else ""
    if scheme not in SCHEMES or not line.lower().startswith(scheme + "://"):
        return False
    if scheme == "vmess":
        return valid_vmess(line)
    if scheme == "ss":
        return valid_ss(line)
    try:
        parsed = urlsplit(line)
        if not valid_host_port(parsed.hostname, parsed.port):
            return False
        if scheme == "vless":
            uuid.UUID(unquote(parsed.username or ""))
            params = parse_qs(parsed.query, keep_blank_values=True)
            security = (params.get("security") or ["none"])[0].lower()
            transport = (params.get("type") or ["tcp"])[0].lower()
            if security not in {"none", "tls", "reality"} or transport not in TRANSPORTS:
                return False
            if security == "reality" and not (params.get("pbk") or params.get("publicKey")):
                return False
            if transport == "ws" and not (params.get("path") or params.get("host")):
                return False
            if transport == "grpc" and not (params.get("serviceName") or params.get("authority")):
                return False
            return True
        return bool(unquote(parsed.username or ""))
    except Exception:
        return False


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        if response.status != 200:
            raise RuntimeError(f"HTTP {response.status}")
        data = response.read(MAX_SOURCE_BYTES + 1)
    if len(data) > MAX_SOURCE_BYTES:
        raise RuntimeError("source exceeds 8 MiB limit")
    return data


def main() -> int:
    urls = [s.strip() for s in SOURCES.read_text(encoding="utf-8").splitlines()
            if s.strip() and not s.lstrip().startswith("#")]
    seen: set[str] = set()
    nodes: list[str] = []
    source_report = []
    protocols: Counter[str] = Counter()
    rejected_total = 0

    # Read all sources even after reaching the output cap so every source is reported.
    for url in urls:
        new_count = rejected = 0
        per_protocol: Counter[str] = Counter()
        try:
            payload = decode_payload(fetch(url))
            for raw_line in payload.splitlines():
                line = raw_line.strip().lstrip("\ufeff")
                if not line:
                    continue
                if not valid_uri(line):
                    rejected += 1
                    continue
                if line in seen or len(nodes) >= MAX_TOTAL_NODES:
                    continue
                seen.add(line)
                nodes.append(line)
                scheme = line.split(":", 1)[0].lower()
                protocols[scheme] += 1
                per_protocol[scheme] += 1
                new_count += 1
            print(f"[OK] {url}: {new_count} new structurally valid nodes; {rejected} rejected")
            source_report.append({"source": url, "status": "ok", "new_nodes": new_count,
                                  "rejected_lines": rejected, "protocols": dict(per_protocol)})
        except Exception as exc:
            print(f"[WARN] {url}: {type(exc).__name__}: {exc}", file=sys.stderr)
            source_report.append({"source": url, "status": "error",
                                  "error": f"{type(exc).__name__}: {exc}"})
        rejected_total += rejected

    if not nodes:
        print("[ERROR] no valid nodes; existing subscription preserved", file=sys.stderr)
        return 1

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_bytes(base64.b64encode(("\n".join(nodes) + "\n").encode()) + b"\n")
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "validation": "structural_only_not_a_live_connectivity_test",
        "sources_configured": len(urls),
        "sources_succeeded": sum(s["status"] == "ok" for s in source_report),
        "unique_nodes": len(nodes),
        "rejected_lines": rejected_total,
        "protocols": dict(protocols),
        "sources": source_report,
        "note": "A structurally valid URI does not prove the proxy is online or reachable from the user's network."
    }
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[DONE] {len(nodes)} unique nodes; {rejected_total} malformed lines rejected")
    print(f"[DONE] protocols={dict(protocols)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
