#!/usr/bin/env python3
"""Collect public V2Ray/Xray share links and validate their structure."""
from __future__ import annotations

import asyncio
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
MAX_OUTPUT_NODES = 300
MIN_OUTPUT_NODES = 3
MAX_LATENCY_MS = 1800
PROBE_TIMEOUT = 4.0
PROBE_CONCURRENCY = 250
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



def endpoint(line: str) -> tuple[str, int]:
    scheme = line.split(":", 1)[0].lower()
    if scheme == "vmess":
        obj = json.loads(b64decode_text(line[len("vmess://"):].split("#", 1)[0]))
        host, port = obj.get("add") or obj.get("address"), obj.get("port")
    elif scheme == "ss":
        payload = line[len("ss://"):].split("#", 1)[0]
        if "@" not in payload:
            decoded = b64decode_text(payload)
            credentials, authority = decoded.rsplit("@", 1)
            parsed = urlsplit("ss://" + credentials + "@" + authority)
        else:
            parsed = urlsplit("ss://" + payload)
        host, port = parsed.hostname, parsed.port
    else:
        parsed = urlsplit(line)
        host, port = parsed.hostname, parsed.port
    if not valid_host_port(host, port):
        raise ValueError("invalid endpoint")
    return host, int(port)


async def probe_tcp(line: str, semaphore: asyncio.Semaphore) -> dict:
    """TCP connect test only; it does not authenticate or relay proxy traffic."""
    try:
        host, port = endpoint(line)
        async with semaphore:
            started = asyncio.get_running_loop().time()
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=PROBE_TIMEOUT
            )
            latency = round((asyncio.get_running_loop().time() - started) * 1000, 1)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        ok = latency <= MAX_LATENCY_MS
        return {"ok": ok, "latency_ms": latency,
                "reason": "tcp_connected" if ok else "too_slow"}
    except asyncio.TimeoutError:
        return {"ok": False, "latency_ms": None, "reason": "timeout"}
    except Exception as exc:
        return {"ok": False, "latency_ms": None, "reason": type(exc).__name__}


async def test_nodes(nodes: list[str]) -> tuple[list[tuple[str, float]], Counter[str]]:
    semaphore = asyncio.Semaphore(PROBE_CONCURRENCY)
    results = await asyncio.gather(*(probe_tcp(node, semaphore) for node in nodes))
    good = []
    reasons: Counter[str] = Counter()
    for node, result in zip(nodes, results):
        reasons[result["reason"]] += 1
        if result["ok"]:
            good.append((node, float(result["latency_ms"])))
    good.sort(key=lambda item: item[1])
    return good, reasons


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
    node_sources: dict[str, str] = {}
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
                node_sources[line] = url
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
        print("[ERROR] no valid candidates; existing subscription preserved", file=sys.stderr)
        return 1

    print(f"[TEST] Xray end-to-end proxy tests for up to 900 TCP-reachable candidates")
    from xray_probe import test as xray_test
    passed_all, probe_reasons = asyncio.run(xray_test(nodes))
    if len(passed_all) < MIN_OUTPUT_NODES:
        print(f"[ERROR] only {len(passed_all)} end-to-end proxy tests passed; need at least {MIN_OUTPUT_NODES}; "
              "existing subscription preserved", file=sys.stderr)
        return 1

    passed = passed_all[:MAX_OUTPUT_NODES]
    passed_by_source = Counter(node_sources[node] for node, _ in passed_all)
    published_by_source = Counter(node_sources[node] for node, _ in passed)
    for item in source_report:
        item["proxy_https_passed"] = passed_by_source[item["source"]]
        item["published"] = published_by_source[item["source"]]
    selected = [node for node, _ in passed]
    latencies = [latency for _, latency in passed]
    output_protocols = Counter(node.split(":", 1)[0].lower() for node in selected)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_bytes(base64.b64encode(("\n".join(selected) + "\n").encode()) + b"\n")
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "validation": "xray_proxy_https_204_end_to_end",
        "sources_configured": len(urls),
        "sources_succeeded": sum(s["status"] == "ok" for s in source_report),
        "structurally_valid_candidates": len(nodes),
        "xray_proxy_https_passed_candidates": len(passed_all),
        "published_end_to_end_verified_nodes": len(selected),
        "published_fast_proxy_nodes": len(selected),
        "output_limit": MAX_OUTPUT_NODES,
        "minimum_required": MIN_OUTPUT_NODES,
        "maximum_latency_ms": None,
        "latency_ms": {
            "min": min(latencies),
            "median": sorted(latencies)[len(latencies) // 2],
            "max": max(latencies),
        },
        "rejected_lines": rejected_total,
        "proxy_probe_results": dict(probe_reasons),
        "protocols_candidates": dict(protocols),
        "protocols_output": dict(output_protocols),
        "sources": source_report,
        "note": "Each published node established an Xray proxy session and fetched the HTTPS 204 test endpoint from the GitHub runner. Results can differ on the user network; free nodes may expire or be rate-limited. At most 900 TCP-reachable candidates are tested per run."
    }
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[DONE] {len(selected)} Xray HTTPS-verified proxy nodes; "
          f"median proxy request={report['latency_ms']['median']} ms; protocols={dict(output_protocols)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
