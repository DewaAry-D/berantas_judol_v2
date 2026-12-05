"""Windows-compatible OSINT command runners (curl.exe, dig/dnspython, whois/RDAP)."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from typing import Any

import dns.exception
import dns.resolver
import httpx
import whois as python_whois

from src.config import get_settings
from src.utils.time_utils import now_utc_iso


def _run_subprocess_sync(cmd: list[str], timeout: float = 15.0) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


async def run_curl_head(url: str) -> dict[str, Any]:
    """Run native curl.exe -sSIL and record exact command, timestamp, and raw output."""
    settings = get_settings()
    curl_bin = settings.CURL_BIN or "curl.exe"
    cmd = [curl_bin, "-sSIL", "--max-time", "10", url]
    cmd_str = " ".join(cmd)
    ts = now_utc_iso()

    if not shutil.which(curl_bin):
        return {
            "method": "curl_unavailable",
            "command": cmd_str,
            "timestamp_utc": ts,
            "exit_code": -1,
            "raw_output": "",
            "error": f"{curl_bin} tidak ditemukan di PATH",
        }

    try:
        rc, stdout, stderr = await asyncio.to_thread(_run_subprocess_sync, cmd, 15.0)
        return {
            "method": curl_bin,
            "command": cmd_str,
            "timestamp_utc": ts,
            "exit_code": rc,
            "raw_output": (stdout or stderr)[:6000],
            "error": stderr.strip() if rc != 0 else None,
        }
    except Exception as exc:
        return {
            "method": curl_bin,
            "command": cmd_str,
            "timestamp_utc": ts,
            "exit_code": -1,
            "raw_output": "",
            "error": str(exc),
        }


def _dnspython_lookup_sync(domain: str, resolvers: list[str]) -> dict[str, Any]:
    res = dns.resolver.Resolver(configure=False)
    res.nameservers = resolvers or ["1.1.1.1", "8.8.8.8"]
    res.timeout = 5.0
    res.lifetime = 8.0

    a_records: list[str] = []
    ns_records: list[str] = []
    nxdomain = False
    errors: list[str] = []

    for rtype, target_list in (("A", a_records), ("NS", ns_records)):
        try:
            answers = res.resolve(domain, rtype)
            for rdata in answers:
                target_list.append(str(rdata).rstrip(".").lower())
        except dns.resolver.NXDOMAIN:
            nxdomain = True
        except dns.exception.DNSException as exc:
            errors.append(f"{rtype}:{exc}")

    return {
        "a_records": sorted(set(a_records)),
        "ns_records": sorted(set(ns_records)),
        "nxdomain": nxdomain,
        "errors": errors,
    }


async def run_dns_lookup(domain: str) -> dict[str, Any]:
    """Lookup A and NS records via `dig` CLI if available, else dnspython public resolvers."""
    settings = get_settings()
    ts = now_utc_iso()
    dig_bin = shutil.which(settings.DIG_BIN)

    if dig_bin:
        cmd_a = [settings.DIG_BIN, "+short", "A", domain]
        cmd_ns = [settings.DIG_BIN, "+short", "NS", domain]
        rc_a, out_a, _ = await asyncio.to_thread(_run_subprocess_sync, cmd_a, 10.0)
        rc_ns, out_ns, _ = await asyncio.to_thread(_run_subprocess_sync, cmd_ns, 10.0)
        a_recs = [ln.strip().lower() for ln in out_a.splitlines() if ln.strip()]
        ns_recs = [ln.strip().rstrip(".").lower() for ln in out_ns.splitlines() if ln.strip()]
        return {
            "method": settings.DIG_BIN,
            "command": f"{' '.join(cmd_a)} && {' '.join(cmd_ns)}",
            "timestamp_utc": ts,
            "a_records": sorted(set(a_recs)),
            "ns_records": sorted(set(ns_recs)),
            "nxdomain": rc_a == 0 and not a_recs and not ns_recs,
            "raw_output": f"A:\n{out_a}\nNS:\n{out_ns}".strip(),
        }

    resolvers = settings.dns_resolver_list
    data = await asyncio.to_thread(_dnspython_lookup_sync, domain, resolvers)
    raw_lines = [f"Resolvers: {','.join(resolvers)}"]
    raw_lines.append("A: " + (", ".join(data["a_records"]) or "<none>"))
    raw_lines.append("NS: " + (", ".join(data["ns_records"]) or "<none>"))
    if data["nxdomain"]:
        raw_lines.append("STATUS: NXDOMAIN")
    return {
        "method": f"dnspython@{','.join(resolvers)}",
        "command": f"python -m dns.resolver {domain} A NS @{resolvers[0]}",
        "timestamp_utc": ts,
        "a_records": data["a_records"],
        "ns_records": data["ns_records"],
        "nxdomain": data["nxdomain"],
        "raw_output": "\n".join(raw_lines),
        "errors": data["errors"],
    }


async def run_whois_lookup(domain: str) -> dict[str, Any]:
    """Lookup WHOIS via native CLI if available, else RDAP HTTPS with python-whois fallback."""
    settings = get_settings()
    ts = now_utc_iso()
    whois_bin = shutil.which(settings.WHOIS_BIN)

    if whois_bin:
        cmd = [settings.WHOIS_BIN, domain]
        rc, stdout, stderr = await asyncio.to_thread(_run_subprocess_sync, cmd, 15.0)
        return {
            "method": settings.WHOIS_BIN,
            "command": " ".join(cmd),
            "timestamp_utc": ts,
            "exit_code": rc,
            "raw_output": (stdout or stderr)[:5000],
        }

    # Fallback 1: RDAP HTTPS (standard & structured)
    rdap_url = f"https://rdap.org/domain/{domain}"
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            resp = await client.get(rdap_url)
            if resp.status_code == 200:
                payload = resp.json()
                compact = {
                    "ldhName": payload.get("ldhName"),
                    "status": payload.get("status", []),
                    "events": payload.get("events", [])[:4],
                    "nameservers": [ns.get("ldhName") for ns in payload.get("nameservers", [])],
                    "entities": [
                        {
                            "roles": ent.get("roles", []),
                            "handle": ent.get("handle"),
                        }
                        for ent in payload.get("entities", [])[:4]
                    ],
                }
                return {
                    "method": "rdap_https",
                    "command": f"curl.exe -sSL {rdap_url}",
                    "timestamp_utc": ts,
                    "exit_code": 0,
                    "raw_output": json.dumps(compact, ensure_ascii=False, indent=2)[:4000],
                }
    except Exception:
        pass

    # Fallback 2: python-whois
    try:
        w = await asyncio.to_thread(python_whois.whois, domain)
        summary = {
            "domain_name": str(w.domain_name),
            "registrar": str(w.registrar),
            "creation_date": str(w.creation_date),
            "expiration_date": str(w.expiration_date),
            "name_servers": list(w.name_servers) if w.name_servers else [],
        }
        return {
            "method": "python-whois",
            "command": f"python-whois({domain})",
            "timestamp_utc": ts,
            "exit_code": 0,
            "raw_output": json.dumps(summary, ensure_ascii=False, indent=2)[:4000],
        }
    except Exception as exc:
        return {
            "method": "whois_failed",
            "command": rdap_url,
            "timestamp_utc": ts,
            "exit_code": -1,
            "raw_output": "",
            "error": str(exc),
        }
