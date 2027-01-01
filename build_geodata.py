#!/usr/bin/env python3
"""Compile public domain/IP rulesets into V2Ray-compatible geosite.dat and geoip.dat.

Zero third-party dependencies (Python 3.11+ standard library only).
Produces deterministic protobuf binaries plus .sha256sum files suitable for
honk (assets.geodata), dae, v2ray/xray, and mihomo.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request


# V2Ray routercommon.Domain.Type enum values
DOMAIN_PLAIN = 0   # keyword / substring match
DOMAIN_REGEX = 1   # regular expression match
DOMAIN_ROOT = 2    # domain suffix match (example.com and *.example.com)
DOMAIN_FULL = 3    # exact full domain match

DEFAULT_TIMEOUT = 30
DEFAULT_RETRIES = 3
DEFAULT_WORKERS = 8
USER_AGENT = "privateGeodata-builder/1.0"

FORBIDDEN_SNIPPETS = (
    "token=",
    "ctcxianyu.com",
    "525536.xyz",
    "1721256.xyz",
    "kucoku.com",
    "192.168.92.",
)


# ================================ Protobuf Wire Codec ================================
# Exact wire encoding for v2fly/v2ray-core router/routercommon/common.proto:
#   GeoSiteList { repeated GeoSite entry = 1; }
#   GeoSite     { string country_code = 1; repeated Domain domain = 2; }
#   Domain      { Type type = 1; string value = 2; }
#   GeoIPList   { repeated GeoIP entry = 1; }
#   GeoIP       { string country_code = 1; repeated CIDR cidr = 2; }
#   CIDR        { bytes ip = 1; uint32 prefix = 2; }

def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError(f"Varint must be non-negative: {value}")
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def decode_varint(buf: memoryview, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while offset < len(buf):
        byte = buf[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, offset
        shift += 7
        if shift > 63:
            raise ValueError("Varint overflow")
    raise ValueError("Truncated varint")


def _encode_field_varint(field_num: int, value: int) -> bytes:
    if value == 0:
        return b""
    return encode_varint((field_num << 3) | 0) + encode_varint(value)


def _encode_field_bytes(field_num: int, payload: bytes) -> bytes:
    if not payload:
        return b""
    return encode_varint((field_num << 3) | 2) + encode_varint(len(payload)) + payload


def _iter_fields(buf: memoryview):
    offset = 0
    length = len(buf)
    while offset < length:
        tag, offset = decode_varint(buf, offset)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:
            val, offset = decode_varint(buf, offset)
            yield field_num, wire_type, val
        elif wire_type == 2:
            size, offset = decode_varint(buf, offset)
            end = offset + size
            if end > length:
                raise ValueError("Truncated length-delimited field")
            yield field_num, wire_type, buf[offset:end]
            offset = end
        else:
            raise ValueError(f"Unsupported protobuf wire type: {wire_type}")


def encode_geosite_list(entries: list[tuple[str, list[tuple[int, str]]]]) -> bytes:
    parts = bytearray()
    for code, domains in sorted(entries, key=lambda item: item[0].upper()):
        site = bytearray()
        site.extend(_encode_field_bytes(1, code.upper().encode("utf-8")))
        for dtype, value in domains:
            # Always encode field 1 (Domain.type) explicitly, including Plain=0, for proto2/honk compatibility.
            type_field = encode_varint((1 << 3) | 0) + encode_varint(dtype)
            dom = type_field + _encode_field_bytes(2, value.encode("utf-8"))
            site.extend(_encode_field_bytes(2, dom))
        parts.extend(_encode_field_bytes(1, bytes(site)))
    return bytes(parts)


def decode_geosite_list(data: bytes) -> dict[str, list[tuple[int, str]]]:
    result: dict[str, list[tuple[int, str]]] = {}
    for field_num, wire_type, raw_site in _iter_fields(memoryview(data)):
        if field_num != 1 or wire_type != 2:
            continue
        code = ""
        domains: list[tuple[int, str]] = []
        for sf, sw, sval in _iter_fields(raw_site):
            if sf == 1 and sw == 2:
                code = bytes(sval).decode("utf-8")
            elif sf == 2 and sw == 2:
                dtype = DOMAIN_PLAIN
                dval = ""
                for df, dw, dv in _iter_fields(sval):
                    if df == 1 and dw == 0:
                        dtype = dv
                    elif df == 2 and dw == 2:
                        dval = bytes(dv).decode("utf-8")
                domains.append((dtype, dval))
        result[code] = domains
    return result


def encode_geoip_list(
    entries: list[tuple[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]]],
) -> bytes:
    parts = bytearray()
    for code, networks in sorted(entries, key=lambda item: item[0].upper()):
        geoip = bytearray()
        geoip.extend(_encode_field_bytes(1, code.upper().encode("utf-8")))
        for net in networks:
            cidr = _encode_field_bytes(1, net.network_address.packed) + _encode_field_varint(2, net.prefixlen)
            geoip.extend(_encode_field_bytes(2, cidr))
        parts.extend(_encode_field_bytes(1, bytes(geoip)))
    return bytes(parts)


def decode_geoip_list(data: bytes) -> dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    result: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}
    for field_num, wire_type, raw_geoip in _iter_fields(memoryview(data)):
        if field_num != 1 or wire_type != 2:
            continue
        code = ""
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for gf, gw, gval in _iter_fields(raw_geoip):
            if gf == 1 and gw == 2:
                code = bytes(gval).decode("utf-8")
            elif gf == 2 and gw == 2:
                ip_bytes = b""
                prefix = 0
                for cf, cw, cv in _iter_fields(gval):
                    if cf == 1 and cw == 2:
                        ip_bytes = bytes(cv)
                    elif cf == 2 and cw == 0:
                        prefix = cv
                addr = ipaddress.ip_address(ip_bytes)
                networks.append(ipaddress.ip_network((addr, prefix), strict=False))
        result[code] = networks
    return result


# ================================ Rule Parsers ================================

def _wildcard_to_regex(pattern: str) -> str:
    return "^" + r"[^.]+".join(re.escape(seg) for seg in pattern.split("*")) + "$"


def parse_domain_token(raw: str) -> tuple[int, str] | None:
    token = raw.strip().strip("'\"").strip().lower()
    if not token or token.startswith("#"):
        return None
    if token.startswith("+."):
        suffix = token[2:]
        if not suffix:
            return None
        if "*" in suffix:
            return DOMAIN_REGEX, _wildcard_to_regex(suffix)
        return DOMAIN_ROOT, suffix
    if token.startswith("."):
        suffix = token[1:]
        if not suffix:
            return None
        return DOMAIN_REGEX, r"^.+\." + re.escape(suffix) + "$"
    if "*" in token:
        return DOMAIN_REGEX, _wildcard_to_regex(token)
    return DOMAIN_FULL, token


def parse_domain_text(text: str) -> list[tuple[int, str]]:
    seen: set[tuple[int, str]] = set()
    for line in text.splitlines():
        clean = line.split("#", 1)[0].strip()
        if not clean:
            continue
        parsed = parse_domain_token(clean)
        if parsed is not None:
            seen.add(parsed)
    return sorted(seen)


def parse_domain_yaml(text: str) -> list[tuple[int, str]]:
    seen: set[tuple[int, str]] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped == "payload:":
            continue
        if stripped.startswith("-"):
            item = stripped[1:].strip()
            parsed = parse_domain_token(item)
            if parsed is not None:
                seen.add(parsed)
    return sorted(seen)


def parse_classical_rules(lines: list[str]) -> list[tuple[int, str]]:
    seen: set[tuple[int, str]] = set()
    for raw in lines:
        clean = raw.strip()
        if not clean or clean.startswith("#"):
            continue
        parts = [p.strip() for p in clean.split(",", 2)]
        if len(parts) < 2:
            raise ValueError(f"Invalid classical rule line: {raw!r}")
        kind, value = parts[0].upper(), parts[1]
        if kind == "DOMAIN":
            seen.add((DOMAIN_FULL, value.lower()))
        elif kind == "DOMAIN-SUFFIX":
            seen.add((DOMAIN_ROOT, value.lower()))
        elif kind == "DOMAIN-KEYWORD":
            seen.add((DOMAIN_PLAIN, value.lower()))
        elif kind == "DOMAIN-REGEX":
            re.compile(value)
            seen.add((DOMAIN_REGEX, value))
        else:
            raise ValueError(f"Unsupported classical rule type for geosite: {raw!r}")
    return sorted(seen)


def parse_ipcidr_text(text: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for line in text.splitlines():
        clean = line.split("#", 1)[0].strip().strip("'\"")
        if not clean:
            continue
        net = ipaddress.ip_network(clean, strict=False)
        if isinstance(net, ipaddress.IPv4Network):
            v4.append(net)
        else:
            v6.append(net)
    return [*ipaddress.collapse_addresses(v4), *ipaddress.collapse_addresses(v6)]


# ================================ Manifest & Build Pipeline ================================

def validate_manifest(manifest: dict) -> None:
    if manifest.get("schema_version") != 1:
        raise ValueError(f"Unsupported schema_version: {manifest.get('schema_version')!r}")
    serialized = json.dumps(manifest, ensure_ascii=False).lower()
    for snippet in FORBIDDEN_SNIPPETS:
        if snippet in serialized:
            raise ValueError(f"Privacy guard triggered: forbidden pattern {snippet!r}")
    for section, allowed_behaviors in (("geosite", {"domain", "classical"}), ("geoip", {"ipcidr"})):
        entries = manifest.get(section)
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"Manifest section {section!r} must be a non-empty list")
        seen_tags: set[str] = set()
        for entry in entries:
            tag = str(entry.get("tag", "")).strip()
            if not tag:
                raise ValueError(f"Missing tag in {section}")
            upper = tag.upper()
            if upper in seen_tags:
                raise ValueError(f"Duplicate tag {tag!r} in {section}")
            seen_tags.add(upper)
            if entry.get("behavior") not in allowed_behaviors:
                raise ValueError(f"{section}.{tag}: invalid behavior {entry.get('behavior')!r}")
            kind = entry.get("type")
            if kind == "http":
                url = entry.get("url", "")
                if not isinstance(url, str) or not url.startswith("https://"):
                    raise ValueError(f"{section}.{tag}: http source requires HTTPS URL")
                if entry.get("format") not in ("text", "yaml"):
                    raise ValueError(f"{section}.{tag}: invalid format {entry.get('format')!r}")
            elif kind == "inline":
                payload = entry.get("payload")
                if not isinstance(payload, list) or not payload:
                    raise ValueError(f"{section}.{tag}: inline payload must be non-empty")
            else:
                raise ValueError(f"{section}.{tag}: invalid type {kind!r}")


def fetch_url_text(url: str, *, timeout: int = DEFAULT_TIMEOUT, retries: int = DEFAULT_RETRIES) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    last_exc: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8-sig")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt < retries:
                time.sleep(min(2 * attempt, 6))
    raise RuntimeError(f"Failed to fetch {url} after {retries} attempts: {last_exc}") from last_exc


def _resolve_geosite_entry(entry: dict, fetcher) -> tuple[str, list[tuple[int, str]]]:
    tag = entry["tag"].upper()
    kind = entry["type"]
    behavior = entry["behavior"]
    if kind == "inline":
        if behavior == "domain":
            domains = parse_domain_text("\n".join(entry["payload"]))
        else:
            domains = parse_classical_rules(entry["payload"])
    else:
        raw = fetcher(entry["url"])
        if entry["format"] == "yaml":
            domains = parse_domain_yaml(raw)
        else:
            domains = parse_domain_text(raw)
    if not domains:
        raise ValueError(f"geosite.{tag}: resolved 0 domain rules")
    return tag, domains


def _resolve_geoip_entry(entry: dict, fetcher) -> tuple[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    tag = entry["tag"].upper()
    raw = "\n".join(entry["payload"]) if entry["type"] == "inline" else fetcher(entry["url"])
    networks = parse_ipcidr_text(raw)
    if not networks:
        raise ValueError(f"geoip.{tag}: resolved 0 CIDR rules")
    return tag, networks


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_outputs(
    output_dir: Path,
    expected_geosite: dict[str, int],
    expected_geoip: dict[str, int],
) -> None:
    geosite_path = output_dir / "geosite.dat"
    geoip_path = output_dir / "geoip.dat"
    decoded_sites = decode_geosite_list(geosite_path.read_bytes())
    decoded_ips = decode_geoip_list(geoip_path.read_bytes())

    actual_sites = {k: len(v) for k, v in decoded_sites.items()}
    actual_ips = {k: len(v) for k, v in decoded_ips.items()}
    if actual_sites != expected_geosite:
        raise ValueError(f"geosite.dat verification mismatch: expected {expected_geosite}, got {actual_sites}")
    if actual_ips != expected_geoip:
        raise ValueError(f"geoip.dat verification mismatch: expected {expected_geoip}, got {actual_ips}")

    for filename in ("geosite.dat", "geoip.dat"):
        target = output_dir / filename
        sum_file = output_dir / f"{filename}.sha256sum"
        expected_line = f"{sha256_file(target)}  {filename}\n"
        if sum_file.read_text(encoding="utf-8") != expected_line:
            raise ValueError(f"Checksum verification failed for {filename}")


def build_geodata(
    manifest_path: Path,
    output_dir: Path,
    *,
    fetcher=fetch_url_text,
    workers: int = DEFAULT_WORKERS,
) -> dict:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    validate_manifest(manifest)
    output_dir.mkdir(parents=True, exist_ok=True)

    geosite_entries: list[tuple[str, list[tuple[int, str]]]] = []
    geoip_entries: list[tuple[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]]] = []

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        site_futures = {
            pool.submit(_resolve_geosite_entry, entry, fetcher): entry["tag"]
            for entry in manifest["geosite"]
        }
        ip_futures = {
            pool.submit(_resolve_geoip_entry, entry, fetcher): entry["tag"]
            for entry in manifest["geoip"]
        }
        for future in as_completed(site_futures):
            geosite_entries.append(future.result())
        for future in as_completed(ip_futures):
            geoip_entries.append(future.result())

    geosite_bytes = encode_geosite_list(geosite_entries)
    geoip_bytes = encode_geoip_list(geoip_entries)

    geosite_path = output_dir / "geosite.dat"
    geoip_path = output_dir / "geoip.dat"
    geosite_path.write_bytes(geosite_bytes)
    geoip_path.write_bytes(geoip_bytes)

    geosite_sha = sha256_file(geosite_path)
    geoip_sha = sha256_file(geoip_path)
    (output_dir / "geosite.dat.sha256sum").write_text(f"{geosite_sha}  geosite.dat\n", encoding="utf-8")
    (output_dir / "geoip.dat.sha256sum").write_text(f"{geoip_sha}  geoip.dat\n", encoding="utf-8")

    expected_sites = {code: len(items) for code, items in sorted(geosite_entries)}
    expected_ips = {code: len(items) for code, items in sorted(geoip_entries)}
    verify_outputs(output_dir, expected_sites, expected_ips)

    summary = {
        "geosite": {
            "file": "geosite.dat",
            "bytes": len(geosite_bytes),
            "sha256": geosite_sha,
            "categories": len(expected_sites),
            "counts": expected_sites,
        },
        "geoip": {
            "file": "geoip.dat",
            "bytes": len(geoip_bytes),
            "sha256": geoip_sha,
            "categories": len(expected_ips),
            "counts": expected_ips,
        },
    }
    (output_dir / "build-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path(__file__).resolve().parent / "manifest.json")
    parser.add_argument("--output-dir", type=Path, default=Path(__file__).resolve().parent / "dist")
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS)
    args = parser.parse_args(argv)

    summary = build_geodata(args.manifest, args.output_dir, workers=args.workers)
    gs = summary["geosite"]
    gi = summary["geoip"]
    print(f"Built geosite.dat: {gs['categories']} categories, {gs['bytes']} bytes, sha256={gs['sha256']}")
    print(f"Built geoip.dat:   {gi['categories']} categories, {gi['bytes']} bytes, sha256={gi['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
