"""Related-IOC collection, defanging, and formatting."""

from __future__ import annotations

import re

from ioc_phantom.classify import is_public_ip, parse_ip, url_host

NOISE_DOMAIN_SUFFIXES = (
    "microsoft.com", "windowsupdate.com", "msftncsi.com", "msftconnecttest.com",
    "windows.com", "live.com", "office.com", "office365.com", "bing.com", "msn.com",
    "digicert.com", "verisign.com", "sectigo.com", "globalsign.com", "symcb.com",
    "symcd.com", "letsencrypt.org", "lencr.org", "godaddy.com", "entrust.net",
    "google.com", "gstatic.com", "googleapis.com", "msedge.net", "akamaitechnologies.com",
    "in-addr.arpa", "local", "localdomain",
)
IOC_TYPE_ORDER = ("url", "domain", "ip", "sha256", "sha1", "md5", "file")
IOC_CAP_PER_TYPE = 15


def is_noise_domain(host: str) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in NOISE_DOMAIN_SUFFIXES)


def vt_behaviour_iocs(data: dict) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for item in data.get("dns_lookups") or []:
        host = item.get("hostname") if isinstance(item, dict) else item
        if isinstance(host, str) and host and not is_noise_domain(host):
            out.append(("domain", host.lower()))
    for key in ("ip_traffic", "ip_lookups"):
        for item in data.get(key) or []:
            ip = item.get("destination_ip") if isinstance(item, dict) else item
            if not isinstance(ip, str) or not is_public_ip(ip):
                continue
            port = item.get("destination_port") if isinstance(item, dict) else None
            out.append(("ip", f"{ip}:{port}" if port else ip))
    for item in data.get("http_conversations") or []:
        url = item.get("url") if isinstance(item, dict) else None
        if isinstance(url, str) and url:
            host = url_host(url)
            if not is_noise_domain(host) and not (re.match(r"^[\d.]+$", host) and not is_public_ip(host)):
                out.append(("url", url))
    for key in ("files_dropped", "files_written"):
        for item in data.get(key) or []:
            if isinstance(item, dict):
                sha = item.get("sha256")
                if isinstance(sha, str) and len(sha) == 64:
                    out.append(("sha256", sha.lower()))
                path = item.get("path")
            else:
                path = item
            if isinstance(path, str) and path and key == "files_dropped":
                out.append(("file", path))
    return out


def threatfox_type(ioc_type: str, value: str) -> str:
    if ioc_type.startswith("ip"):
        return "ip"
    if ioc_type == "domain":
        return "domain"
    if ioc_type == "url":
        return "url"
    if "sha256" in ioc_type:
        return "sha256"
    if "md5" in ioc_type:
        return "md5"
    if "sha1" in ioc_type:
        return "sha1"
    return "domain" if "." in value and "/" not in value else "url"


def defang(kind: str, value: str) -> str:
    if kind in ("ip", "domain"):
        return value.replace(".", "[.]")
    if kind == "url":
        v = re.sub(r"^http", "hxxp", value, flags=re.I)
        scheme, sep, rest = v.partition("://")
        if not sep:
            return value.replace(".", "[.]")
        host, slash, path = rest.partition("/")
        return f"{scheme}://{host.replace('.', '[.]')}{slash}{path}"
    return value


def collect_iocs(indicator: str, results: list[dict], also_self: tuple = ()) -> list[tuple[str, str, list[str]]]:
    """Merge IOCs from every source, dedupe, keep which sources reported each one."""
    merged: dict[tuple[str, str], list[str]] = {}
    self_ids = {indicator.lower(), *(x.lower() for x in also_self if x)}
    for r in results:
        for kind, value in r.get("iocs") or []:
            value = value.strip()
            if not value or value.lower() in self_ids:
                continue
            if kind == "ip" and value.count(":") == 1 and value.split(":")[0].lower() in self_ids:
                continue  # the queried IP coming back as ip:port from the sandbox
            key = (kind, value.lower() if kind != "file" else value)
            srcs = merged.setdefault(key, [])
            if r["source"] not in srcs:
                srcs.append(r["source"])
    rows: list[tuple[str, str, list[str]]] = []
    for kind in IOC_TYPE_ORDER:
        of_kind = [(k[1], s) for k, s in merged.items() if k[0] == kind]
        of_kind.sort(key=lambda x: (-len(x[1]), x[0]))  # most-corroborated first
        rows.extend((kind, v, s) for v, s in of_kind[:IOC_CAP_PER_TYPE])
    return rows


def format_iocs(rows: list[tuple[str, str, list[str]]]) -> str:
    if not rows:
        return "IOCs: none beyond the queried indicator"
    width = max(len(defang(k, v)) for k, v, _ in rows)
    width = min(width, 90)
    out = ["IOCs (defanged):"]
    for kind, value, srcs in rows:
        out.append(f"{kind:<7} {defang(kind, value):<{width}}  ({', '.join(srcs)})")
    return "\n".join(out)


def parse_ioc_row(line: str) -> tuple[str, str] | None:
    """Parse one format_iocs / Related-IOCs line into (kind, value) with value refanged for hunt.

    Expected: ``sha256  abcd...  (VirusTotal)`` or ``ip      1[.]2[.]3[.]4  (OTX)``.
    """
    from ioc_phantom.classify import classify_input, refang

    text = (line or "").strip()
    if not text or text.lower().startswith("iocs") or text.lower().startswith("none beyond"):
        return None
    # kind is first token; value is everything until the trailing (sources)
    m = re.match(r"^(\S+)\s+(\S.*?)\s{2,}\(([^)]*)\)\s*$", text)
    if m:
        kind, value = m.group(1).lower(), m.group(2).strip()
    else:
        parts = text.split(None, 1)
        if len(parts) < 2:
            return None
        kind, value = parts[0].lower(), parts[1]
        if "  (" in value:
            value = value.rsplit("  (", 1)[0].strip()
        elif " (" in value:
            value = value.rsplit(" (", 1)[0].strip()

    if kind in ("sha256", "sha1", "md5"):
        kind = "hash"
    if kind == "file":
        return None  # not hunt-able as an indicator
    value = refang(value)
    # Strip trailing source notes if still present
    value = re.sub(r"\s+\([^)]*\)\s*$", "", value).strip()
    classified, normalized = classify_input(value)
    if classified:
        return classified, normalized
    if kind in ("ip", "domain", "url", "hash"):
        return kind, value
    return None
