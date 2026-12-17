"""Input classification: hashes, IPs, domains, URLs (defanged OK)."""

from __future__ import annotations

import ipaddress
import re

HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")
DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}$"
)
INTERNAL_TLDS = {
    "local", "lan", "internal", "corp", "home", "intranet", "localdomain", "localhost",
    "test", "invalid", "example", "arpa", "private", "domain",
}
NOT_TLDS = {
    "exe", "dll", "sys", "ps1", "bat", "cmd", "vbs", "js", "lnk", "scr", "hta", "msi", "tmp",
    "dat", "log", "txt", "ini", "docx", "xlsx", "pdf", "doc", "xls", "jpg", "png", "py", "jar",
}


def normalize_hash(raw: str) -> str:
    return raw.strip().lower().replace("sha256:", "").replace("sha1:", "").replace("md5:", "")


def classify_hash(value: str) -> str:
    n = len(value)
    if n == 32:
        return "MD5"
    if n == 40:
        return "SHA-1"
    return "SHA-256"


def refang(text: str) -> str:
    """Undo common defanging: 1.2.3[.]4, evil(.)com, hxxp://, [://], [:]."""
    t = text.strip().strip("\"'<>`")
    t = re.sub(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", ".", t, flags=re.I)
    t = re.sub(r"\[\s*:\s*\]", ":", t)
    t = re.sub(r"\[\s*://\s*\]", "://", t)
    t = re.sub(r"^h(?:xx|XX|\*\*)p", "http", t)
    return t.strip()


def url_host(url: str) -> str:
    rest = re.sub(r"^[a-z][a-z0-9+.-]*://", "", url, flags=re.I)
    host = rest.split("/")[0].split("?")[0].split("#")[0]
    host = host.rsplit("@", 1)[-1]
    if host.startswith("["):
        return host.split("]")[0].lstrip("[")
    return host.split(":")[0].lower().rstrip(".")


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse a bare IP, IPv4:port, or [IPv6]:port. Returns None when it is not an IP."""
    text = value.strip()
    candidates = [text]
    if text.startswith("[") and "]" in text:
        candidates.insert(0, text[1:text.index("]")])
    elif re.match(r"^[\d.]+:\d+$", text):
        candidates.insert(0, text.split(":", 1)[0])
    for cand in candidates:
        try:
            return ipaddress.ip_address(cand)
        except ValueError:
            continue
    return None


def internal_reason(host: str) -> str:
    """Why a host must not be sent to external intel, or '' if it is fine."""
    addr = parse_ip(host)
    if addr is not None:
        return "" if addr.is_global else "private/loopback/reserved IP"
    tld = host.rsplit(".", 1)[-1]
    if tld in INTERNAL_TLDS:
        return f"internal TLD .{tld}"
    return ""


def is_public_ip(value: str) -> bool:
    addr = parse_ip(value)
    return bool(addr and addr.is_global)


def classify_input(raw: str) -> tuple[str | None, str]:
    """-> (kind, value) with kind in ip|hash|url|domain, or (None, error message)."""
    t = refang(raw)
    if not t:
        return None, ""
    addr = parse_ip(t)
    if addr is not None:
        ip_text = str(addr)
        why = internal_reason(ip_text)
        if why:
            return None, f"{ip_text} is not a public IP ({why}). External intel has nothing on it - not sent."
        return "ip", ip_text
    h = normalize_hash(t)
    if HASH_RE.match(h):
        return "hash", h
    if re.match(r"^https?://", t, flags=re.I) or (
        "/" in t and (DOMAIN_RE.match(t.split("/")[0].lower()) or t.split("/")[0].startswith("["))
    ):
        url = t if re.match(r"^https?://", t, flags=re.I) else "http://" + t
        host = url_host(url)
        host_ok = bool(host) and (parse_ip(host) is not None or DOMAIN_RE.match(host))
        if not host_ok:
            return None, f"cannot read the host in URL: {t}"
        why = internal_reason(host)
        if why:
            return None, f"URL host {host} is internal ({why}) - not sent."
        return "url", url
    # host:port from firewall / proxy logs → treat as the host
    if ":" in t and "/" not in t and not t.startswith("["):
        host_part, _, port_part = t.rpartition(":")
        if port_part.isdigit():
            d = host_part.lower().rstrip(".")
            if DOMAIN_RE.match(d) and d.rsplit(".", 1)[-1] not in NOT_TLDS:
                why = internal_reason(d)
                if why:
                    return None, f"{d} is an internal name ({why}) - not sent."
                return "domain", d
    d = t.lower().rstrip(".")
    if DOMAIN_RE.match(d) and d.rsplit(".", 1)[-1] not in NOT_TLDS:
        why = internal_reason(d)
        if why:
            return None, f"{d} is an internal name ({why}) - not sent."
        return "domain", d
    return None, "invalid input. Need MD5/SHA-1/SHA-256, IPv4/IPv6, domain or URL (defanged is fine)."
