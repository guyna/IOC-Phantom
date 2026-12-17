"""Base64 / PowerShell EncodedCommand decoder with offline danger scoring.

Never executes the decoded command. Heuristic score is authoritative; an optional
LLM callback may refine the one-paragraph explanation only.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field


# --------------------------------------------------------------------------- patterns

_B64_CHARS = re.compile(r"^[A-Za-z0-9+/=\s]+$")
# Match -enc / -EncodedCommand anywhere (switches like -w hidden sit between flags).
# Require a separator after the flag so "-enc BLOB" is not eaten as "-ec" + "n…".
_ENC_FLAG = re.compile(
    r"(?i)-(?:encodedcommand|encodedc|enc|ec|e)(?:\s+|=|:)[\"']?([A-Za-z0-9+/=]{16,})[\"']?",
)
_STANDALONE_B64 = re.compile(r"(?i)^(?:base64:|b64:)?\s*([A-Za-z0-9+/=\s]{24,})$")
_FROM_B64 = re.compile(
    r"(?i)FromBase64String\(\s*['\"]([A-Za-z0-9+/=]{16,})['\"]\s*\)",
)

# (regex, points, tag, short label for the offline paragraph)
RULES: list[tuple[re.Pattern[str], int, str, str]] = [
    (re.compile(r"(?i)\bmimikatz\b|\blsass\.exe\b|\bsekurlsa\b|\bDumpCreds\b"), 95, "credential_theft", "credential theft tooling"),
    (re.compile(r"(?i)\bInvoke-Mimikatz\b|\bprocdump\b.*\blsass\b"), 95, "credential_theft", "LSASS / credential dump"),
    (re.compile(r"(?i)\bDownloadString\b|\bDownloadFile\b|\bDownloadData\b"), 85, "download_cradle", "remote download cradle"),
    (re.compile(r"(?i)\bInvoke-WebRequest\b|\bInvoke-RestMethod\b|\b\biwr\b|\birm\b"), 80, "download_cradle", "web download / REST call"),
    (re.compile(r"(?i)\b(?:curl|wget|bitsadmin)\b.*(?:http|ftp)", re.S), 80, "download_cradle", "curl/wget/bitsadmin download"),
    (re.compile(r"(?i)\bcertutil\b.*(?:-urlcache|-decode|-encode)"), 80, "lolbin_download", "certutil download/decode"),
    (re.compile(r"(?i)\b(?:IEX|Invoke-Expression)\b"), 75, "execute", "Invoke-Expression execution"),
    (re.compile(r"(?i)\bmshta(?:\.exe)?\b|\brundll32(?:\.exe)?\b|\bregsvr32(?:\.exe)?\b"), 75, "lolbin", "LOLBin execution (mshta/rundll32/regsvr32)"),
    (re.compile(r"(?i)\bwmic(?:\.exe)?\b.*(?:process\s+call|shadowcopy)"), 70, "lolbin", "WMIC process / shadowcopy abuse"),
    (re.compile(r"(?i)\b(?:cscript|wscript)(?:\.exe)?\b"), 65, "script_host", "Windows script host"),
    (re.compile(r"(?i)\bschtasks\b|\bNew-ScheduledTask\b|\bat\.exe\b"), 70, "persistence", "scheduled task persistence"),
    (re.compile(r"(?i)\breg(?:\.exe)?\s+add\b|\\CurrentVersion\\Run\b|\bNew-ItemProperty\b.*Run"), 70, "persistence", "registry Run-key persistence"),
    (re.compile(r"(?i)\bStartup\b.*\.(?:lnk|bat|cmd|ps1|vbs|js)\b"), 65, "persistence", "Startup folder persistence"),
    (re.compile(r"(?i)\b-w(?:indowstyle)?\s+h(?:idden)?\b|\b-nop(?:rofile)?\b|\b-noni(?:nteractive)?\b"), 40, "evasion", "hidden / non-interactive PowerShell"),
    (re.compile(r"(?i)\bFromBase64String\b|\bEncodedCommand\b|\b-enc(?:odedcommand)?\b"), 35, "obfuscation", "Base64 / EncodedCommand obfuscation"),
    (re.compile(r"(?i)\bGZipStream\b|\bDeflateStream\b|\bCompress-Archive\b|\bExpand-Archive\b"), 45, "obfuscation", "compression / packing"),
    (re.compile(r"(?i)\bStart-Process\b|\bcmd(?:\.exe)?\s+/c\b|\bcmd(?:\.exe)?\s+/k\b"), 45, "execute", "process spawn via cmd/Start-Process"),
    (re.compile(r"(?i)\bRemove-Item\b|\bdel\s+/[fq]\b|\brd\s+/s\b"), 35, "destructive", "file deletion"),
    (re.compile(r"(?i)\bDisable(?:RealtimeMonitoring|Antivirus)\b|\bSet-MpPreference\b"), 85, "defense_evasion", "defender / AV tampering"),
    (re.compile(r"(?i)\bnet\s+user\b|\bnet\s+localgroup\b|\bAdd-LocalGroupMember\b"), 70, "account", "local account / group change"),
    (re.compile(r"(?i)https?://[^\s\"']+"), 50, "network", "hard-coded HTTP(S) URL"),
]


@dataclass
class DecodeLayer:
    encoding: str
    text: str


@dataclass
class CmdAnalysis:
    raw_input: str
    decoded: str
    layers: list[DecodeLayer] = field(default_factory=list)
    score: int = 0
    band: str = "LOW"
    tags: list[str] = field(default_factory=list)
    hits: list[str] = field(default_factory=list)
    explanation: str = ""
    source: str = "offline"  # offline | llm
    error: str = ""


def _pad_b64(blob: str) -> str:
    cleaned = re.sub(r"\s+", "", blob)
    pad = (-len(cleaned)) % 4
    return cleaned + ("=" * pad)


def _try_decode_bytes(data: bytes) -> list[DecodeLayer]:
    out: list[DecodeLayer] = []
    # PowerShell -EncodedCommand is UTF-16LE
    for enc in ("utf-16-le", "utf-8", "latin-1"):
        try:
            text = data.decode(enc)
        except UnicodeDecodeError:
            continue
        if not text or not any(ch.isprintable() or ch in "\r\n\t" for ch in text):
            continue
        # Prefer encodings that produce mostly printable ASCII/Unicode letters
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
        if printable / max(len(text), 1) < 0.85:
            continue
        out.append(DecodeLayer(enc, text))
    return out


def decode_base64_blob(blob: str) -> list[DecodeLayer]:
    """Decode a Base64 blob trying UTF-16LE (PowerShell) then UTF-8."""
    try:
        data = base64.b64decode(_pad_b64(blob), validate=False)
    except Exception:
        return []
    if not data:
        return []
    return _try_decode_bytes(data)


def extract_and_decode(raw: str, max_depth: int = 4) -> tuple[str, list[DecodeLayer]]:
    """Unwrap Base64 / -EncodedCommand layers. Returns (final_text, layers)."""
    text = (raw or "").strip()
    layers: list[DecodeLayer] = []
    if not text:
        return "", layers

    current = text
    for _ in range(max_depth):
        # Prefer explicit PowerShell -enc payloads
        m = _ENC_FLAG.search(current)
        blob = m.group(1) if m else None
        if not blob:
            m2 = _FROM_B64.search(current)
            blob = m2.group(1) if m2 else None
        if not blob:
            alone = _STANDALONE_B64.match(current)
            if alone and _B64_CHARS.match(alone.group(1).replace("\n", "")):
                blob = alone.group(1)
        if not blob:
            # Maybe the whole string is raw Base64 without prefix
            compact = re.sub(r"\s+", "", current)
            if len(compact) >= 24 and _B64_CHARS.match(compact) and not re.search(r"\s", current.strip()[:20]):
                # Avoid treating plain English as Base64: require high Base64 alphabet density
                if re.fullmatch(r"[A-Za-z0-9+/=]+", compact):
                    blob = compact
        if not blob:
            break
        decoded_opts = decode_base64_blob(blob)
        if not decoded_opts:
            break
        # Prefer utf-16-le when it looks like PowerShell; else first printable
        chosen = decoded_opts[0]
        for opt in decoded_opts:
            if opt.encoding == "utf-16-le" and re.search(r"(?i)[a-z]{3,}", opt.text):
                chosen = opt
                break
        layers.append(chosen)
        current = chosen.text.strip()
    return current, layers


def score_command(text: str) -> tuple[int, str, list[str], list[str]]:
    """Heuristic 0–100 score. Returns (score, band, tags, hit_labels)."""
    if not text or not text.strip():
        return 0, "LOW", [], []

    tags: list[str] = []
    hits: list[str] = []
    points = 0
    for rx, pts, tag, label in RULES:
        if rx.search(text):
            points = max(points, pts)
            if tag not in tags:
                tags.append(tag)
            if label not in hits:
                hits.append(label)

    # Nested Base64 still present after first unwrap → bump obfuscation
    if re.search(r"(?i)-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{20,}|FromBase64String", text):
        points = max(points, 55)
        if "obfuscation" not in tags:
            tags.append("obfuscation")
        if "nested encoding still present" not in hits:
            hits.append("nested encoding still present")

    if not hits:
        # Benign-looking admin commands without malware markers
        if re.search(r"(?i)\b(?:Get-|Set-|New-|Remove-|Write-|Read-|Test-|Select-|Where-|ForEach-)", text):
            points = max(points, 15)
            hits.append("PowerShell cmdlets without clear malware markers")
        elif re.search(r"(?i)\b(?:dir|echo|type|whoami|hostname|ipconfig|netstat)\b", text):
            points = max(points, 10)
            hits.append("common reconnaissance / shell builtins")
        else:
            points = max(points, 20)
            hits.append("no strong malware signatures matched")

    score = min(100, int(points))
    if score >= 70:
        band = "HIGH"
    elif score >= 35:
        band = "MEDIUM"
    else:
        band = "LOW"
    return score, band, tags, hits


def offline_explain(decoded: str, score: int, band: str, hits: list[str], layers: list[DecodeLayer]) -> str:
    """One-paragraph offline explanation (no LLM)."""
    enc_note = ""
    if layers:
        names = ", ".join(layer.encoding for layer in layers)
        enc_note = f" The input was Base64-decoded ({len(layers)} layer(s): {names})."
    elif decoded.strip():
        enc_note = " The input was treated as plain command text (not Base64)."

    preview = " ".join(decoded.split())
    if len(preview) > 160:
        preview = preview[:157] + "..."

    if hits:
        focus = "; ".join(hits[:4])
        body = (
            f"This command appears to perform: {focus}. "
            f"Decoded/visible form starts with: «{preview}»."
        )
    else:
        body = f"No strong malicious patterns matched. Visible form: «{preview}»."

    return (
        f"{body}{enc_note} "
        f"Heuristic danger score is {score}/100 ({band}). "
        f"This is direction for triage only — the command was not executed."
    )


CMD_SYSTEM_PROMPT = (
    "You are a Windows SOC analyst. Explain what a CMD/PowerShell command does. "
    "Write exactly one paragraph in English. Do not execute anything. "
    "Do not invent URLs, IPs, hashes, or file paths that are not in the command. "
    "Do not give remediation steps. Do not mention that you are an AI."
)


def cmd_llm_prompt(decoded: str, score: int, band: str, hits: list[str]) -> str:
    hit_line = ", ".join(hits[:6]) if hits else "none"
    return (
        "Explain this Windows command in exactly one paragraph. "
        "Cover: what it does, notable techniques (download, persistence, LOLBins, evasion), "
        f"and that the offline danger score is {score}/100 ({band}) based on: {hit_line}.\n\n"
        f"<command>\n{decoded[:4000]}\n</command>"
    )


def analyze_command(
    raw: str,
    *,
    llm_call=None,
) -> CmdAnalysis:
    """Full analysis: decode → score → offline paragraph, optionally LLM polish.

    llm_call: optional callable(prompt: str) -> str | None
    """
    raw = (raw or "").strip()
    if not raw:
        return CmdAnalysis(raw_input="", decoded="", error="Paste a Base64 blob or command first.")

    decoded, layers = extract_and_decode(raw)
    if not decoded:
        # Fall back to treating input as plaintext command
        decoded = raw
        layers = []

    score, band, tags, hits = score_command(decoded)
    explanation = offline_explain(decoded, score, band, hits, layers)
    source = "offline"

    if llm_call is not None:
        try:
            prompt = cmd_llm_prompt(decoded, score, band, hits)
            text = llm_call(prompt)
            if isinstance(text, str):
                cleaned = " ".join(text.strip().split())
                if cleaned and len(cleaned) > 40:
                    # Keep to one paragraph
                    cleaned = re.split(r"\n\s*\n", cleaned)[0].strip()
                    explanation = cleaned
                    source = "llm"
        except Exception:
            pass  # keep offline explanation

    return CmdAnalysis(
        raw_input=raw,
        decoded=decoded,
        layers=layers,
        score=score,
        band=band,
        tags=tags,
        hits=hits,
        explanation=explanation,
        source=source,
    )
