"""Risk scoring from intel source results."""

from __future__ import annotations


def vt_points(malicious: int, suspicious: int, kind: str) -> int:
    """Detection-count tiers. A ratio hides real hits: 6/70 is not 'low'."""
    hits = malicious + (1 if suspicious >= 3 else 0)
    if kind == "ip":
        tiers = ((6, 80), (3, 55), (1, 30))
    else:
        # hash, domain, and URL share the same engine-count tiers
        tiers = ((15, 90), (8, 75), (4, 55), (2, 35), (1, 20))
    for floor, points in tiers:
        if hits >= floor:
            return points
    return 0


# Back-compat alias used by tests / older call sites
_vt_points = vt_points


def build_llm_notes(results: list[dict], family: str, role: str, score, band: str) -> str:
    parts = [
        f"Computed score: {score}/100 ({band})",
        f"Family hint: {family or 'unknown'}",
        f"Role hint: {role or 'unknown'}",
        "",
        "Source data:",
    ]
    for r in results:
        name = r.get("source") or "source"
        if r.get("found"):
            parts.append(f"\n[{name}] FOUND")
            for item in r.get("lines") or []:
                parts.append(f"- {item}")
        elif r.get("error"):
            parts.append(f"\n[{name}] ERROR: {r.get('error')}")
        else:
            parts.append(f"\n[{name}] not found")
    text = "\n".join(parts)
    return text[:8000]


def risk_card(results: list[dict], kind: str = "hash") -> dict:
    """Score = strongest single signal, +5 per extra source that also flags it (cap 100).

    Each source maps to 0-100 points on its own scale. Taking the max means one
    strong source is enough (a ThreatFox or MalwareBazaar hit is never LOW), and
    the corroboration bonus rewards several sources agreeing.

    Context-only hits (clean AbuseIPDB / IPinfo / Shodan) do not force LOW — without
    malicious signals the band stays UNKNOWN.
    """
    by = {r.get("source"): r for r in results}
    vt = by.get("VirusTotal", {})
    bazaar = by.get("MalwareBazaar", {})
    ha = by.get("Hybrid Analysis", {})
    tfox = by.get("ThreatFox", {})
    uhaus = by.get("URLhaus (payload)", {}) or by.get("URLhaus", {})
    abuse = by.get("AbuseIPDB", {})
    grey = by.get("GreyNoise", {})
    otx = by.get("OTX", {})

    signals: list[tuple[int, str]] = []  # (points, reason)
    notes: list[str] = []

    def add_signal(pts: int, reason: str) -> None:
        if pts >= 1:
            signals.append((int(pts), reason))

    if vt.get("engines"):
        mal = int(vt.get("malicious") or 0)
        sus = int(vt.get("suspicious") or 0)
        pts = vt_points(mal, sus, kind if kind in {"hash", "ip"} else "hash")
        add_signal(pts, f"VT {mal}/{vt['engines']} engines")

    if bazaar.get("found"):
        add_signal(80, "listed on MalwareBazaar")

    if ha.get("found"):
        verdict = str(ha.get("verdict") or "").lower()
        ts = ha.get("threat_score")
        if verdict == "malicious":
            add_signal(max(85, int(ts or 0)), "HA verdict malicious")
        elif verdict == "suspicious":
            add_signal(max(55, int(ts or 0)), "HA verdict suspicious")
        elif verdict == "whitelisted":
            notes.append("HA whitelisted")
        elif isinstance(ts, (int, float)):
            add_signal(int(ts), f"HA threat_score {int(ts)}")
        mss = ha.get("max_sample_score")
        if isinstance(mss, (int, float)) and mss >= 50:
            pts = 60 if mss >= 70 else 35
            add_signal(pts, f"HA: {ha.get('samples')} samples contact host (max score {int(mss)})")

    if tfox.get("found"):
        conf = tfox.get("max_confidence")
        pts = max(75, int(conf)) if isinstance(conf, (int, float)) else 75
        add_signal(pts, "listed on ThreatFox" + (f" (confidence {conf})" if conf is not None else ""))

    if uhaus.get("found") and kind == "hash":
        add_signal(75, "payload on URLhaus (malware download URLs)")

    if abuse.get("found") and isinstance(abuse.get("abuse_score"), (int, float)):
        s = int(abuse["abuse_score"])
        add_signal(s, f"AbuseIPDB {s}/100")

    classification = (grey.get("classification") or "").lower()
    if grey.get("found"):
        if classification == "malicious":
            add_signal(80, "GreyNoise malicious")
        elif classification == "benign" or grey.get("riot"):
            notes.append("GreyNoise benign/RIOT (known service)")

    if vt.get("sig_revoked"):
        add_signal(60, "signing certificate revoked")
    elif vt.get("sig_valid") and vt.get("signer"):
        notes.append(f"validly signed by {vt['signer']}")

    if by.get("Pulsedive", {}).get("found") and by["Pulsedive"].get("risk") == "none":
        notes.append("Pulsedive risk none")

    pulses = int(otx.get("pulses") or 0)
    if otx.get("found") and pulses:
        add_signal(60 if pulses >= 5 else 35, f"OTX {pulses} pulses")

    for r in results:  # per-source signals (URLhaus host/url, new domains, ...)
        for item in r.get("signals") or []:
            add_signal(int(item[0]), str(item[1]))

    # Context-only sources (IPinfo, clean Shodan, etc.) must not force LOW.
    if not any(pts >= 1 for pts, _ in signals):
        return {
            "lines": ["SCORE: n/a (not in public intel)", "FAMILY: unknown"],
            "notes": build_llm_notes(results, "", "", "n/a", "unknown"),
            "score": None, "band": "UNKNOWN", "family": "", "role": "",
            "flagged": 0, "benign_hint": notes, "reasons": notes[:],
            "signer": "", "sig_valid": False, "sig_revoked": False,
        }

    flagged = sorted((s for s in signals if s[0] >= 30), reverse=True)
    if flagged:
        score = min(100, flagged[0][0] + 5 * (len(flagged) - 1))
    else:
        score = max((s[0] for s in signals), default=0)

    if score >= 70:
        band = "HIGH"
    elif score >= 30:
        band = "MEDIUM"
    else:
        band = "LOW"

    reasons = [r for _, r in sorted(signals, reverse=True)] + notes

    family = (
        vt.get("label")
        or ha.get("family")
        or bazaar.get("family")
        or tfox.get("family")
        or uhaus.get("family")
        or ", ".join(vt.get("families") or [])
        or by.get("Pulsedive", {}).get("family")
        or ""
    )
    roles = vt.get("categories") or []
    role = ", ".join(roles) if roles else ""

    lines = [
        f"SCORE: {score}/100 ({band})" + (f" — {', '.join(reasons)}" if reasons else ""),
        f"FAMILY: {family or 'unknown'}",
    ]
    return {
        "lines": lines,
        "notes": build_llm_notes(results, family, role, score, band),
        "score": score, "band": band, "family": family, "role": role,
        "flagged": len(flagged), "benign_hint": notes, "reasons": reasons,
        "signer": vt.get("signer") or "", "sig_valid": bool(vt.get("sig_valid")),
        "sig_revoked": bool(vt.get("sig_revoked")),
    }
