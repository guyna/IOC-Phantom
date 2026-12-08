"""Merge pCloud baseline keys with a local config.json overlay."""

from __future__ import annotations

# config.json field -> internal cfg key (keys only; models handled separately)
FIELD_TO_CFG = {
    "virustotal_api_key": "vt",
    "hybrid_analysis_api_key": "ha",
    "malwarebazaar_auth_key": "bazaar",
    "abuseipdb_api_key": "abuseipdb",
    "otx_api_key": "otx",
    "greynoise_api_key": "greynoise",
    "shodan_api_key": "shodan",
    "urlscan_api_key": "urlscan",
    "pulsedive_api_key": "pulsedive",
    "ipinfo_api_key": "ipinfo",
    "groq_api_key": "groq",
    "nvidia_api_key": "nvidia",
    "nvidia_summary_api_key": "nvidia_summary",
    "nvidia_upgrade_api_key": "nvidia_upgrade",
    "nvidia_gemma_api_key": "nvidia_gemma",
}

MODEL_FIELDS = {
    "groq_model": "groq_model",
    "nvidia_model": "nvidia_model",
    "nvidia_summary_model": "nvidia_summary_model",
    "nvidia_upgrade_model": "nvidia_upgrade_model",
    "nvidia_gemma_model": "nvidia_gemma_model",
}

CONFIG_JSON_FIELDS = list(FIELD_TO_CFG.keys()) + list(MODEL_FIELDS.keys()) + [
    "disabled_sources",
    "vt_relationships",
    "abuseipdb_verbose",
]


def merge_configs(base: dict, overlay: dict) -> tuple[dict, list[str]]:
    """Return (merged, overridden_cfg_keys). Non-empty overlay values win."""
    out = dict(base)
    overridden: list[str] = []
    for field, cfg_key in {**FIELD_TO_CFG, **MODEL_FIELDS}.items():
        # overlay may already be a parsed cfg (internal keys) or raw JSON
        raw = overlay.get(field)
        if raw is None and cfg_key in overlay:
            raw = overlay.get(cfg_key)
        if isinstance(raw, str) and raw.strip():
            if out.get(cfg_key) != raw.strip():
                overridden.append(cfg_key)
            out[cfg_key] = raw.strip()
    # list / bool settings
    if "disabled_sources" in overlay and overlay["disabled_sources"] is not None:
        ds = overlay["disabled_sources"]
        if isinstance(ds, list):
            out["disabled_sources"] = [str(x) for x in ds]
            overridden.append("disabled_sources")
    for flag in ("vt_relationships", "abuseipdb_verbose"):
        if flag in overlay and overlay[flag] is not None:
            out[flag] = bool(overlay[flag])
            overridden.append(flag)
    base_path = str(base.get("path") or "pCloud")
    out["path"] = f"{base_path} + local overlay" if overridden else base_path
    out["overlay_keys"] = overridden
    return out, overridden
