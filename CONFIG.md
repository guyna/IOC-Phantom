# Setting up `config.json`

IOC Phantom reads API keys from a `config.json` file that you create yourself. Every user brings their own keys. The repo never contains real keys, and `config.json` is listed in `.gitignore` so it can't be committed by accident.

## 1. Create the file

Copy the template and rename it:

```bat
copy config.example.json config.json
```

Put `config.json` **next to `IOC_Phantom.exe`** (or next to `ioc_hunter_ai_combined.py` if you run from source). The tool looks for it in this order:

1. The folder of the EXE / script
2. The current working directory
3. The parent folder of the EXE / script

## 2. Get your keys

All of these have a free tier. You don't need every key: a source with an empty key is skipped, and the rest still run.

| Field in `config.json` | Service | Used for | Where to get it |
|---|---|---|---|
| `virustotal_api_key` | VirusTotal | Hash, IP, domain, URL | virustotal.com → sign up → profile menu → **API key** |
| `hybrid_analysis_api_key` | Hybrid Analysis | Hash, IP, domain, URL | hybrid-analysis.com → sign up → **Profile → API key** |
| `malwarebazaar_auth_key` | abuse.ch (MalwareBazaar, ThreatFox, URLhaus) | Hash, IP, domain, URL | auth.abuse.ch → sign in → **Optional → Auth-Key**. One key covers all three abuse.ch services. |
| `abuseipdb_api_key` | AbuseIPDB | IP | abuseipdb.com → sign up → **Account → API** |
| `otx_api_key` | AlienVault OTX | IP, domain, URL | otx.alienvault.com → sign up → **Settings → OTX Key** |
| `greynoise_api_key` | GreyNoise | IP | viz.greynoise.io → sign up → **Account → API key** |
| `shodan_api_key` | Shodan | IP | account.shodan.io → **API Key** |
| `urlscan_api_key` | URLScan.io | Domain, URL | urlscan.io → sign up → **Settings & API** → new API key. **Search only:** the tool looks up existing scans and never submits a new one, so your URLs are never published. |
| `pulsedive_api_key` | Pulsedive | IP, domain, URL | pulsedive.com → register → **Account** → API key. Free tier is small (about 50 requests/day), so it isn't live-checked at startup. |
| `ipinfo_api_key` | IPinfo Lite | IP (context: ASN, country) | ipinfo.io → sign up → **dashboard/lite** → token. Free and unlimited. Shown as context, never scored. |
| `groq_api_key` | Groq (AI summary) | AI summary | console.groq.com → **API Keys → Create** |
| `nvidia_api_key`, `nvidia_summary_api_key`, `nvidia_upgrade_api_key`, `nvidia_gemma_api_key` | NVIDIA NIM (AI summary) | AI summary | build.nvidia.com → sign in → **Get API Key**. You can use the same key in all four fields. |

### Model fields (optional)

`groq_model`, `nvidia_model`, `nvidia_summary_model`, `nvidia_upgrade_model` and `nvidia_gemma_model` can stay empty. If they're empty, the tool uses its built-in defaults. Fill them in only if you want to switch to a different model.

## 3. Example

```json
{
  "virustotal_api_key": "your-64-char-vt-key",
  "hybrid_analysis_api_key": "your-ha-key",
  "malwarebazaar_auth_key": "your-abuse-ch-key",
  "abuseipdb_api_key": "",
  "otx_api_key": "",
  "greynoise_api_key": "",
  "shodan_api_key": "",
  "urlscan_api_key": "",
  "pulsedive_api_key": "",
  "ipinfo_api_key": "",
  "groq_api_key": "your-groq-key",
  "groq_model": "",
  "nvidia_api_key": "",
  "nvidia_model": "",
  "nvidia_summary_api_key": "",
  "nvidia_summary_model": "",
  "nvidia_upgrade_api_key": "",
  "nvidia_upgrade_model": "",
  "nvidia_gemma_api_key": "",
  "nvidia_gemma_model": ""
}
```

## 4. Check that it loaded

Run the tool. The log (`ioc_hunter_ai_combined.log`, next to the EXE) shows `keys loaded from: <path>` and a status line for each key:

- `FAIL (empty)` means no key is set. That source is skipped.
- `FAIL (bad length)` means the key looks wrong. It may have been copied with a missing character or an extra space.

## Optional: pCloud + local overlay

You can keep a shared JSON in pCloud **and** a local `config.json`. They combine:

1. pCloud loads first (shared team baseline).
2. Non-empty fields in local `config.json` **override** pCloud (personal Groq / Shodan / etc.).
3. If pCloud is missing or unreachable, local-only is used (same as before).

Setup:

1. Upload the shared JSON to pCloud, create a password-protected share link.
2. Run IOC Phantom and enter the link once (stored in Windows Credential Manager via `keyring`).
3. Optionally create a local `config.json` with only the keys you want to override.

Change later:

- GUI: **Keys** — tabs for pCloud, local overrides, and disabled sources / daily budgets.
- CLI: `--set-pcloud` / `--reset-pcloud`.
- Env: `IOC_PCLOUD_CODE` / `IOC_PCLOUD_PASSWORD` override the stored link.

### Extra config fields

| Field | Meaning |
|---|---|
| `disabled_sources` | List of source names to skip, e.g. `["Shodan", "Pulsedive"]` |
| `vt_relationships` | If `true` (default), fetch a small VT relationship pivot (extra VT calls, rate-limited) |
| `abuseipdb_verbose` | If `true` (default), include recent AbuseIPDB report comments (not scored) |

## Free-tier limits

- **VirusTotal Public API:** 4 requests per minute, 500 per day, **not for commercial use** under the ToS. For work use, get a premium key or check with your organization.
- Soft daily budgets are tracked in `cache.db` (see Keys → Sources). The other services also have their own site limits.

## Key safety

- Never commit `config.json`, and never send it by chat or email.
- If a key leaks, rotate it on that service's site right away.
- Every user should use their own keys. Don't share one key across a team.
