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

## Free-tier limits

- **VirusTotal Public API:** 4 requests per minute, 500 per day, **not for commercial use** under the ToS. For work use, get a premium key or check with your organization.
- The other services have their own rate limits, listed on each service's site.

## Key safety

- Never commit `config.json`, and never send it by chat or email.
- If a key leaks, rotate it on that service's site right away.
- Every user should use their own keys. Don't share one key across a team.
