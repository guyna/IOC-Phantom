# IOC Phantom

Local SOC triage tool: paste a hash / IP / domain / URL, query free intel sources, show a risk card + AI summary, and save a report.

## Sources
- VirusTotal Public API (key)
- MalwareBazaar / abuse.ch (key)
- Hybrid Analysis (key)
- AbuseIPDB, GreyNoise, OTX, Shodan, ThreatFox, URLhaus (as configured)
- URLScan.io (search existing scans only — never submits), Pulsedive, IPinfo Lite (ASN / country context)

No file upload. No sample execution. Direction, not a verdict.

## Setup on Windows
1. Install Python 3.11+ and tick Add to PATH.
2. Put this folder somewhere convenient.
3. API keys — pick one:
   - **Your own `config.json`** (default for most users): copy `config.example.json` to `config.json` and fill in your own keys. See [CONFIG.md](CONFIG.md) for where to get each key.
   - **Optional: a password-protected pCloud link** holding the same JSON. When there's no `config.json`, the app asks for the share link and its password once and stores both in Windows Credential Manager. Nothing is embedded in the code or the EXE. See [CONFIG.md](CONFIG.md#optional-load-keys-from-a-password-protected-pcloud-link).
4. Build:

```bat
build.bat
```

Creates `IOC_Phantom.exe` in this folder. If you use `config.json`, put it next to the EXE.

## Run
Double-click the EXE to open the GUI.

CMD with one or more IOCs (CLI, no window):
```bat
IOC_Phantom.exe 3a2b...64chars 185.220.101.34 evil[.]com
```

Explicit GUI / CLI:
```bat
python ioc_hunter_ai_combined.py --gui
python ioc_hunter_ai_combined.py --cli
```

Without building:
```bat
python ioc_hunter_ai_combined.py
python ioc_hunter_ai_combined.py 3a2b...64chars
```

Reports go to `reports\<indicator>_<timestamp>.md`.
Log file: `ioc_hunter_ai_combined.log` next to the EXE.

## GUI tips
- Click a source to see its details.
- VirusTotal click copies `VT Score: x/y`; AbuseIPDB click copies a Markdown `Field | Value` table (for client emails / reports).
- **Paste & Hunt** pastes the clipboard and runs; **Copy IOCs** in the Related IOCs tab.

## Free VT limits
- 4 requests / minute
- 500 / day
- Not for commercial use per the ToS

## Key safety
Do not send `config.json` in chat / mail / git (`.gitignore` blocks every `.json` except the template).
The log, `cache.db` and `reports/` contain the indicators you looked up — they are ignored by git too.
If a key leaks — rotate it on VT / HA / etc.
