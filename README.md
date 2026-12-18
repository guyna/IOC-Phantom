# IOC Phantom

Local SOC triage tool: paste a hash / IPv4 / IPv6 / domain / URL, query free intel sources, show a risk card + AI summary, and save a report.

API keys: local `config.json`, password-protected pCloud, or **both** (pCloud baseline + local overrides). See [CONFIG.md](CONFIG.md).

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

CMD with one or more IOCs (CLI, no window — exits after the batch):
```bat
IOC_Phantom.exe 3a2b...64chars 185.220.101.34 evil[.]com
IOC_Phantom.exe list.txt
IOC_Phantom.exe --file list.txt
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
- Click a source for details. Use the **copy** control on VirusTotal / AbuseIPDB rows (click alone does not overwrite the clipboard).
- **Copy** on the summary / action panels; **Copy IOCs** in the Related IOCs tab; **click a Related IOC row** to hunt it.
- **Decode** opens the CMD / PowerShell Base64 decoder (offline rules + optional LLM paragraph + danger score). Never executes the command.
- **Batch** hunts many IOCs (one per line, max 50). Table shows score/band; click a row to open that result. **Stop** finishes the current hunt then skips the rest. **Export** asks where to save CSV or markdown, including the sources column (what each service found) and the hunt summary.
- **Paste & Hunt** pastes the clipboard and runs. A multi-line paste opens the Batch window.
- **Recent** re-hunts a previous indicator (persisted); **Copy brief** pastes a ticket-ready summary; **Reports folder** opens saved `.md` / `.json` reports.
- **Keys** edits pCloud, local overrides, and disabled sources / daily budgets.
- `host:port` (e.g. `evil.com:443`) is treated as the host.

## Tests
```bat
python -m unittest tests.test_core -v
set IOC_LIVE_TESTS=1
python -m unittest tests.test_live -v
```

## Free VT limits
- 4 requests / minute (local limiter sleeps outside the lock so parallel VT calls can queue fairly)
- 500 / day
- Not for commercial use per the ToS

## Key safety
Do not send `config.json` in chat / mail / git (`.gitignore` blocks every `.json` except the template).
The log, `cache.db` and `reports/` contain the indicators you looked up — they are ignored by git too.
If a key leaks — rotate it on VT / HA / etc.
