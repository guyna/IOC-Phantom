# IOC Phantom

Local SOC triage tool: paste a hash / IP / domain / URL, query free intel sources, show a risk card + AI summary, and save a report.

## Sources
- VirusTotal Public API (key)
- MalwareBazaar / abuse.ch (key)
- Hybrid Analysis (key)
- AbuseIPDB, GreyNoise, OTX, Shodan, ThreatFox, URLhaus (as configured)

No file upload. No sample execution. Direction, not a verdict.

## Setup on Windows
1. Install Python 3.11+ and tick Add to PATH.
2. Put this folder somewhere convenient.
3. Copy `config.example.json` to `config.json` and fill in your own API keys. See [CONFIG.md](CONFIG.md) for where to get each key.
4. Build:

```bat
build.bat
```

Creates `IOC_Phantom.exe` in this folder. `config.json` must sit next to it.

## Run
Double-click the EXE to open the GUI.

CMD with an IOC (CLI, no window):
```bat
IOC_Phantom.exe 3a2b...64chars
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

## Free VT limits
- 4 requests / minute
- 500 / day
- Not for commercial use per the ToS

## Key safety
Do not send `config.json` in chat / mail / git.
If a key leaks — rotate it on VT / HA / etc.
