# SecToolbox

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Focus](https://img.shields.io/badge/focus-reconnaissance-orange)

**SecToolbox** is a modular Python toolkit that automates the first phase of a
penetration test: **information gathering / reconnaissance**. Each tool runs on
its own or as part of an automated recon chain. All tools share one result
format, so every finding ends up in a single JSON and Markdown report.

> [!WARNING]
> **Use only against systems you own or have explicit written permission to test.**
> Unauthorized scanning can be illegal. The authors are not responsible for misuse.
> SecToolbox performs reconnaissance only — it contains no exploitation code.

---

## Features

| Module | What it does |
|---|---|
| `port_scanner` | Multithreaded TCP port scanner |
| `dns_enum` | DNS record enumeration for a domain |
| `subdomain_finder` | Passive subdomain discovery from certificate transparency logs (crt.sh), with IP resolution |
| `http_analyzer` | Fetches response headers, fingerprints technologies (Server, X-Powered-By, cookies, meta generator), scores 7 security headers and audits cookie flags |
| `web_fuzzer` | Multithreaded directory/file brute-force with status-code and soft-404 filtering, plus a security header audit |
| `hash_identifier` | Identifies likely hash types (MD5, SHA family, NTLM, bcrypt, Argon2, \*crypt, Kerberos TGS/AS-REP, NetNTLM…) with hashcat modes — offline, no dependencies |
| `wordlist_gen` | Rule-based custom wordlist generator from keywords |
| `recon` | Orchestrator: decides which modules to run for an IP or a domain and merges their results |
| `core/reporter` | Turns any set of module results into a colored console summary, a JSON report and a Markdown report |

## Architecture

```
sectoolbox/
├── main.py                 # unified CLI
├── requirements.txt
├── core/
│   ├── banner.py           # startup banner
│   └── reporter.py         # JSON / Markdown / console reporting
└── modules/
    ├── port_scanner.py
    ├── dns_enum.py
    ├── subdomain_finder.py
    ├── http_analyzer.py
    ├── web_fuzzer.py
    ├── hash_identifier.py
    ├── wordlist_gen.py
    └── recon.py
```

Every module exposes one class whose `run()` method returns the same dictionary:

```python
{
    "module": "web_fuzzer",
    "target": "http://127.0.0.1:8000",
    "status": "success",          # "success" | "error"
    "results": [ {...}, ... ],    # one dict per finding
    "meta": {"elapsed": 1.2},
    "error": None
}
```

This contract lets modules be chained by `recon` and reported by `Reporter`
without knowing anything about each other. `Reporter` derives its table columns
from the findings themselves, so new modules need no reporter changes.

## Installation

Requires Python 3.10+.

```bash
git clone https://github.com/MertTheMad/sectoolbox.git
cd sectoolbox
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

### Unified CLI

```bash
python main.py --help

python main.py recon     -t 127.0.0.1 -p 1-1024       # automated recon chain
python main.py scan      -t 127.0.0.1 -p 1-1024       # TCP port scan
python main.py dnsenum   -d example.com               # DNS records
python main.py subdomain -d example.com               # crt.sh subdomains
python main.py httphdr   -u http://127.0.0.1:8000     # headers, tech, security score
python main.py fuzz      -u http://127.0.0.1:8000 -w wordlists/common.txt
python main.py hashid    -s 5f4dcc3b5aa765d61d8327deb882cf99
python main.py wordlist  -k acme,2024,admin -o acme.txt
```

Add `--json report.json` to any command to save the result as a JSON report.

For `fuzz`, any newline-separated wordlist works, for example the
`Discovery/Web-Content` lists from [SecLists](https://github.com/danielmiessler/SecLists),
or a custom list built with the `wordlist` command.

### Running modules individually

Every module can also be run directly for quick tests:

```bash
python -m modules.hash_identifier 5f4dcc3b5aa765d61d8327deb882cf99
python -m modules.subdomain_finder example.com
python -m modules.http_analyzer http://127.0.0.1:8000
python -m modules.web_fuzzer http://127.0.0.1:8000 wordlists/common.txt 20
```

### Python API and reporting

```python
from core.reporter import Reporter
from modules.hash_identifier import HashIdentifier
from modules.http_analyzer import HttpAnalyzer

results = [
    HashIdentifier("5f4dcc3b5aa765d61d8327deb882cf99").run(),
    HttpAnalyzer("http://127.0.0.1:8000").run(),
]

report = Reporter(results)
report.print_summary()                   # colored console overview
report.to_json("reports/scan.json")      # full machine-readable report
report.to_markdown("reports/scan.md")    # human-readable report
```

## Sample output

**hash_identifier**

```
Hash: 5f4dcc3b5aa765d61d8327deb882cf99  (length 32, hex)
┌──────┬──────────────┬────────────┐
│ Type │ Hashcat mode │ Confidence │
├──────┼──────────────┼────────────┤
│ MD5  │ 0            │ medium     │
│ NTLM │ 1000         │ medium     │
│ MD4  │ 900          │ low        │
│ LM   │ 3000         │ low        │
└──────┴──────────────┴────────────┘
```

**web_fuzzer** (against a local test server)

```
 Discovered paths — http://127.0.0.1:8765
┌────────┬──────┬─────────────┬───────────┐
│ Status │ Size │ Path        │ Redirect  │
├────────┼──────┼─────────────┼───────────┤
│ 200    │    7 │ /backup.zip │           │
│ 200    │   31 │ /robots.txt │           │
│ 301    │    0 │ /admin      │ /admin/   │
└────────┴──────┴─────────────┴───────────┘
Missing security headers:
  ✘ Content-Security-Policy — Mitigates XSS and injection
  ✘ X-Frame-Options — Prevents clickjacking
9 requests · 0 failed · 5 threads · 0.17s
```

**Reporter summary**

```
                           SecToolbox — Scan Summary
┌──────────────────┬─────────────────────────┬───────────┬──────────┬─────────┐
│ Module           │ Target                  │ Status    │ Findings │ Elapsed │
├──────────────────┼─────────────────────────┼───────────┼──────────┼─────────┤
│ hash_identifier  │ 5f4dcc3b5aa765d61d8327… │ ✔ success │        2 │   0.01s │
│ web_fuzzer       │ http://127.0.0.1:8000   │ ✔ success │        2 │   3.40s │
│ subdomain_finder │ example.com             │ ✘ error   │        0 │  10.00s │
└──────────────────┴─────────────────────────┴───────────┴──────────┴─────────┘
3 modules · 4 findings · 1 errors
```

## Screenshots

<!-- Add demo screenshots to docs/screenshots/ and uncomment:
![Recon run](docs/screenshots/recon.png)
![Report](docs/screenshots/report.png)
-->

_Screenshots and the demo video will be added here._

## Responsible use

- Test only your own systems, intentionally vulnerable labs (e.g. DVWA, Juice
  Shop, HackTheBox, TryHackMe), `scanme.nmap.org` (Nmap's official test host,
  which permits port scanning) or targets covered by a written authorization.
- `subdomain_finder` is passive: it queries public certificate transparency logs
  and never contacts the target. `web_fuzzer` and `port_scanner` are active and
  generate traffic — keep thread counts reasonable.

## Authors

- **Mert Ali Bağlıoğlu** ([@MertTheMad](https://github.com/MertTheMad)) — core infrastructure, CLI, port scanner, DNS enumeration, wordlist generator, recon flow
- **Kemal Eren Koç** ([@Kemal61413](https://github.com/Kemal61413)) — reporter, web fuzzer, hash identifier, subdomain finder, HTTP analyzer, recon aggregation, documentation

## License

[MIT](LICENSE)
