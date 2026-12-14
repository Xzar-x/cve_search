# cve-search

CTF-focused CVE & Exploit Search CLI built to replace noisy `nmap --script vulners.nse` walls of UUIDs with **up to one ranked candidate per open port** by default (`-n 1`).

## Why `cve-search`?

Running `nmap -sV --script vulners.nse` often dumps hundreds of `githubexploit` / `sploithound` UUIDs, out-of-range CVEs, and pure DoS issues. `cve-search` cuts through the noise by:

1. Normalizing Nmap service names, distro version strings (`8.2p1 Ubuntu 4ubuntu0.5` → `8.2p1`, `5.5.68-MariaDB` → `5.5.68`), CPE 2.2 → CPE 2.3, and vendor aliases (`igor_sysoev:nginx` → `f5:nginx`).
2. Querying hybrid sources **without requiring API keys**:
   - Local `searchsploit -j` (Exploit-DB & Metasploit references)
   - NIST NVD API v2 (with rate limiting)
   - CIRCL Vulnerability Lookup (`fkie_nvd` + `cvelistv5`)
   - CISA KEV catalog (cached 24h in SQLite)
   - GitHub PoC repository search for top candidates
   - Optional Vulners API (`VULNERS_API_KEY`)
3. Strictly verifying version ranges against NVD `cpeMatch`, CVE JSON 5.1 `affected`, and Exploit-DB titles — discarding out-of-range mismatches.
4. Deduplicating by CVE / EDB ID and ranking findings for **CTF usefulness**: boosting RCE, Pre-Auth, Auth Bypass, PrivEsc, SQLi, LFI/Path Traversal, Exploit-DB, Metasploit, GitHub PoCs, and CISA KEV while penalizing/filtering pure DoS vulnerabilities.

---

## Requirements

- Python `>= 3.11`
- `nmap` (required only for `cve-search scan`)
- `searchsploit` (optional, recommended for offline & Exploit-DB matching)

---

## Installation

### Global CLI install via `pipx` (Recommended)

```bash
pipx install git+https://github.com/Xzar-x/cve_search.git
```

Or from a local clone:

```bash
git clone https://github.com/Xzar-x/cve_search.git
cd cve_search
pipx install -e .
```

### Local virtual environment

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

### Optional environment variables

| Variable | Effect |
| :--- | :--- |
| `NVD_API_KEY` | Increases NVD API rate limit from 4 to 40 requests / 30s |
| `CVE_SEARCH_GITHUB_TOKEN` | Dedicated GitHub token for PoC lookups without colliding with `gh` CLI (falls back to `GITHUB_TOKEN`) |
| `VULNERS_API_KEY` | Enables optional Vulners API queries |

---

## Usage

*(All CLI commands can also be invoked using the short alias `cve`, e.g. `cve scan 10.129.248.123`.)*

### 1. Live Nmap scan (`scan`)

By default, `cve-search scan <target>` runs Nmap with:

```text
nmap -sV -Pn -oX - -p- -T4 --min-rate 1500 -- <target>
```

```bash
# Default scan (-sV -Pn -p- --min-rate 1500 -T4), top 1 finding per port
cve-search scan 10.129.248.123

# Override ports, timing, or extra Nmap flags
cve-search scan 10.129.248.123 -p 22,80 -T 5
cve-search scan 10.129.248.123 -p 22,80 --nmap-args "--min-rate 1000 --open"

# Include lightweight NSE scripts (http-title, http-auth, http-headers, ssh-auth-methods)
cve-search scan 10.129.248.123 -p 22,80 --scripts

# Show up to 3 short summaries per port
cve-search scan 10.129.248.123 -p 22,80 -n 3 -v
```

*(Note: `--nmap-args` enforces a strict allowlist of safe Nmap flags — dangerous or conflicting flags such as `-iL`, `--script`, `--script-args`, `--stylesheet`, `-oN`, `-oG`, `-oA`, `-oS`, or `-oX <file>` are rejected because `cve-search` reads Nmap's XML stream from stdout via `-oX -`.)*

### 2. Parse existing Nmap XML or `stdin` (`parse` / smart dispatch)

```bash
# Explicit parse command
cve-search parse scan.xml -n 3 -v

# Detailed report with references and score breakdowns
cve-search parse scan.xml -vv

# Smart dispatch directly on .xml file or '-'
cve-search scan.xml
nmap 10.129.248.123 -T5 -sV -p 22,80 -oX - | cve-search -
```

### 3. Manual lookup (`lookup`)

```bash
cve-search lookup "OpenSSH 8.2p1" -n 3 -v
cve-search lookup "vsftpd 2.3.4" --offline -v
cve-search lookup --product nginx --version 1.24.0 --json
cve-search lookup CVE-2024-6387
```

### 4. Filtering, output & cache

```bash
# Only findings with public Exploit-DB / Metasploit / GitHub PoC / NVD Exploit refs
cve-search parse scan.xml --only-exploits --min-cvss 7.0

# Include DoS-only CVEs (filtered/penalized by default)
cve-search parse scan.xml --include-dos -n 3

# Offline CVE lookup (local searchsploit + SQLite cache only, no HTTP requests to CVE sources)
cve-search parse scan.xml --offline

# Clean JSON on stdout (progress/warnings go to stderr)
cve-search parse scan.xml --json > results.json

# Cache management (24h TTL)
cve-search cache stats
cve-search cache clear
```

---

## Key CLI Options

| Flag | Description |
| :--- | :--- |
| `-n, --top INT` | Number of top findings per port (default: `1`) |
| `-p, --ports TEXT` | Nmap port specification (default: `-p-`) |
| `-T, --timing INT` | Nmap timing template `0..5` (default: `4`) |
| `--nmap-args TEXT` | Extra allowlisted Nmap flags (overrides default `--min-rate`, `-T`, `-p-` if specified) |
| `--scripts` | Run lightweight NSE scripts (`http-title,http-auth,http-headers,ssh-auth-methods`) |
| `--nmap-timeout INT` | Nmap subprocess timeout in seconds (default: `300`) |
| `--min-cvss FLOAT` | Minimum CVSS base score filter |
| `--only-exploits` | Only return findings with a known public exploit or PoC |
| `--include-dos` | Include pure DoS vulnerabilities |
| `--offline` | Skip HTTP requests to online CVE/PoC sources (local `searchsploit` + SQLite cache only; `scan --offline` still runs Nmap) |
| `--no-cache` | Bypass SQLite cache |
| `-v, --verbose` | Show a short description, CVSS, version match, tags and a one-line preview per script |
| `-vv` | Show detailed panels with score breakdowns, links, references and full script output |
| `--json` | Emit clean JSON to `stdout` |

---

## Output Indicators & Security Notes

- **Compact reports** group services under each host address. The footer counts the displayed candidates per service, including repeated IDs across services.
- **Verbose reports** number candidates separately for each port when it has multiple results. Repeat `-v` or `--verbose` to see the detailed report.
- **Version and backport notes**
  - `✓` — the reported version matches an exact version or an affected range in the source data. A possible backport takes precedence in the compact view.
  - `Wersja niepotwierdzona` — the version match could not be verified against structured affected ranges.
  - `Zgodna tylko wersja główna i poboczna` — only the `major.minor` components match.
  - `możliwy backport` — the distribution package may already include backported security patches.
- **XML & terminal hardening:**
  - Nmap XML input is parsed with `defusedxml` to protect against XXE and XML entity expansion attacks.
  - ANSI escape sequences and stray control characters are stripped from untrusted Nmap banners, script outputs, and upstream descriptions before terminal rendering.
  - `--nmap-args` validates every token against a strict allowlist of safe Nmap options.
- **GitHub PoC safety:**
  - Public GitHub PoC repositories are unverified third-party code and may contain fake exploits or malware. Always review PoC source code before executing it (a reminder is also displayed in `-vv` output whenever GitHub PoCs are listed).

---

## Development & Tests

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -v
```

Default Nmap parameters (`DEFAULT_NMAP_PN`, `DEFAULT_NMAP_PORTS`, `DEFAULT_NMAP_TIMING`, `DEFAULT_NMAP_MIN_RATE`) can also be customized directly in `src/cve_search/config.py`.
