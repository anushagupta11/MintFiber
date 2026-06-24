# MintFiber

Advanced Web Enumeration and Security Scanner designed for Ethical Hackers and Penetration Testers.

# 🚨 MintFiber v3.0 — Advanced Web Enumeration & Security Scanner

> **Crafted by:** [Anusha Gupta](https://github.com/anushagupta11) & [Avik Samanta](https://github.com/avik-root)

---

## 🚀 What is MintFiber?

**MintFiber** is your go-to command-line toolkit for comprehensive web reconnaissance and vulnerability scanning. It blends deep subdomain discovery with real-time threat detection and is tailor-made for:

- 🛡️ Ethical Hackers
- 🕵️‍♀️ Penetration Testers
- 🔍 Bug Bounty Hunters

---

## ⚙️ Key Features

### 🌐 Subdomain Enumeration (3 sources)
- **crt.sh** — Certificate transparency logs
- **Wayback Machine** — Historical URL archive
- **HackerTarget** — Free DNS search API
- Automatically filters wildcards and duplicates
- Sources run in parallel for speed

### 🔐 Vulnerability Scanners
| Scanner | What It Checks |
|---------|----------------|
| **Clickjacking** | Missing `X-Frame-Options`, CSP `frame-ancestors`, and meta tag fallback |
| **XSS** | Reflected payloads across multiple parameters (`q`, `search`, `id`, etc.) with multiple test vectors |
| **CSRF** | Forms missing anti-CSRF tokens + session cookies without `SameSite` attribute |
| **Open Redirect** | Common redirect parameters (`next`, `url`, `goto`, etc.) pointing to external domains |
| **Security Headers** | Audits HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy |

### 🧠 Integrated Nmap Scanning
- Auto-detects `nmap` installation (no unsafe auto-install)
- **Light mode**: `nmap -Pn -sV --top-ports 100`
- **Heavy mode**: `nmap -Pn -sCV --script=vuln`

### 💾 Output & Reporting
- Dual output: structured `.json` + human-readable `.txt`
- Color-coded terminal output with per-subdomain progress
- Summary table at scan completion
- Scan duration tracking

### 🎨 Terminal UI
- Built-in ASCII banner (no external dependencies like `figlet`/`lolcat`)
- Color-coded output using `colorama`
- Live progress counter: `[12/87] Scanning sub.example.com...`

### 🔀 Dual Mode
- **Interactive** — guided prompts when no arguments are given
- **CLI** — fully scriptable with command-line flags

---

## 📦 Installation

### 🔁 Clone the Repository
```bash
git clone https://github.com/anushagupta11/mintfiber.git
cd mintfiber
```

### 📜 Install Python Dependencies
```bash
pip install -r requirements.txt
```

### 🔧 Optional: Install Nmap
```bash
# Linux
sudo apt install nmap -y

# macOS
brew install nmap

# Windows — download from https://nmap.org/download.html
```

---

## 🚀 How to Use

### Interactive Mode
```bash
python MintFiber_v3.0.py
```
You'll be prompted for the domain, output file, nmap preference, and thread count.

### CLI Mode
```bash
# Quick scan
python MintFiber_v3.0.py -d example.com

# Full scan with nmap and custom output
python MintFiber_v3.0.py -d example.com -o report.txt --nmap heavy -t 10

# Suppress banner
python MintFiber_v3.0.py -d example.com --no-banner

# Show version
python MintFiber_v3.0.py --version
```

### CLI Flags
| Flag | Description |
|------|-------------|
| `-d, --domain` | Target domain (e.g., `example.com`) |
| `-o, --output` | Output file name (default: `<domain>_scan.txt`) |
| `-t, --threads` | Number of threads (default: 5) |
| `--nmap` | Run Nmap scans — `light` (top 100 ports) or `heavy` (vuln scripts) |
| `--no-banner` | Suppress the ASCII banner |
| `-v, --version` | Show version and exit |

---

## 📋 Sample Output

```text
══════════════════════════════════════════════════════════════════════
  Target: blog.example.com
──────────────────────────────────────────────────────────────────────
  Clickjacking   : Vulnerable
  XSS            : Potentially Vulnerable (reflected in: q=<xss_mf_test>)
  CSRF           : Not Vulnerable
  Open Redirect  : Not Found
──────────────────────────────────────────────────────────────────────
  Security Headers:
    HSTS                           : Missing
    CSP                            : Missing
    X-Content-Type-Options         : Present
    X-Frame-Options                : Missing
    Referrer-Policy                : Present
    Permissions-Policy             : Missing
    X-XSS-Protection (legacy)     : Present
══════════════════════════════════════════════════════════════════════
```

---

## 👩‍💻 Developer Info

| Name         | GitHub                                            | LinkedIn                                                        |
| ------------ | ------------------------------------------------- | --------------------------------------------------------------- |
| Anusha Gupta | [anushagupta11](https://github.com/anushagupta11) | [Anusha Gupta](https://www.linkedin.com/in/anusha-gupta-735826284/) |
| Avik Samanta | [avik-root](https://github.com/avik-root)         | [Avik Samanta](https://www.linkedin.com/in/avik-samanta-root/)     |

---

## 📜 License
**MIT License** © 2025 MintFiber Team

> _"Scan smart. Stay ahead. Use MintFiber."_
