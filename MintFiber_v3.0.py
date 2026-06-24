#!/usr/bin/env python3
"""
MintFiber - Advanced Web Enumeration & Security Scanner
Version 3.0 - Production Release
Authors: Anusha Gupta & Avik Samanta (MINTFIRE)
"""

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Set
from urllib.parse import urlparse, quote

import requests
from bs4 import BeautifulSoup
from colorama import Fore, Style, init

init(autoreset=True)

# ─── Constants ────────────────────────────────────────────────────────────────

VERSION = "3.0"

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/125.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
    "Connection": "keep-alive",
}

TIMEOUT = 15
MAX_RETRIES = 3

# XSS payloads to test for reflection
XSS_PAYLOADS = [
    "<xss_mf_test>",
    '"><img src=x onerror=mf_xss_test>',
    "'-alert(1)-'",
    "<script>mf_xss</script>",
]

# Common parameter names where reflection may occur
XSS_PARAMS = ["q", "search", "query", "s", "keyword", "id", "page", "name", "input"]

# Common redirect parameter names
REDIRECT_PARAMS = ["redirect", "url", "next", "return", "redir", "goto", "returnTo", "redirect_uri", "continue"]

# Security headers to audit
SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS",
    "Content-Security-Policy": "CSP",
    "X-Content-Type-Options": "X-Content-Type-Options",
    "X-Frame-Options": "X-Frame-Options",
    "Referrer-Policy": "Referrer-Policy",
    "Permissions-Policy": "Permissions-Policy",
    "X-XSS-Protection": "X-XSS-Protection (legacy)",
}

# Session for connection pooling
session = requests.Session()
session.headers.update(HEADERS)


# ─── Banner ───────────────────────────────────────────────────────────────────

def print_banner():
    banner = f"""
{Fore.CYAN}███╗   ███╗██╗███╗   ██╗████████╗███████╗██╗██████╗ ███████╗██████╗ 
{Fore.CYAN}████╗ ████║██║████╗  ██║╚══██╔══╝██╔════╝██║██╔══██╗██╔════╝██╔══██╗
{Fore.CYAN}██╔████╔██║██║██╔██╗ ██║   ██║   █████╗  ██║██████╔╝█████╗  ██████╔╝
{Fore.CYAN}██║╚██╔╝██║██║██║╚██╗██║   ██║   ██╔══╝  ██║██╔══██╗██╔══╝  ██╔══██╗
{Fore.CYAN}██║ ╚═╝ ██║██║██║ ╚████║   ██║   ██║     ██║██████╔╝███████╗██║  ██║
{Fore.CYAN}╚═╝     ╚═╝╚═╝╚═╝  ╚═══╝   ╚═╝   ╚═╝     ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═╝
{Fore.YELLOW}{'═' * 75}
{Fore.WHITE}  Advanced Web Enumeration & Security Scanner  v{VERSION}
{Fore.YELLOW}{'═' * 75}
{Fore.GREEN}  Authors : Anusha Gupta & Avik Samanta   |   Team MINTFIRE
{Fore.CYAN}  GitHub  : https://github.com/anushagupta11/mintfiber
{Fore.MAGENTA}  License : MIT
{Fore.YELLOW}{'═' * 75}
"""
    print(banner)


# ─── HTTP Helpers ─────────────────────────────────────────────────────────────

def fetch_with_retry(url: str, allow_redirects: bool = True) -> Optional[requests.Response]:
    """GET a URL with exponential back-off on transient errors."""
    for attempt in range(MAX_RETRIES):
        try:
            resp = session.get(url, timeout=TIMEOUT, allow_redirects=allow_redirects)
            if resp.status_code == 200:
                return resp
            if resp.status_code in (429, 500, 502, 503, 504):
                time.sleep(2 ** attempt)
                continue
            return resp  # return non-200 so callers can inspect status
        except requests.RequestException:
            if attempt < MAX_RETRIES - 1:
                time.sleep(2 ** attempt)
            else:
                return None
    return None


# ─── Subdomain Enumeration ───────────────────────────────────────────────────

def get_root_domain(domain: str) -> str:
    """
    Extract the registrable root domain from a (sub)domain.
    e.g. 'testaspnet.vulnweb.com' → 'vulnweb.com'
         'vulnweb.com'            → 'vulnweb.com'
    Handles common multi-part TLDs like .co.uk, .com.au, etc.
    """
    parts = domain.rstrip(".").split(".")
    # Known two-part TLD suffixes (extend as needed)
    two_part_tlds = {
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "com.au", "net.au", "org.au",
        "co.in", "org.in", "net.in",
        "co.jp", "or.jp", "ne.jp",
        "com.br", "org.br",
        "co.za",
    }
    if len(parts) >= 3:
        maybe_tld = f"{parts[-2]}.{parts[-1]}"
        if maybe_tld in two_part_tlds:
            return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def crt_sh_enum(domain: str) -> Set[str]:
    """
    Enumerate subdomains via crt.sh certificate transparency logs.
    Tries to parse the response as JSON regardless of Content-Type,
    because crt.sh often returns JSON with a text/html content-type.
    """
    subs: Set[str] = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = fetch_with_retry(url)
        if resp and resp.status_code == 200:
            # crt.sh frequently returns JSON with Content-Type: text/html,
            # so always attempt JSON parsing first
            try:
                data = resp.json()
            except (json.JSONDecodeError, ValueError):
                # Truly not JSON — try scraping HTML as fallback
                data = None
                try:
                    soup = BeautifulSoup(resp.text, "html.parser")
                    for td in soup.find_all("td"):
                        text = td.get_text(strip=True).lower()
                        if text.endswith(domain) and "*" not in text:
                            for name in text.split("\n"):
                                name = name.strip()
                                if name and name.endswith(domain):
                                    subs.add(name)
                except Exception:
                    pass

            if data and isinstance(data, list):
                for entry in data:
                    name_value = entry.get("name_value", "")
                    for name in name_value.split("\n"):
                        name = name.strip().lower()
                        if name and "*" not in name and name.endswith(domain):
                            subs.add(name)
        elif resp:
            print(f"{Fore.YELLOW}  [!] crt.sh returned HTTP {resp.status_code}.{Style.RESET_ALL}")
        else:
            print(f"{Fore.YELLOW}  [!] crt.sh: could not connect.{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}  [X] crt.sh error: {e}{Style.RESET_ALL}")
    return subs


def wayback_enum(domain: str) -> Set[str]:
    """Enumerate subdomains via the Wayback Machine CDX API."""
    subs: Set[str] = set()
    url = (
        f"http://web.archive.org/cdx/search/cdx"
        f"?url=*.{domain}/*&output=json&fl=original&collapse=urlkey"
    )
    try:
        resp = fetch_with_retry(url)
        if resp and resp.status_code == 200:
            # Try JSON parsing regardless of content-type
            try:
                data = resp.json()
                for entry in data[1:]:  # skip header row
                    try:
                        hostname = urlparse(entry[0]).hostname
                        if hostname and hostname.endswith(domain):
                            subs.add(hostname.lower())
                    except Exception:
                        continue
            except (json.JSONDecodeError, ValueError):
                pass  # non-JSON response, skip
    except Exception as e:
        print(f"{Fore.RED}  [X] Wayback Machine error: {e}{Style.RESET_ALL}")
    return subs


def hackertarget_enum(domain: str) -> Set[str]:
    """Enumerate subdomains via the HackerTarget free API (gracefully degrades)."""
    subs: Set[str] = set()
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    try:
        resp = fetch_with_retry(url)
        if resp and resp.status_code == 200:
            text = resp.text.strip()
            if text and "error" not in text.lower() and "API count" not in text:
                for line in text.splitlines():
                    parts = line.split(",")
                    if parts:
                        hostname = parts[0].strip().lower()
                        if hostname and hostname.endswith(domain) and "*" not in hostname:
                            subs.add(hostname)
    except Exception as e:
        print(f"{Fore.RED}  [X] HackerTarget error: {e}{Style.RESET_ALL}")
    return subs


def alienvault_otx_enum(domain: str) -> Set[str]:
    """Enumerate subdomains via AlienVault OTX passive DNS (no API key needed)."""
    subs: Set[str] = set()
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    try:
        resp = fetch_with_retry(url)
        if resp and resp.status_code == 200:
            try:
                data = resp.json()
                for record in data.get("passive_dns", []):
                    hostname = record.get("hostname", "").strip().lower()
                    if hostname and hostname.endswith(domain) and "*" not in hostname:
                        subs.add(hostname)
            except (json.JSONDecodeError, ValueError):
                pass
    except Exception as e:
        print(f"{Fore.RED}  [X] AlienVault OTX error: {e}{Style.RESET_ALL}")
    return subs


def rapiddns_enum(domain: str) -> Set[str]:
    """Enumerate subdomains via RapidDNS.io (HTML scraping, no API key)."""
    subs: Set[str] = set()
    url = f"https://rapiddns.io/subdomain/{domain}?full=1#result"
    try:
        resp = fetch_with_retry(url)
        if resp and resp.status_code == 200:
            soup = BeautifulSoup(resp.text, "html.parser")
            table = soup.find("table", {"id": "table"})
            if table:
                for row in table.find_all("tr"):
                    cells = row.find_all("td")
                    if cells:
                        hostname = cells[0].get_text(strip=True).lower()
                        if hostname and hostname.endswith(domain) and "*" not in hostname:
                            subs.add(hostname)
    except Exception as e:
        print(f"{Fore.RED}  [X] RapidDNS error: {e}{Style.RESET_ALL}")
    return subs


def enumerate_subdomains(domain: str) -> List[str]:
    """
    Run all enumeration sources in parallel and merge results.
    If the input domain is itself a subdomain (e.g. testaspnet.vulnweb.com),
    also enumerate from the root domain (vulnweb.com) to find siblings.
    """
    root_domain = get_root_domain(domain)
    # Domains to search — always include the input; add root if different
    search_domains = [domain]
    if root_domain != domain:
        search_domains.append(root_domain)
        print(
            f"{Fore.YELLOW}  [i] Input is a subdomain — also searching root: "
            f"{root_domain}{Style.RESET_ALL}"
        )

    all_subs: Set[str] = set()
    sources = [
        ("crt.sh", crt_sh_enum),
        ("Wayback Machine", wayback_enum),
        ("HackerTarget", hackertarget_enum),
        ("AlienVault OTX", alienvault_otx_enum),
        ("RapidDNS", rapiddns_enum),
    ]

    # Build task list: each source × each search domain
    tasks = []
    for source_name, fn in sources:
        for d in search_domains:
            label = f"{source_name}" if d == domain else f"{source_name} ({d})"
            tasks.append((label, fn, d))

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        future_map = {pool.submit(fn, d): label for label, fn, d in tasks}
        for future in concurrent.futures.as_completed(future_map):
            source_label = future_map[future]
            try:
                found = future.result()
                if found:
                    print(f"{Fore.GREEN}  [✔] {source_label}: {len(found)} subdomains{Style.RESET_ALL}")
                    all_subs |= found
                else:
                    print(f"{Fore.YELLOW}  [–] {source_label}: 0 subdomains{Style.RESET_ALL}")
            except Exception as e:
                print(f"{Fore.RED}  [X] {source_label} failed: {e}{Style.RESET_ALL}")

    return sorted(all_subs)


# ─── Nmap Integration ────────────────────────────────────────────────────────

def check_nmap_installed() -> bool:
    return shutil.which("nmap") is not None


def run_nmap(subdomain: str, intensity: str = "light") -> Optional[str]:
    """Run an Nmap scan on a subdomain. Returns stdout or an error message."""
    if not check_nmap_installed():
        return "[!] Nmap is not installed — skipped."
    try:
        if intensity == "heavy":
            cmd = ["nmap", "-Pn", "-sCV", "--script=vuln", subdomain]
        else:
            cmd = ["nmap", "-Pn", "-sV", "--top-ports", "100", subdomain]

        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=300
        )
        return result.stdout if result.returncode == 0 else f"Nmap error: {result.stderr}"
    except subprocess.TimeoutExpired:
        return "[!] Nmap scan timed out (300 s limit)."
    except Exception as e:
        return f"[!] Nmap exception: {e}"


# ─── Vulnerability Scanners ──────────────────────────────────────────────────

def check_clickjacking(subdomain: str) -> str:
    """Check for Clickjacking by inspecting X-Frame-Options and CSP frame-ancestors."""
    try:
        resp = fetch_with_retry(f"http://{subdomain}")
        if not resp or resp.status_code != 200:
            return "Could not connect"

        headers = resp.headers

        # Check X-Frame-Options header
        xfo = headers.get("X-Frame-Options", "").lower()
        if xfo in ("deny", "sameorigin"):
            return "Not Vulnerable"

        # Check Content-Security-Policy header for frame-ancestors
        csp = headers.get("Content-Security-Policy", "")
        if "frame-ancestors" in csp:
            return "Not Vulnerable"

        # Check meta tag fallback
        soup = BeautifulSoup(resp.text, "html.parser")
        meta = soup.find("meta", {"http-equiv": "Content-Security-Policy"})
        if meta and "frame-ancestors" in meta.get("content", ""):
            return "Not Vulnerable"

        return "Vulnerable"
    except Exception as e:
        return f"Error: {e}"


def check_xss(subdomain: str) -> str:
    """
    Check for reflected XSS by injecting payloads into common query parameters
    and checking whether the payload appears unencoded in the response body.
    """
    try:
        reflected_on = []
        for param in XSS_PARAMS:
            for payload in XSS_PAYLOADS:
                url = f"http://{subdomain}/?{param}={quote(payload)}"
                try:
                    resp = session.get(url, timeout=TIMEOUT)
                except requests.RequestException:
                    continue

                if resp and payload in resp.text:
                    reflected_on.append(f"{param}={payload[:20]}")
                    break  # one hit per param is enough

        if reflected_on:
            return f"Potentially Vulnerable (reflected in: {', '.join(reflected_on[:3])})"
        return "Not Found"
    except Exception as e:
        return f"Error: {e}"


def check_csrf(subdomain: str) -> str:
    """
    Check for CSRF by verifying forms contain anti-CSRF tokens
    and session cookies have SameSite attributes.
    """
    try:
        resp = fetch_with_retry(f"http://{subdomain}")
        if not resp or resp.status_code != 200:
            return "Could not connect"

        soup = BeautifulSoup(resp.text, "html.parser")
        forms = soup.find_all("form")

        if not forms:
            return "No forms found"

        # Check if any form is missing a CSRF token
        csrf_keywords = ["csrf", "token", "nonce", "authenticity", "_token"]
        for form in forms:
            hidden_inputs = form.find_all("input", {"type": "hidden"})
            has_token = any(
                any(kw in inp.get("name", "").lower() for kw in csrf_keywords)
                for inp in hidden_inputs
            )
            if not has_token:
                # Also check for a meta csrf-token tag
                if not soup.find("meta", {"name": "csrf-token"}):
                    return "Vulnerable (missing CSRF token in form)"

        # Check SameSite attribute on session cookies via Set-Cookie header
        set_cookie_headers = resp.headers.get("Set-Cookie", "")
        if "session" in set_cookie_headers.lower():
            if "samesite" not in set_cookie_headers.lower():
                return "Vulnerable (session cookie missing SameSite)"

        return "Not Vulnerable"
    except Exception as e:
        return f"Error: {e}"


def check_open_redirect(subdomain: str) -> str:
    """
    Check for open redirect by injecting an external URL into common
    redirect parameters and seeing if the server issues a 3xx to it.
    """
    canary = "https://evil.example.com/redirected"
    try:
        for param in REDIRECT_PARAMS:
            url = f"http://{subdomain}/?{param}={quote(canary)}"
            try:
                resp = session.get(url, timeout=TIMEOUT, allow_redirects=False)
            except requests.RequestException:
                continue

            if resp and resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location", "")
                if "evil.example.com" in location:
                    return f"Vulnerable (param: {param})"

        return "Not Found"
    except Exception as e:
        return f"Error: {e}"


def check_security_headers(subdomain: str) -> Dict[str, str]:
    """
    Audit the response for common security headers.
    Returns a dict of header_name -> 'Present' | 'Missing'.
    """
    results: Dict[str, str] = {}
    try:
        resp = fetch_with_retry(f"http://{subdomain}")
        if not resp or resp.status_code != 200:
            return {name: "Could not connect" for name in SECURITY_HEADERS.values()}

        for header, display_name in SECURITY_HEADERS.items():
            results[display_name] = "Present" if header in resp.headers else "Missing"
    except Exception as e:
        results["Error"] = str(e)
    return results


# ─── Subdomain Processing ────────────────────────────────────────────────────

def process_subdomain(
    subdomain: str,
    index: int,
    total: int,
    nmap_intensity: Optional[str],
) -> Dict:
    """Scan a single subdomain and return a results dict."""
    print(
        f"{Fore.CYAN}  [{index}/{total}] Scanning {subdomain}...{Style.RESET_ALL}"
    )

    results: Dict = {
        "subdomain": subdomain,
        "clickjacking": check_clickjacking(subdomain),
        "xss": check_xss(subdomain),
        "csrf": check_csrf(subdomain),
        "open_redirect": check_open_redirect(subdomain),
        "security_headers": check_security_headers(subdomain),
        "nmap": None,
    }

    if nmap_intensity:
        results["nmap"] = run_nmap(subdomain, nmap_intensity)

    return results


# ─── Reporting ────────────────────────────────────────────────────────────────

def vuln_color(status: str) -> str:
    """Color-code a vulnerability status string."""
    low = status.lower()
    if "vulnerable" in low:
        return Fore.RED + status + Style.RESET_ALL
    if "not vulnerable" in low or "not found" in low or "present" in low:
        return Fore.GREEN + status + Style.RESET_ALL
    if "missing" in low:
        return Fore.YELLOW + status + Style.RESET_ALL
    return Fore.WHITE + status + Style.RESET_ALL


def format_report(result: Dict) -> str:
    """Build a human-readable text report for one subdomain."""
    lines = [
        f"{'=' * 70}",
        f"  Target: {result['subdomain']}",
        f"{'─' * 70}",
        f"  Clickjacking   : {result['clickjacking']}",
        f"  XSS            : {result['xss']}",
        f"  CSRF           : {result['csrf']}",
        f"  Open Redirect  : {result['open_redirect']}",
        f"{'─' * 70}",
        f"  Security Headers:",
    ]
    for hdr_name, hdr_status in result.get("security_headers", {}).items():
        lines.append(f"    {hdr_name:30s} : {hdr_status}")

    if result.get("nmap"):
        lines.append(f"{'─' * 70}")
        lines.append(f"  Nmap Scan:")
        for nmap_line in result["nmap"].splitlines():
            lines.append(f"    {nmap_line}")

    lines.append(f"{'=' * 70}")
    return "\n".join(lines) + "\n"


def format_report_colored(result: Dict) -> str:
    """Build a color-coded report for terminal display."""
    lines = [
        f"{Fore.YELLOW}{'=' * 70}{Style.RESET_ALL}",
        f"  {Fore.WHITE}Target:{Style.RESET_ALL} {Fore.CYAN}{result['subdomain']}{Style.RESET_ALL}",
        f"{Fore.YELLOW}{'─' * 70}{Style.RESET_ALL}",
        f"  Clickjacking   : {vuln_color(result['clickjacking'])}",
        f"  XSS            : {vuln_color(result['xss'])}",
        f"  CSRF           : {vuln_color(result['csrf'])}",
        f"  Open Redirect  : {vuln_color(result['open_redirect'])}",
        f"{Fore.YELLOW}{'─' * 70}{Style.RESET_ALL}",
        f"  {Fore.WHITE}Security Headers:{Style.RESET_ALL}",
    ]
    for hdr_name, hdr_status in result.get("security_headers", {}).items():
        lines.append(f"    {hdr_name:30s} : {vuln_color(hdr_status)}")

    if result.get("nmap"):
        lines.append(f"{Fore.YELLOW}{'─' * 70}{Style.RESET_ALL}")
        lines.append(f"  {Fore.WHITE}Nmap Scan:{Style.RESET_ALL}")
        for nmap_line in result["nmap"].splitlines():
            lines.append(f"    {nmap_line}")

    lines.append(f"{Fore.YELLOW}{'=' * 70}{Style.RESET_ALL}")
    return "\n".join(lines) + "\n"


def print_summary_table(all_results: List[Dict]):
    """Print a compact summary table of all scanned subdomains."""
    print(f"\n{Fore.YELLOW}{'═' * 100}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}SCAN SUMMARY{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}{'═' * 100}{Style.RESET_ALL}")

    header = (
        f"  {'Subdomain':<40s} {'Clickjack':<14s} {'XSS':<14s} "
        f"{'CSRF':<14s} {'Open Redir':<14s}"
    )
    print(Fore.WHITE + header + Style.RESET_ALL)
    print(f"  {'─' * 96}")

    for r in all_results:
        # Truncate long statuses for the table
        def short(s: str, max_len: int = 12) -> str:
            return s[:max_len] if len(s) > max_len else s

        sub = r["subdomain"]
        if len(sub) > 38:
            sub = sub[:35] + "..."

        row = (
            f"  {sub:<40s} "
            f"{vuln_color(short(r['clickjacking'])):<24s} "
            f"{vuln_color(short(r['xss'])):<24s} "
            f"{vuln_color(short(r['csrf'])):<24s} "
            f"{vuln_color(short(r['open_redirect'])):<24s}"
        )
        print(row)

    print(f"{Fore.YELLOW}{'═' * 100}{Style.RESET_ALL}\n")


def save_results(all_results: List[Dict], output_file: str, domain: str, elapsed: float):
    """Write results to both .txt and .json output files."""
    txt_path = Path(output_file)
    json_path = txt_path.with_suffix(".json")

    # Write text report
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(f"MintFiber v{VERSION} Scan Report for {domain}\n")
        f.write(f"Scan completed: {time.ctime()}\n")
        f.write(f"Elapsed: {elapsed:.1f}s  |  Subdomains scanned: {len(all_results)}\n\n")
        for result in all_results:
            f.write(format_report(result))
            f.write("\n")

    # Write JSON report
    with open(json_path, "w", encoding="utf-8") as f:
        report_obj = {
            "tool": "MintFiber",
            "version": VERSION,
            "domain": domain,
            "scan_time": time.ctime(),
            "elapsed_seconds": round(elapsed, 1),
            "total_subdomains": len(all_results),
            "results": all_results,
        }
        json.dump(report_obj, f, indent=2, ensure_ascii=False)

    print(f"{Fore.GREEN}  [✔] Text report  → {txt_path}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}  [✔] JSON report  → {json_path}{Style.RESET_ALL}")


# ─── Core Scan Engine ────────────────────────────────────────────────────────

def run_scan(config: Dict):
    """
    Main scan pipeline. Accepts a config dict with keys:
        domain, output_file, nmap_intensity, threads, show_banner
    """
    domain = config["domain"]
    output_file = config["output_file"]
    nmap_intensity = config.get("nmap_intensity")
    threads = config.get("threads", 5)

    if config.get("show_banner", True):
        print_banner()

    # ── Enumerate ─────────────────────────────────────────────────────────
    print(f"{Fore.GREEN}[*] Enumerating subdomains for {Fore.WHITE}{domain}{Fore.GREEN}...{Style.RESET_ALL}")
    subdomains = enumerate_subdomains(domain)

    if not subdomains:
        print(f"{Fore.RED}[!] No subdomains discovered. Exiting.{Style.RESET_ALL}")
        return

    print(
        f"\n{Fore.YELLOW}[+] {len(subdomains)} unique subdomains found:{Style.RESET_ALL}"
    )
    for sub in subdomains:
        print(f"    {sub}")
    print()

    # ── Scan ──────────────────────────────────────────────────────────────
    total = len(subdomains)
    all_results: List[Dict] = []
    lock = threading.Lock()
    counter = {"done": 0}
    start_time = time.time()

    print(f"{Fore.CYAN}[*] Scanning with {threads} thread(s)...{Style.RESET_ALL}\n")

    def _scan_worker(sub: str, idx: int):
        result = process_subdomain(sub, idx, total, nmap_intensity)
        print(format_report_colored(result))
        with lock:
            all_results.append(result)
            counter["done"] += 1

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {
            executor.submit(_scan_worker, sub, i + 1): sub
            for i, sub in enumerate(subdomains)
        }
        for future in concurrent.futures.as_completed(futures):
            sub = futures[future]
            try:
                future.result()
            except Exception as e:
                print(f"{Fore.RED}  [X] Error scanning {sub}: {e}{Style.RESET_ALL}")

    elapsed = time.time() - start_time

    # ── Report ────────────────────────────────────────────────────────────
    # Sort results by subdomain for consistent output
    all_results.sort(key=lambda r: r["subdomain"])

    print_summary_table(all_results)
    save_results(all_results, output_file, domain, elapsed)

    print(
        f"\n{Fore.GREEN}[✔] Scan complete!  "
        f"{len(all_results)} subdomains scanned in {elapsed:.1f}s{Style.RESET_ALL}\n"
    )


# ─── Interactive Mode ────────────────────────────────────────────────────────

def run_interactive():
    """Prompt-based interactive mode for users who run without CLI args."""
    print_banner()

    domain = input(f"{Fore.GREEN}[?] Enter target domain (e.g. example.com): {Style.RESET_ALL}").strip().lower()
    if domain.startswith("http"):
        domain = urlparse(domain).hostname
        if not domain:
            print(f"{Fore.RED}[!] Invalid domain.{Style.RESET_ALL}")
            return
        print(f"{Fore.YELLOW}[!] Extracted domain: {domain}{Style.RESET_ALL}")

    output_file = input(f"{Fore.GREEN}[?] Output file name [{domain}_scan.txt]: {Style.RESET_ALL}").strip()
    if not output_file:
        output_file = f"{domain}_scan.txt"

    nmap_intensity = None
    nmap_choice = input(f"{Fore.GREEN}[?] Run Nmap scans? (y/n) [n]: {Style.RESET_ALL}").strip().lower()
    if nmap_choice in ("y", "yes"):
        if not check_nmap_installed():
            print(f"{Fore.RED}[!] Nmap is not installed. Skipping Nmap scans.{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}    Install from https://nmap.org/download.html{Style.RESET_ALL}")
        else:
            intensity = input(
                f"{Fore.GREEN}    Nmap intensity — light (top 100 ports) or heavy (vuln scripts) [light]: {Style.RESET_ALL}"
            ).strip().lower()
            nmap_intensity = intensity if intensity in ("light", "heavy") else "light"

    threads_input = input(f"{Fore.GREEN}[?] Number of threads [5]: {Style.RESET_ALL}").strip()
    try:
        threads = max(1, int(threads_input)) if threads_input else 5
    except ValueError:
        threads = 5

    run_scan({
        "domain": domain,
        "output_file": output_file,
        "nmap_intensity": nmap_intensity,
        "threads": threads,
        "show_banner": False,  # already shown above
    })


# ─── CLI Entry Point ─────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="MintFiber — Advanced Web Enumeration & Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python MintFiber_v3.0.py                           # Interactive mode\n"
            "  python MintFiber_v3.0.py -d example.com            # Quick scan\n"
            "  python MintFiber_v3.0.py -d example.com --nmap light -t 10\n"
            "  python MintFiber_v3.0.py -d example.com -o report.txt --nmap heavy\n"
        ),
    )
    parser.add_argument("-d", "--domain", help="Target domain (e.g. example.com)")
    parser.add_argument("-o", "--output", help="Output file for reports (default: <domain>_scan.txt)")
    parser.add_argument("-t", "--threads", type=int, default=5, help="Number of threads (default: 5)")
    parser.add_argument("--nmap", choices=["light", "heavy"], help="Run Nmap scans (light=top 100, heavy=vuln scripts)")
    parser.add_argument("--no-banner", action="store_true", help="Suppress the ASCII banner")
    parser.add_argument("-v", "--version", action="version", version=f"MintFiber v{VERSION}")

    args = parser.parse_args()

    # No domain supplied → interactive mode
    if not args.domain:
        run_interactive()
        return

    # CLI mode
    domain = args.domain.strip().lower()
    if domain.startswith("http"):
        domain = urlparse(domain).hostname
        if not domain:
            print(f"{Fore.RED}[!] Could not extract domain from URL.{Style.RESET_ALL}")
            sys.exit(1)
        print(f"{Fore.YELLOW}[!] Extracted domain: {domain}{Style.RESET_ALL}")

    output_file = args.output if args.output else f"{domain}_scan.txt"

    nmap_intensity = args.nmap
    if nmap_intensity and not check_nmap_installed():
        print(f"{Fore.RED}[!] Nmap is not installed. Skipping --nmap.{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}    Install from https://nmap.org/download.html{Style.RESET_ALL}")
        nmap_intensity = None

    run_scan({
        "domain": domain,
        "output_file": output_file,
        "nmap_intensity": nmap_intensity,
        "threads": max(1, args.threads),
        "show_banner": not args.no_banner,
    })


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{Fore.RED}[!] Interrupted by user. Exiting...{Style.RESET_ALL}")
        sys.exit(0)
