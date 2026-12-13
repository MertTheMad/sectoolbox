"""HTTP response header analysis: technology fingerprinting and security posture."""

from __future__ import annotations

import re
import sys
import time
from typing import Any

import requests
from rich.console import Console
from rich.table import Table

USER_AGENT = "SecToolbox-HttpAnalyzer/1.0"

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Enforces HTTPS (HSTS)",
    "Content-Security-Policy": "Mitigates XSS and injection",
    "X-Frame-Options": "Prevents clickjacking",
    "X-Content-Type-Options": "Stops MIME sniffing",
    "Referrer-Policy": "Limits referrer leakage",
    "Permissions-Policy": "Restricts browser features",
    "Cross-Origin-Opener-Policy": "Isolates browsing context",
}
TECH_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
                "X-Generator", "X-Drupal-Cache", "Via")
HEADER_SIGNATURES = {
    "CF-Ray": "Cloudflare",
    "X-Amz-Cf-Id": "Amazon CloudFront",
    "X-Vercel-Id": "Vercel",
    "X-GitHub-Request-Id": "GitHub Pages",
    "X-Varnish": "Varnish",
}
COOKIE_SIGNATURES = {
    "PHPSESSID": "PHP",
    "JSESSIONID": "Java (Servlet)",
    "ASP.NET_SessionId": "ASP.NET",
    "laravel_session": "Laravel",
    "csrftoken": "Django",
    "wordpress_": "WordPress",
}
GENERATOR_RE = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)
VERSION_RE = re.compile(r"\d+\.\d+")


class HttpAnalyzer:
    """Fetch a URL once and analyze its headers, technologies and cookies."""

    timeout: float = 10.0

    def __init__(self, url: str) -> None:
        url = url.strip()
        self.url = url if "://" in url else f"http://{url}"

    @staticmethod
    def _finding(category: str, name: str, value: str, note: str = "") -> dict[str, str]:
        """Build one finding with the module's uniform schema."""
        return {"category": category, "name": name, "value": value, "note": note}

    def _technologies(self, resp: requests.Response) -> list[dict[str, str]]:
        """Fingerprint server-side technologies from headers, cookies and HTML."""
        found = []
        for header in TECH_HEADERS:
            if header in resp.headers:
                value = resp.headers[header]
                note = "version disclosed" if VERSION_RE.search(value) else ""
                found.append(self._finding("technology", header, value, note))
        for header, tech in HEADER_SIGNATURES.items():
            if header in resp.headers:
                found.append(self._finding("technology", header, tech, "header signature"))
        for cookie in resp.cookies:
            for prefix, tech in COOKIE_SIGNATURES.items():
                if cookie.name.startswith(prefix):
                    found.append(self._finding("technology", f"Cookie {cookie.name}", tech,
                                               "cookie signature"))
        if "html" in resp.headers.get("Content-Type", ""):
            match = GENERATOR_RE.search(resp.text[:50_000])
            if match:
                found.append(self._finding("technology", "meta generator", match.group(1)))
        return found

    def _security(self, resp: requests.Response) -> list[dict[str, str]]:
        """Report each recommended security header as present or missing."""
        https = resp.url.startswith("https")
        found = []
        for header, purpose in SECURITY_HEADERS.items():
            if header in resp.headers:
                found.append(self._finding("security", header, "present", resp.headers[header]))
            else:
                note = purpose
                if header == "Strict-Transport-Security" and not https:
                    note += " (only applies over HTTPS)"
                found.append(self._finding("security", header, "missing", note))
        return found

    def _cookies(self, resp: requests.Response) -> list[dict[str, str]]:
        """Check Set-Cookie headers for Secure, HttpOnly and SameSite flags."""
        found = []
        for raw in resp.raw.headers.getlist("Set-Cookie"):
            name = raw.split("=", 1)[0].strip()
            attrs = raw.lower()
            missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in attrs]
            value = "ok" if not missing else "missing " + ", ".join(missing)
            found.append(self._finding("cookie", name, value))
        return found

    def run(self) -> dict:
        """Analyze the URL and return the standard result dict."""
        start = time.perf_counter()
        result: dict[str, Any] = {
            "module": "http_analyzer", "target": self.url, "status": "success",
            "results": [], "meta": {}, "error": None,
        }
        meta: dict[str, Any] = {}
        try:
            resp = requests.get(self.url, timeout=self.timeout,
                                headers={"User-Agent": USER_AGENT})
        except requests.RequestException as exc:
            result.update(status="error", error=f"Request failed ({type(exc).__name__})")
        else:
            security = self._security(resp)
            result["results"] = (
                self._technologies(resp) + security + self._cookies(resp)
                + [self._finding("header", k, v) for k, v in resp.headers.items()]
            )
            meta = {
                "status_code": resp.status_code,
                "final_url": resp.url,
                "redirects": [r.url for r in resp.history],
                "response_ms": round(resp.elapsed.total_seconds() * 1000),
                "security_score": f"{sum(f['value'] == 'present' for f in security)}"
                                  f"/{len(security)}",
            }
        result["meta"] = {"elapsed": round(time.perf_counter() - start, 2), **meta}
        return result


def print_result(result: dict) -> None:
    """Pretty-print an http_analyzer result with rich."""
    console = Console()
    if result["error"]:
        console.print(f"[red]✘ {result['error']}[/]")
        return
    meta = result["meta"]
    console.print(f"[bold cyan]{result['target']}[/] → {meta['final_url']} "
                  f"[bold]{meta['status_code']}[/] [dim]({meta['response_ms']} ms)[/]")
    for hop in meta["redirects"]:
        console.print(f"  [dim]redirect from {hop}[/]")

    by_cat: dict[str, list[dict[str, str]]] = {}
    for item in result["results"]:
        by_cat.setdefault(item["category"], []).append(item)

    tech = Table(title="Technologies", header_style="bold magenta")
    for col in ("Source", "Value", "Note"):
        tech.add_column(col)
    for t in by_cat.get("technology", []):
        note = f"[yellow]{t['note']}[/]" if t["note"] == "version disclosed" else t["note"]
        tech.add_row(t["name"], t["value"], note)
    console.print(tech if tech.row_count else "[dim]No technologies fingerprinted.[/]")

    sec = Table(title=f"Security headers — score {meta['security_score']}",
                header_style="bold magenta")
    for col in ("Header", "Status", "Detail"):
        sec.add_column(col, overflow="fold")
    for s in by_cat.get("security", []):
        mark = "[green]✔ present[/]" if s["value"] == "present" else "[red]✘ missing[/]"
        sec.add_row(s["name"], mark, s["note"])
    console.print(sec)

    for c in by_cat.get("cookie", []):
        color = "green" if c["value"] == "ok" else "yellow"
        console.print(f"  Cookie [bold]{c['name']}[/]: [{color}]{c['value']}[/]")
    console.print(f"[dim]{len(by_cat.get('header', []))} response headers captured "
                  f"(see JSON report) · {meta['elapsed']}s[/]")


if __name__ == "__main__":
    # Usage: python -m modules.http_analyzer <url>
    if len(sys.argv) != 2:
        print("Usage: python -m modules.http_analyzer <url>")
        print("Only analyze systems you own or are explicitly authorized to test.")
        sys.exit(1)
    print_result(HttpAnalyzer(sys.argv[1]).run())
