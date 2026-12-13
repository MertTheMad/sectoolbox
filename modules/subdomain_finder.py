"""Passive subdomain discovery from certificate transparency logs.

crt.sh is the primary source; CertSpotter is used as a fallback when crt.sh fails.
"""

from __future__ import annotations

import re
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import requests
from rich.console import Console
from rich.table import Table

CRT_SH_URL = "https://crt.sh/"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
USER_AGENT = "SecToolbox-SubdomainFinder/1.0"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")


class SubdomainFinder:
    """Collect subdomains of a domain from CT logs and resolve them to IPs."""

    timeout: float = 30.0
    retries: int = 2
    certspotter_pages: int = 3
    resolve: bool = True
    resolve_threads: int = 20

    def __init__(self, domain: str) -> None:
        domain = domain.strip().lower()
        domain = re.sub(r"^[a-z]+://", "", domain).split("/")[0].split(":")[0]
        self.domain = domain.removeprefix("*.").removeprefix("www.")

    def _query_crtsh(self) -> list[dict[str, Any]]:
        """Fetch certificate entries from crt.sh, retrying on transient failures."""
        params = {"q": f"%.{self.domain}", "output": "json"}
        headers = {"User-Agent": USER_AGENT}
        reason = "unknown error"
        for attempt in range(1, self.retries + 1):
            try:
                resp = requests.get(CRT_SH_URL, params=params, headers=headers,
                                    timeout=self.timeout)
                resp.raise_for_status()
                return resp.json()
            except requests.HTTPError as exc:
                reason = f"HTTP {exc.response.status_code}"
            except (requests.RequestException, ValueError) as exc:
                reason = type(exc).__name__
            if attempt < self.retries:
                time.sleep(2 * attempt)
        raise RuntimeError(f"crt.sh unavailable after {self.retries} attempts ({reason})")

    def _query_certspotter(self) -> list[dict[str, Any]]:
        """Fetch unexpired certificates from CertSpotter in crt.sh-compatible shape."""
        params = {"domain": self.domain, "include_subdomains": "true", "expand": "dns_names"}
        headers = {"User-Agent": USER_AGENT}
        entries: list[dict[str, Any]] = []
        for _ in range(self.certspotter_pages):
            try:
                resp = requests.get(CERTSPOTTER_URL, params=params, headers=headers,
                                    timeout=self.timeout)
                resp.raise_for_status()
                page = resp.json()
            except requests.HTTPError as exc:
                code = exc.response.status_code
                reason = "rate limited" if code == 429 else f"HTTP {code}"
                if entries:
                    break
                raise RuntimeError(f"CertSpotter unavailable ({reason})") from exc
            except (requests.RequestException, ValueError) as exc:
                if entries:
                    break
                raise RuntimeError(f"CertSpotter unavailable ({type(exc).__name__})") from exc
            entries += [
                {"not_before": item.get("not_before", ""),
                 "name_value": "\n".join(item.get("dns_names", []))}
                for item in page
            ]
            if not page or "next" not in resp.links:
                break
            params["after"] = page[-1]["id"]
        return entries

    def _collect(self) -> tuple[list[dict[str, Any]], str, str]:
        """Query crt.sh, falling back to CertSpotter; return entries, source and note."""
        try:
            return self._query_crtsh(), "crt.sh", ""
        except RuntimeError as crt_error:
            try:
                return self._query_certspotter(), "certspotter", str(crt_error)
            except RuntimeError as cs_error:
                raise RuntimeError(f"{crt_error}; {cs_error}") from cs_error

    def _extract(self, entries: list[dict[str, Any]]) -> dict[str, str]:
        """Map each unique subdomain to the earliest certificate date seen."""
        found: dict[str, str] = {}
        for entry in entries:
            first_seen = str(entry.get("not_before", ""))[:10]
            for name in str(entry.get("name_value", "")).splitlines():
                name = name.strip().lower().removeprefix("*.")
                if name != self.domain and not name.endswith(f".{self.domain}"):
                    continue
                if name not in found or (first_seen and first_seen < found[name]):
                    found[name] = first_seen
        return found

    @staticmethod
    def _resolve(host: str) -> str:
        """Return the IPv4 address of a host, or an empty string."""
        try:
            return socket.gethostbyname(host)
        except OSError:
            return ""

    def run(self) -> dict:
        """Run the lookup and return the standard result dict."""
        start = time.perf_counter()
        result: dict[str, Any] = {
            "module": "subdomain_finder", "target": self.domain, "status": "success",
            "results": [], "meta": {}, "error": None,
        }
        names: dict[str, str] = {}
        source, fallback_reason = "", ""
        if not DOMAIN_RE.match(self.domain):
            result.update(status="error", error=f"Invalid domain: {self.domain!r}")
        else:
            try:
                entries, source, fallback_reason = self._collect()
                names = self._extract(entries)
            except RuntimeError as exc:
                result.update(status="error", error=str(exc))

        hosts = sorted(names)
        ips = [""] * len(hosts)
        if hosts and self.resolve:
            with ThreadPoolExecutor(max_workers=self.resolve_threads) as pool:
                ips = list(pool.map(self._resolve, hosts))
        result["results"] = [
            {"subdomain": h, "ip": ip, "first_seen": names[h]} for h, ip in zip(hosts, ips)
        ]
        result["meta"] = {
            "elapsed": round(time.perf_counter() - start, 2),
            "source": source or None,
            "fallback_reason": fallback_reason or None,
            "total": len(hosts),
            "resolved": sum(bool(ip) for ip in ips),
        }
        return result


def print_result(result: dict) -> None:
    """Pretty-print a subdomain_finder result with rich."""
    console = Console()
    if result["error"]:
        console.print(f"[red]✘ {result['error']}[/]")
        return
    meta = result["meta"]
    if meta["fallback_reason"]:
        console.print(f"[yellow]⚠ {meta['fallback_reason']} — using {meta['source']}[/]")
    table = Table(title=f"Subdomains of {result['target']} ({meta['source']})",
                  header_style="bold magenta")
    for col in ("Subdomain", "IP", "First seen"):
        table.add_column(col)
    for item in result["results"]:
        ip = f"[green]{item['ip']}[/]" if item["ip"] else "[dim]unresolved[/]"
        table.add_row(item["subdomain"], ip, item["first_seen"])
    console.print(table)
    console.print(f"[dim]{meta['total']} subdomains · {meta['resolved']} resolved · "
                  f"{meta['elapsed']}s[/]")


if __name__ == "__main__":
    # Usage: python -m modules.subdomain_finder <domain>
    if len(sys.argv) != 2:
        print("Usage: python -m modules.subdomain_finder <domain>")
        sys.exit(1)
    print_result(SubdomainFinder(sys.argv[1]).run())
