"""Passive subdomain discovery from certificate transparency logs (crt.sh)."""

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
USER_AGENT = "SecToolbox-SubdomainFinder/1.0"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")


class SubdomainFinder:
    """Collect subdomains of a domain from crt.sh and resolve them to IPs."""

    timeout: float = 30.0
    retries: int = 3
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
        if not DOMAIN_RE.match(self.domain):
            result.update(status="error", error=f"Invalid domain: {self.domain!r}")
        else:
            try:
                names = self._extract(self._query_crtsh())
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
            "source": "crt.sh",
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
    table = Table(title=f"Subdomains of {result['target']} (crt.sh)",
                  header_style="bold magenta")
    for col in ("Subdomain", "IP", "First seen"):
        table.add_column(col)
    for item in result["results"]:
        ip = f"[green]{item['ip']}[/]" if item["ip"] else "[dim]unresolved[/]"
        table.add_row(item["subdomain"], ip, item["first_seen"])
    console.print(table)
    meta = result["meta"]
    console.print(f"[dim]{meta['total']} subdomains · {meta['resolved']} resolved · "
                  f"{meta['elapsed']}s[/]")


if __name__ == "__main__":
    # Usage: python -m modules.subdomain_finder <domain>
    if len(sys.argv) != 2:
        print("Usage: python -m modules.subdomain_finder <domain>")
        sys.exit(1)
    print_result(SubdomainFinder(sys.argv[1]).run())
