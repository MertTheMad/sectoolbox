"""Multithreaded directory/file discovery plus a security header audit."""

from __future__ import annotations

import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn
from rich.table import Table

INTERESTING_CODES = {200, 204, 301, 302, 307, 308, 401, 403, 405, 500}
SECURITY_HEADERS = {
    "Strict-Transport-Security": "Enforces HTTPS (HSTS)",
    "Content-Security-Policy": "Mitigates XSS and injection",
    "X-Frame-Options": "Prevents clickjacking",
    "X-Content-Type-Options": "Stops MIME sniffing",
}
USER_AGENT = "SecToolbox-WebFuzzer/1.0"
STATUS_COLORS = {2: "green", 3: "cyan", 4: "yellow", 5: "red"}


class WebFuzzer:
    """Brute-force paths from a wordlist and report interesting responses."""

    timeout: float = 5.0
    verbose: bool = True

    def __init__(self, target: str, wordlist: str, threads: int = 20) -> None:
        if "://" not in target:
            target = f"http://{target}"
        self.target = target.rstrip("/")
        self.wordlist = wordlist
        self.threads = max(1, threads)
        self.console = Console()
        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT
        adapter = HTTPAdapter(pool_connections=self.threads, pool_maxsize=self.threads)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

    def _load_words(self) -> list[str]:
        """Read unique, non-comment entries from the wordlist file."""
        lines = Path(self.wordlist).read_text(encoding="utf-8", errors="ignore").splitlines()
        words = (line.strip().lstrip("/") for line in lines)
        return list(dict.fromkeys(w for w in words if w and not w.startswith("#")))

    def _get(self, path: str) -> requests.Response:
        """Request a path without following redirects."""
        return self.session.get(
            f"{self.target}/{path}", timeout=self.timeout, allow_redirects=False
        )

    def _baseline(self) -> tuple[int, int]:
        """Fingerprint the response for a random missing path (soft-404 detection)."""
        resp = self._get(f"{uuid.uuid4().hex}.html")
        return resp.status_code, len(resp.content)

    def _audit_headers(self, resp: requests.Response) -> list[dict[str, Any]]:
        """List recommended security headers that the root page does not send."""
        missing = []
        for header, purpose in SECURITY_HEADERS.items():
            if header not in resp.headers:
                if header == "Strict-Transport-Security" and not self.target.startswith("https"):
                    purpose += " (only applies over HTTPS)"
                missing.append({
                    "finding": "missing_header", "value": header,
                    "status": "-", "size": "-", "detail": purpose,
                })
        return missing

    def _probe(self, word: str, baseline: tuple[int, int]) -> dict[str, Any] | None:
        """Request one path and return a finding if it looks real."""
        resp = self._get(word)
        size = len(resp.content)
        if resp.status_code not in INTERESTING_CODES:
            return None
        if (resp.status_code, size) == baseline:
            return None
        return {
            "finding": "path", "value": f"/{word}", "status": resp.status_code,
            "size": size, "detail": resp.headers.get("Location", ""),
        }

    def _log(self, progress: Progress, item: dict[str, Any]) -> None:
        """Print a discovered path above the progress bar."""
        color = STATUS_COLORS.get(item["status"] // 100, "white")
        arrow = f" → {item['detail']}" if item["detail"] else ""
        progress.console.print(
            f"  [{color}]{item['status']}[/]  {item['size']:>8} B  {item['value']}{arrow}"
        )

    def run(self) -> dict:
        """Run the scan and return the standard result dict."""
        start = time.perf_counter()
        result: dict[str, Any] = {
            "module": "web_fuzzer", "target": self.target, "status": "success",
            "results": [], "meta": {}, "error": None,
        }
        words: list[str] = []
        try:
            words = self._load_words()
            root = self._get("")
            baseline = self._baseline()
        except requests.RequestException as exc:
            result.update(status="error", error=f"Target unreachable ({type(exc).__name__})")
        except OSError as exc:
            result.update(status="error", error=f"Cannot read wordlist: {exc.strerror}")

        paths: list[dict[str, Any]] = []
        failed = 0
        if result["status"] == "success":
            with Progress(
                TextColumn("[cyan]Fuzzing"), BarColumn(), MofNCompleteColumn(),
                console=self.console, transient=True, disable=not self.verbose,
            ) as progress:
                task = progress.add_task("fuzz", total=len(words))
                with ThreadPoolExecutor(max_workers=self.threads) as pool:
                    futures = [pool.submit(self._probe, w, baseline) for w in words]
                    for future in as_completed(futures):
                        progress.advance(task)
                        try:
                            item = future.result()
                        except requests.RequestException:
                            failed += 1
                            continue
                        if item:
                            paths.append(item)
                            if self.verbose:
                                self._log(progress, item)
            paths.sort(key=lambda i: (i["status"], i["value"]))
            result["results"] = paths + self._audit_headers(root)

        result["meta"] = {
            "elapsed": round(time.perf_counter() - start, 2),
            "requests": len(words),
            "failed_requests": failed,
            "threads": self.threads,
        }
        return result


def print_result(result: dict) -> None:
    """Pretty-print a web_fuzzer result with rich."""
    console = Console()
    if result["error"]:
        console.print(f"[red]✘ {result['error']}[/]")
        return
    paths = [r for r in result["results"] if r["finding"] == "path"]
    headers = [r for r in result["results"] if r["finding"] == "missing_header"]

    table = Table(title=f"Discovered paths — {result['target']}", header_style="bold magenta")
    for col in ("Status", "Size", "Path", "Redirect"):
        table.add_column(col, justify="right" if col == "Size" else "left")
    for p in paths:
        color = STATUS_COLORS.get(p["status"] // 100, "white")
        table.add_row(f"[{color}]{p['status']}[/]", str(p["size"]), p["value"], p["detail"])
    console.print(table)

    if headers:
        console.print("[bold yellow]Missing security headers:[/]")
        for h in headers:
            console.print(f"  [yellow]✘[/] {h['value']} [dim]— {h['detail']}[/]")
    else:
        console.print("[green]✔ All audited security headers present[/]")
    meta = result["meta"]
    console.print(
        f"[dim]{meta['requests']} requests · {meta['failed_requests']} failed · "
        f"{meta['threads']} threads · {meta['elapsed']}s[/]"
    )


if __name__ == "__main__":
    # Usage: python -m modules.web_fuzzer <target_url> <wordlist> [threads]
    if len(sys.argv) < 3:
        print("Usage: python -m modules.web_fuzzer <target_url> <wordlist> [threads]")
        print("Only scan systems you own or are explicitly authorized to test.")
        sys.exit(1)
    fuzzer = WebFuzzer(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 20)
    print_result(fuzzer.run())
