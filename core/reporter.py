"""Collects module results and exports them as JSON, Markdown and a console summary."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

REQUIRED_KEYS = ("module", "target", "status", "results", "meta", "error")
MAX_ROWS = 10


class Reporter:
    """Turns a list of standard module result dicts into reports."""

    def __init__(self, results: list) -> None:
        self.results: list[dict[str, Any]] = [self._normalize(r) for r in results]
        self.generated_at = datetime.now().isoformat(timespec="seconds")
        self.console = Console()

    @staticmethod
    def _normalize(result: dict[str, Any]) -> dict[str, Any]:
        """Fill missing standard keys so malformed results do not crash reporting."""
        data = {key: result.get(key) for key in REQUIRED_KEYS}
        data["module"] = data["module"] or "unknown"
        data["status"] = data["status"] or "error"
        data["results"] = data["results"] or []
        data["meta"] = data["meta"] or {}
        return data

    @staticmethod
    def _columns(findings: list[dict[str, Any]]) -> list[str]:
        """Return the union of finding keys, preserving first-seen order."""
        columns: list[str] = []
        for item in findings:
            for key in item:
                if key not in columns:
                    columns.append(key)
        return columns

    def _summary(self) -> dict[str, int]:
        """Count modules, failures and total findings."""
        return {
            "modules": len(self.results),
            "errors": sum(r["status"] != "success" for r in self.results),
            "findings": sum(len(r["results"]) for r in self.results),
        }

    def to_json(self, path: str) -> None:
        """Write the full report, with a summary header, as JSON."""
        report = {
            "tool": "SecToolbox",
            "generated_at": self.generated_at,
            "summary": self._summary(),
            "modules": self.results,
        }
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(report, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )

    def to_markdown(self, path: str) -> None:
        """Write a human-readable Markdown report."""
        s = self._summary()
        lines = [
            "# SecToolbox Report",
            "",
            f"**Generated:** {self.generated_at}  ",
            f"**Modules:** {s['modules']} · **Findings:** {s['findings']}"
            f" · **Errors:** {s['errors']}",
            "",
            "## Summary",
            "",
            "| Module | Target | Status | Findings | Elapsed (s) |",
            "|---|---|---|---|---|",
        ]
        for r in self.results:
            lines.append(
                f"| {r['module']} | {_md(r['target'])} | {r['status']} "
                f"| {len(r['results'])} | {r['meta'].get('elapsed', '-')} |"
            )
        for r in self.results:
            lines += ["", f"## {r['module']} — `{r['target']}`", ""]
            if r["error"]:
                lines.append(f"> **Error:** {_md(r['error'])}")
                continue
            if not r["results"]:
                lines.append("_No findings._")
                continue
            cols = self._columns(r["results"])
            lines.append("| " + " | ".join(cols) + " |")
            lines.append("|" + "---|" * len(cols))
            for item in r["results"]:
                lines.append("| " + " | ".join(_md(item.get(c, "")) for c in cols) + " |")
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def print_summary(self) -> None:
        """Print a colored overview table plus a findings table per module."""
        overview = Table(title="SecToolbox — Scan Summary", header_style="bold cyan")
        for col in ("Module", "Target", "Status", "Findings", "Elapsed"):
            overview.add_column(col, justify="right" if col in ("Findings", "Elapsed") else "left")
        for r in self.results:
            ok = r["status"] == "success"
            overview.add_row(
                r["module"],
                str(r["target"]),
                "[green]✔ success[/]" if ok else "[red]✘ error[/]",
                str(len(r["results"])),
                f"{r['meta'].get('elapsed', 0):.2f}s",
            )
        self.console.print(overview)

        for r in self.results:
            if r["error"]:
                self.console.print(Panel(str(r["error"]), title=r["module"], border_style="red"))
                continue
            if not r["results"]:
                continue
            cols = self._columns(r["results"])
            table = Table(title=f"{r['module']} findings", header_style="bold magenta")
            for col in cols:
                table.add_column(col)
            for item in r["results"][:MAX_ROWS]:
                table.add_row(*(str(item.get(c, "")) for c in cols))
            self.console.print(table)
            hidden = len(r["results"]) - MAX_ROWS
            if hidden > 0:
                self.console.print(f"[dim]… {hidden} more in the full report[/]")

        s = self._summary()
        style = "green" if s["errors"] == 0 else "yellow"
        self.console.print(
            f"[bold {style}]{s['modules']} modules · {s['findings']} findings"
            f" · {s['errors']} errors[/]"
        )


def _md(value: Any) -> str:
    """Make a value safe for a Markdown table cell."""
    return str(value).replace("|", "\\|").replace("\n", " ")


if __name__ == "__main__":
    sample = [
        {
            "module": "hash_identifier",
            "target": "5f4dcc3b5aa765d61d8327deb882cf99",
            "status": "success",
            "results": [
                {"type": "MD5", "confidence": "high"},
                {"type": "NTLM", "confidence": "medium"},
            ],
            "meta": {"elapsed": 0.01},
            "error": None,
        },
        {
            "module": "web_fuzzer",
            "target": "http://127.0.0.1:8000",
            "status": "success",
            "results": [
                {"path": "/admin", "status": 403, "size": 512},
                {"path": "/robots.txt", "status": 200, "size": 87},
            ],
            "meta": {"elapsed": 3.4},
            "error": None,
        },
        {
            "module": "subdomain_finder",
            "target": "example.com",
            "status": "error",
            "results": [],
            "meta": {"elapsed": 10.0},
            "error": "crt.sh request timed out",
        },
    ]
    reporter = Reporter(sample)
    reporter.print_summary()
    reporter.to_json("reports/sample_report.json")
    reporter.to_markdown("reports/sample_report.md")
    print("Saved: reports/sample_report.json, reports/sample_report.md")
