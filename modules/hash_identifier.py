"""Identify likely hash types from format, length and character set."""

from __future__ import annotations

import re
import sys
import time
from typing import Any

from rich.console import Console
from rich.table import Table

# (name, regex, hashcat mode, confidence). Prefixed formats are unambiguous.
PREFIXED: list[tuple[str, str, int | None, str]] = [
    ("bcrypt", r"^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$", 3200, "high"),
    ("Argon2", r"^\$argon2(id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$\S+$", 34000, "high"),
    ("MD5 crypt", r"^\$1\$[./0-9A-Za-z]{0,8}\$[./0-9A-Za-z]{22}$", 500, "high"),
    ("Apache APR1-MD5", r"^\$apr1\$[./0-9A-Za-z]{0,8}\$[./0-9A-Za-z]{22}$", 1600, "high"),
    ("SHA-256 crypt", r"^\$5\$(rounds=\d+\$)?[./\w]{0,16}\$[./0-9A-Za-z]{43}$", 7400, "high"),
    ("SHA-512 crypt", r"^\$6\$(rounds=\d+\$)?[./\w]{0,16}\$[./0-9A-Za-z]{86}$", 1800, "high"),
    ("yescrypt", r"^\$y\$\S+\$\S+\$\S+$", None, "high"),
    ("phpass (WordPress/phpBB)", r"^\$[PH]\$[./0-9A-Za-z]{31}$", 400, "high"),
    ("Django PBKDF2-SHA256", r"^pbkdf2_sha256\$\d+\$\S+\$\S+$", 10000, "high"),
    ("Kerberos 5 TGS-REP etype 23", r"^\$krb5tgs\$23\$\S+$", 13100, "high"),
    ("Kerberos 5 TGS-REP etype 17", r"^\$krb5tgs\$17\$\S+$", 19600, "high"),
    ("Kerberos 5 TGS-REP etype 18", r"^\$krb5tgs\$18\$\S+$", 19700, "high"),
    ("Kerberos 5 AS-REP etype 23", r"^\$krb5asrep\$23\$\S+$", 18200, "high"),
    ("NetNTLMv2", r"^[^:]+::[^:]*:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+$", 5600, "high"),
    ("NetNTLMv1", r"^[^:]+::[^:]*:[0-9a-fA-F]{48}:[0-9a-fA-F]{48}:[0-9a-fA-F]{16}$", 5500, "high"),
    ("MySQL 4.1+", r"^\*[0-9A-Fa-f]{40}$", 300, "high"),
]

# Raw hex digests: the length narrows it down, but several algorithms share one.
HEX_BY_LENGTH: dict[int, list[tuple[str, int | None, str]]] = {
    8: [("CRC32", 11500, "low")],
    16: [("MySQL 3.23", 200, "medium"), ("Half MD5", 5100, "low")],
    32: [("MD5", 0, "medium"), ("NTLM", 1000, "medium"), ("MD4", 900, "low"), ("LM", 3000, "low")],
    40: [("SHA-1", 100, "medium"), ("RIPEMD-160", 6000, "low")],
    56: [("SHA-224", 1300, "medium"), ("SHA3-224", 17300, "low")],
    64: [("SHA-256", 1400, "medium"), ("SHA3-256", 17400, "low"), ("Keccak-256", 17800, "low")],
    96: [("SHA-384", 10800, "medium"), ("SHA3-384", 17500, "low")],
    128: [
        ("SHA-512", 1700, "medium"),
        ("SHA3-512", 17600, "low"),
        ("BLAKE2b-512", 600, "low"),
        ("Whirlpool", 6100, "low"),
    ],
}

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


class HashIdentifier:
    """Guess the algorithm behind a hash string without any external service."""

    def __init__(self, hash_str: str) -> None:
        self.hash_str = hash_str.strip()

    def _charset(self) -> str:
        """Classify the character set of the input."""
        if HEX_RE.match(self.hash_str):
            return "hex"
        if B64_RE.match(self.hash_str):
            return "base64"
        return "mixed"

    def _identify(self) -> list[dict[str, Any]]:
        """Return candidate hash types, most likely first."""
        for name, pattern, mode, confidence in PREFIXED:
            if re.match(pattern, self.hash_str):
                return [{"type": name, "hashcat_mode": mode, "confidence": confidence}]
        if HEX_RE.match(self.hash_str):
            return [
                {"type": name, "hashcat_mode": mode, "confidence": confidence}
                for name, mode, confidence in HEX_BY_LENGTH.get(len(self.hash_str), [])
            ]
        return []

    def run(self) -> dict:
        """Analyze the hash and return the standard result dict."""
        start = time.perf_counter()
        result: dict[str, Any] = {
            "module": "hash_identifier",
            "target": self.hash_str,
            "status": "success",
            "results": [],
            "meta": {},
            "error": None,
        }
        if not self.hash_str:
            result.update(status="error", error="Empty hash string")
        else:
            result["results"] = self._identify()
        result["meta"] = {
            "elapsed": round(time.perf_counter() - start, 4),
            "length": len(self.hash_str),
            "charset": self._charset() if self.hash_str else None,
        }
        return result


def print_result(result: dict) -> None:
    """Pretty-print a hash_identifier result with rich."""
    console = Console()
    meta = result["meta"]
    console.print(
        f"[bold cyan]Hash:[/] {result['target']}  "
        f"[dim](length {meta['length']}, {meta['charset']})[/]"
    )
    if result["error"]:
        console.print(f"[red]✘ {result['error']}[/]")
        return
    if not result["results"]:
        console.print("[yellow]No known hash format matched.[/]")
        return
    colors = {"high": "green", "medium": "yellow", "low": "dim"}
    table = Table(header_style="bold magenta")
    for col in ("Type", "Hashcat mode", "Confidence"):
        table.add_column(col)
    for item in result["results"]:
        color = colors[item["confidence"]]
        mode = item["hashcat_mode"]
        table.add_row(
            item["type"],
            "-" if mode is None else str(mode),
            f"[{color}]{item['confidence']}[/]",
        )
    console.print(table)


if __name__ == "__main__":
    # Usage: python -m modules.hash_identifier <hash> [<hash> ...]
    demo = [
        "5f4dcc3b5aa765d61d8327deb882cf99",
        "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
        "$2a$05$LhayLxezLhK1LhWvKxCyLOj0j1u.Kj0jZ0pEmm134uzrQlFvQJLF6",
    ]
    for value in sys.argv[1:] or demo:
        print_result(HashIdentifier(value).run())
        print()
