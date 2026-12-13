"""SecToolbox CLI — runs all modules from the command line."""
import argparse
import sys

from rich.console import Console

from core.banner import show_banner
from core.reporter import Reporter
from modules.port_scanner import PortScanner
from modules.wordlist_gen import WordlistGen
from modules.dns_enum import DnsEnum
from modules.recon import ReconOrchestrator
from modules.web_fuzzer import WebFuzzer
from modules.hash_identifier import HashIdentifier

console = Console()


def build_parser() -> argparse.ArgumentParser:
    """Defines the subcommands and their arguments."""
    parser = argparse.ArgumentParser(
        prog="sectoolbox",
        description="Reconnaissance & information gathering toolkit")
    sub = parser.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("scan", help="TCP port scan")
    sp.add_argument("-t", "--target", required=True)
    sp.add_argument("-p", "--ports", default="1-1024")

    sp = sub.add_parser("recon", help="Automated reconnaissance")
    sp.add_argument("-t", "--target", required=True)
    sp.add_argument("-p", "--ports", default="1-1024")

    sp = sub.add_parser("wordlist", help="Generate a wordlist")
    sp.add_argument("-k", "--keywords", required=True)
    sp.add_argument("-o", "--output")

    sp = sub.add_parser("dnsenum", help="DNS record enumeration")
    sp.add_argument("-d", "--domain", required=True)

    sp = sub.add_parser("fuzz", help="Web directory/endpoint fuzzing")
    sp.add_argument("-u", "--url", required=True)
    sp.add_argument("-w", "--wordlist", required=True)

    sp = sub.add_parser("hashid", help="Identify hash type")
    sp.add_argument("-s", "--hash", required=True)

    sp = sub.add_parser("subdomain", help="Subdomain discovery")
    sp.add_argument("-d", "--domain", required=True)

    sp = sub.add_parser("httphdr", help="HTTP header analysis")
    sp.add_argument("-u", "--url", required=True)

    for sp in sub.choices.values():
        sp.add_argument("--json", help="Save the result as JSON")
    return parser


def dispatch(args) -> dict:
    """Calls the right module for the command, returns the standard dict."""
    if args.command == "scan":
        return PortScanner(args.target, args.ports).run()
    if args.command == "recon":
        return ReconOrchestrator(args.target, args.ports).run()
    if args.command == "wordlist":
        return WordlistGen(args.keywords.split(","), {"output": args.output}).run()
    if args.command == "dnsenum":
        return DnsEnum(args.domain).run()
    if args.command == "fuzz":
        return WebFuzzer(args.url, args.wordlist).run()
    if args.command == "hashid":
        return HashIdentifier(args.hash).run()
    if args.command == "subdomain":
        from modules.subdomain_finder import SubdomainFinder
        return SubdomainFinder(args.domain).run()
    if args.command == "httphdr":
        from modules.http_analyzer import HttpAnalyzer
        return HttpAnalyzer(args.url).run()


def render(result: dict) -> None:
    """Prints a summary of the standard dict (works for every module)."""
    color = "green" if result["status"] == "success" else "red"
    elapsed = result["meta"].get("elapsed", 0)
    console.print(f"\n[bold cyan]{result['module']}[/bold cyan]  "
                  f"target: {result['target']}  "
                  f"status: [{color}]{result['status']}[/{color}]  "
                  f"time: {elapsed}s  results: {len(result['results'])}")
    if result["error"]:
        console.print(f"[red]Error: {result['error']}[/red]")
    for row in result["results"][:20]:
        text = "  ".join(str(v) for v in row.values()) if isinstance(row, dict) else str(row)
        console.print(f"  [green]{text}[/green]")


def main() -> None:
    show_banner()
    args = build_parser().parse_args()
    try:
        result = dispatch(args)
    except ImportError:
        console.print("[red]This module is not in the repo yet.[/red]")
        sys.exit(1)
    render(result)
    if args.json:
        Reporter([result]).to_json(args.json)
        console.print(f"[dim]JSON saved: {args.json}[/dim]")
    if result["status"] == "error":
        sys.exit(1)


if __name__ == "__main__":
    main()
