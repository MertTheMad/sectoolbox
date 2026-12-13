"""SecToolbox CLI — tüm modülleri komut satırından çalıştırır."""
import argparse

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
    """Alt komutları tanımlar."""
    parser = argparse.ArgumentParser(prog="sectoolbox", description="Recon & bilgi toplama araç kutusu")
    sub = parser.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("scan", help="TCP port taraması")
    sp.add_argument("-t", "--target", required=True)
    sp.add_argument("-p", "--ports", default="1-1024")

    sp = sub.add_parser("recon", help="Otomatik keşif")
    sp.add_argument("-t", "--target", required=True)
    sp.add_argument("-p", "--ports", default="1-1024")

    sp = sub.add_parser("wordlist", help="Wordlist üret")
    sp.add_argument("-k", "--keywords", required=True)
    sp.add_argument("-o", "--output")

    sp = sub.add_parser("dnsenum", help="DNS kayıtları")
    sp.add_argument("-d", "--domain", required=True)

    sp = sub.add_parser("fuzz", help="Web fuzzing (B)")
    sp.add_argument("-u", "--url", required=True)
    sp.add_argument("-w", "--wordlist", required=True)

    sp = sub.add_parser("hashid", help="Hash tespiti (B)")
    sp.add_argument("-s", "--hash", required=True)

    sp = sub.add_parser("subdomain", help="Subdomain keşfi (B)")
    sp.add_argument("-d", "--domain", required=True)

    sp = sub.add_parser("httphdr", help="HTTP başlık analizi (B)")
    sp.add_argument("-u", "--url", required=True)

    for sp in sub.choices.values():
        sp.add_argument("--json", help="Sonucu JSON'a kaydet")
    return parser


def dispatch(args) -> dict:
    """Komuta göre ilgili modülü çağırır, standart sözlüğü döndürür."""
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
    """Standart sözlüğü ekrana özetler (tüm modüller için)."""
    color = "green" if result["status"] == "success" else "red"
    console.print(f"\n[bold cyan]{result['module']}[/bold cyan]  hedef: {result['target']}  "
                  f"durum: [{color}]{result['status']}[/{color}]  "
                  f"süre: {result['meta'].get('elapsed', 0)}s  sonuç: {len(result['results'])}")
    if result["error"]:
        console.print(f"[red]Hata: {result['error']}[/red]")
    for row in result["results"][:20]:
        text = "  ".join(str(v) for v in row.values()) if isinstance(row, dict) else str(row)
        console.print(f"  [green]{text}[/green]")


def main() -> None:
    show_banner()
    args = build_parser().parse_args()
    try:
        result = dispatch(args)
    except ImportError:
        console.print("[red]Bu modül henüz repoda yok (B tarafı eklememiş olabilir).[/red]")
        return
    render(result)
    if args.json:
        Reporter([result]).to_json(args.json)
        console.print(f"[dim]JSON kaydedildi: {args.json}[/dim]")


if __name__ == "__main__":
    main()