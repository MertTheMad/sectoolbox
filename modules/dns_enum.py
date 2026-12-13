"""DNS enumeration — domain'in DNS kayıtlarını çeker (A, AAAA, MX, NS, TXT, CNAME)."""
import socket
import time

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]


class DnsEnum:
    """Verilen domain'in DNS kayıtlarını çeker."""

    def __init__(self, domain: str) -> None:
        self.domain = domain

    def _query_dnspython(self) -> list:
        """dnspython ile tüm kayıt türlerini sorgular."""
        records = []
        for rtype in RECORD_TYPES:
            try:
                for rdata in dns.resolver.resolve(self.domain, rtype):
                    records.append({"type": rtype, "value": str(rdata)})
            except Exception:
                continue
        return records

    def _query_socket(self) -> list:
        """dnspython yoksa socket ile sadece A/AAAA alır."""
        records = []
        try:
            for info in socket.getaddrinfo(self.domain, None):
                ip = info[4][0]
                record = {"type": "AAAA" if ":" in ip else "A", "value": ip}
                if record not in records:
                    records.append(record)
        except OSError:
            pass
        return records

    def run(self) -> dict:
        """Sorguyu çalıştırır, standart sonuç sözlüğü döndürür."""
        start = time.time()
        results, error, status = [], None, "success"
        try:
            results = self._query_dnspython() if HAS_DNSPYTHON else self._query_socket()
            if not results:
                status, error = "error", "Kayıt bulunamadı veya domain çözülemedi."
        except Exception as exc:
            status, error = "error", str(exc)
        return {
            "module": "dns_enum",
            "target": self.domain,
            "status": status,
            "results": results,
            "meta": {"elapsed": round(time.time() - start, 2),
                     "engine": "dnspython" if HAS_DNSPYTHON else "socket"},
            "error": error,
        }


if __name__ == "__main__":
    from rich.console import Console
    from rich.table import Table

    data = DnsEnum("example.com").run()
    table = Table(title=f"DNS Enum — {data['target']}  ({data['meta']['engine']})")
    table.add_column("Tür", style="cyan")
    table.add_column("Değer", style="green")
    for row in data["results"]:
        table.add_row(row["type"], row["value"])
    Console().print(table)
