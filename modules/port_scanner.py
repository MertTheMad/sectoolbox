"""TCP port tarayıcı — soket tabanlı, çok iş parçacıklı + banner tespiti."""
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed


class PortScanner:
    """Soket tabanlı, çok iş parçacıklı TCP port tarayıcı."""

    def __init__(self, target: str, ports: str = "1-1024", threads: int = 100) -> None:
        self.target = target
        self.ports = ports
        self.threads = threads

    def _parse_ports(self) -> list:
        """'1-1024' veya '22,80,443' biçimini port listesine çevirir."""
        result = []
        for part in self.ports.split(","):
            part = part.strip()
            if "-" in part:
                start, end = part.split("-")
                result.extend(range(int(start), int(end) + 1))
            elif part:
                result.append(int(part))
        return result

    def _scan_port(self, port: int) -> dict:
        """Tek portu tarar; açıksa servis + banner döndürür, kapalıysa boş."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.0)
            if sock.connect_ex((self.target, port)) != 0:
                return {}
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = "unknown"
            try:
                banner = sock.recv(1024).decode(errors="ignore").strip()
            except OSError:
                banner = ""
            return {"port": port, "state": "open", "service": service, "banner": banner}

    def run(self) -> dict:
        """Taramayı çalıştırır, standart sonuç sözlüğü döndürür."""
        start = time.time()
        results, error, status = [], None, "success"
        try:
            with ThreadPoolExecutor(max_workers=self.threads) as pool:
                futures = [pool.submit(self._scan_port, p) for p in self._parse_ports()]
                for future in as_completed(futures):
                    found = future.result()
                    if found:
                        results.append(found)
            results.sort(key=lambda r: r["port"])
        except Exception as exc:
            status, error = "error", str(exc)
        return {
            "module": "port_scanner",
            "target": self.target,
            "status": status,
            "results": results,
            "meta": {"elapsed": round(time.time() - start, 2)},
            "error": error,
        }


if __name__ == "__main__":
    from rich.console import Console
    from rich.table import Table

    data = PortScanner("scanme.nmap.org", "20-100").run()
    table = Table(title=f"Port Scan — {data['target']}  ({data['meta']['elapsed']}s)")
    table.add_column("Port", style="cyan")
    table.add_column("Servis", style="green")
    table.add_column("Banner", style="dim")
    for row in data["results"]:
        table.add_row(str(row["port"]), row["service"], row["banner"][:40])
    Console().print(table)
