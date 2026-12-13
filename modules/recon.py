"""Recon orchestrator — hedefe göre keşif araçlarını zincirler.
ORTAK MODÜL: akış/karar mantığı (A), aggregate/normalize (B)."""
import importlib
import ipaddress
import time

from modules.port_scanner import PortScanner
from modules.dns_enum import DnsEnum


class ReconOrchestrator:
    """Hedef IP/domain'e göre uygun recon araçlarını otomatik seçip çalıştırır."""

    def __init__(self, target: str, ports: str = "1-1024") -> None:
        self.target = target
        self.ports = ports

    def _is_ip(self) -> bool:
        """Hedef IP adresi mi domain mi ayırt eder."""
        try:
            ipaddress.ip_address(self.target)
            return True
        except ValueError:
            return False

    def _run_optional(self, module: str, cls: str, *args) -> dict:
        """B'nin henüz eklememiş olabileceği modülü güvenle çağırır."""
        try:
            obj = getattr(importlib.import_module(f"modules.{module}"), cls)
            return obj(*args).run()
        except Exception:
            return {"module": module, "target": str(args[0]), "status": "error",
                    "results": [], "meta": {}, "error": "modül yok veya çalışmadı"}

    def run(self) -> dict:
        """KARAR MANTIĞI (A): hedefe göre araçları seçip çalıştırır."""
        start = time.time()
        collected = []
        scan = PortScanner(self.target, self.ports).run()
        collected.append(scan)
        open_ports = [row["port"] for row in scan["results"]]

        if not self._is_ip():
            collected.append(DnsEnum(self.target).run())
            collected.append(self._run_optional("subdomain_finder", "SubdomainFinder", self.target))

        if 80 in open_ports or 443 in open_ports:
            scheme = "https" if 443 in open_ports else "http"
            url = f"{scheme}://{self.target}"
            collected.append(self._run_optional("web_fuzzer", "WebFuzzer", url, "wordlist.txt"))
            collected.append(self._run_optional("http_analyzer", "HttpAnalyzer", url))

        return self._aggregate(collected, round(time.time() - start, 2))

    def _aggregate(self, collected: list, elapsed: float) -> dict:
        """[B DOLDURACAK] Alt sonuçları tek 'recon raporu'na birleştirir/normalize eder.
        Şimdilik STUB: ham sonuçları döndürür."""
        return {
            "module": "recon",
            "target": self.target,
            "status": "success",
            "results": collected,
            "meta": {"elapsed": elapsed, "modules": [item["module"] for item in collected]},
            "error": None,
        }


if __name__ == "__main__":
    from rich.console import Console
    Console().print(ReconOrchestrator("127.0.0.1", "1-500").run())