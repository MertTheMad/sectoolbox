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
            collected.append(
                self._run_optional("web_fuzzer", "WebFuzzer", url, "wordlists/common.txt"))
            collected.append(self._run_optional("http_analyzer", "HttpAnalyzer", url))

        return self._aggregate(collected, round(time.time() - start, 2))

    def _aggregate(self, collected: list, elapsed: float) -> dict:
        """Merge module results into one flat, source-tagged recon result (B).

        Status is "error" only when every module failed; partial failures keep
        "success" and are listed in meta["errors"].
        """
        modules, findings, errors = [], [], []
        for item in collected:
            if not isinstance(item, dict):
                continue
            name = item.get("module") or "unknown"
            status = item.get("status") if item.get("status") in ("success", "error") else "error"
            rows = [row for row in (item.get("results") or []) if isinstance(row, dict)]
            modules.append({"module": name, "status": status, "findings": len(rows)})
            findings.extend(
                {"source": name, **{k: v for k, v in row.items() if k != "source"}}
                for row in rows
            )
            if status == "error":
                errors.append(f"{name}: {item.get('error') or 'unknown error'}")

        all_failed = not modules or len(errors) == len(modules)
        return {
            "module": "recon",
            "target": self.target,
            "status": "error" if all_failed else "success",
            "results": findings,
            "meta": {
                "elapsed": elapsed,
                "modules": [m["module"] for m in modules],
                "module_status": {m["module"]: m["status"] for m in modules},
                "findings_per_module": {m["module"]: m["findings"] for m in modules},
                "total_findings": len(findings),
                "partial": bool(errors) and not all_failed,
                "errors": errors,
            },
            "error": ("; ".join(errors) or "No modules ran") if all_failed else None,
        }


if __name__ == "__main__":
    from rich.console import Console
    Console().print(ReconOrchestrator("127.0.0.1", "1-500").run())
