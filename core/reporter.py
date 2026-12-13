"""Raporlayıcı (stub — B kişisi dolduracak)."""
import json


class Reporter:
    """Modül sonuçlarını JSON/Markdown'a yazar, özet basar."""

    def __init__(self, results: list) -> None:
        self.results = results

    def to_json(self, path: str) -> None:
        """Sonuçları JSON dosyasına yazar."""
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.results, f, indent=2, ensure_ascii=False)

    def to_markdown(self, path: str) -> None:
        """Sonuçları Markdown dosyasına yazar."""
        with open(path, "w", encoding="utf-8") as f:
            f.write("# SecToolbox Raporu\n")

    def print_summary(self) -> None:
        """Konsola kısa özet basar."""
        print(f"{len(self.results)} modül sonucu toplandı.")


if __name__ == "__main__":
    Reporter([{"module": "demo", "status": "success"}]).print_summary()