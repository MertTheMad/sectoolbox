"""Wordlist üretici — anahtar kelimelerden kural tabanlı parola listesi."""
import time

LEET = {"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"}


class WordlistGen:
    """Anahtar kelimelerden permütasyon + kural tabanlı wordlist üretir."""

    def __init__(self, keywords: list, options: dict = None) -> None:
        self.keywords = keywords
        self.options = options or {}

    def _leet(self, word: str) -> str:
        """Harfleri leetspeak karşılıklarıyla değiştirir (a->@, e->3...)."""
        return "".join(LEET.get(ch, ch) for ch in word)

    def _variants(self, word: str) -> set:
        """Tek kelimeden büyük/küçük harf + leet varyantları üretir."""
        base = {word.lower(), word.capitalize(), word.upper()}
        if self.options.get("leet", True):
            base |= {self._leet(w) for w in list(base)}
        return base

    def run(self) -> dict:
        """Üretimi çalıştırır, standart sonuç sözlüğü döndürür."""
        start = time.time()
        results, error, status = [], None, "success"
        suffixes = self.options.get("suffixes", ["", "123", "1234", "!", "2024", "2025"])
        min_len = self.options.get("min_len", 4)
        try:
            words = set()
            for keyword in self.keywords:
                for variant in self._variants(keyword):
                    for suffix in suffixes:
                        candidate = variant + suffix
                        if len(candidate) >= min_len:
                            words.add(candidate)
            results = sorted(words)
            if self.options.get("output"):
                with open(self.options["output"], "w", encoding="utf-8") as f:
                    f.write("\n".join(results))
        except Exception as exc:
            status, error = "error", str(exc)
        return {
            "module": "wordlist_gen",
            "target": ",".join(self.keywords),
            "status": status,
            "results": results,
            "meta": {"elapsed": round(time.time() - start, 2), "count": len(results)},
            "error": error,
        }


if __name__ == "__main__":
    from rich.console import Console

    console = Console()
    data = WordlistGen(["acme", "admin", "2024"]).run()
    console.print(f"[bold green]{data['meta']['count']}[/bold green] parola üretildi. İlk 15:")
    for word in data["results"][:15]:
        console.print(f"  [cyan]{word}[/cyan]")
