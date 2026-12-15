"""Açılış banner'ı — rich + pyfiglet ile renkli logo ve proje bilgisi."""
import pyfiglet
from rich.console import Console
from rich.panel import Panel

console = Console()


def show_banner() -> None:
    """Renkli açılış logosunu ve proje bilgisini ekrana basar."""
    logo = pyfiglet.figlet_format("SecToolbox", font="slant")
    console.print(f"[bold cyan]{logo}[/bold cyan]")
    console.print(
        Panel(
            "[bold white]Reconnaissance & Information Gathering Toolkit[/bold white]\n"
            "[dim]by Mert & Kemal  •  sürüm 0.1[/dim]\n"
            "[bold yellow]Yalnızca yetkili/izinli sistemlerde kullanın.[/bold yellow]",
            border_style="cyan",
            padding=(1, 2),
        )
    )


if __name__ == "__main__":
    show_banner()
