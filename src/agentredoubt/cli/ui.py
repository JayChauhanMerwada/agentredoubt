"""CLI UI helpers and styling using Rich."""

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

console = Console()

def print_error(msg: str) -> None:
    console.print(f"[bold red]Error:[/bold red] {msg}")

def print_warning(msg: str) -> None:
    console.print(f"[bold yellow]Warning:[/bold yellow] {msg}")

def print_success(msg: str) -> None:
    console.print(f"[bold green]Success:[/bold green] {msg}")

def print_info(msg: str) -> None:
    console.print(f"[cyan]Info:[/cyan] {msg}")
