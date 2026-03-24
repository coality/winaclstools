"""User prompts for wizard interactions."""

import os
from pathlib import Path

from rich.console import Console
from rich.prompt import Prompt, Confirm, Path as RichPath

console = Console()


class WizardPrompts:
    """Collection of prompts for wizard interactions."""

    @staticmethod
    def ask_root_path(last_path: str = "") -> str:
        """Ask user for root directory path."""
        default = last_path if last_path else "C:\\"
        console.print(f"\n[cyan]Enter the root directory to audit:[/cyan]")
        console.print(f"[dim]Default: {default}[/dim]")

        while True:
            path_str = Prompt.ask("Path")
            if not path_str:
                path_str = default

            path = Path(path_str)
            if path.exists() and path.is_dir():
                return str(path)
            console.print(f"[red]Invalid path. Please enter a valid directory.[/red]")

    @staticmethod
    def ask_remediation_target_file() -> str:
        """Ask user for remediation target CSV path."""
        console.print("\n[cyan]Enter path to remediation target CSV file:[/cyan]")

        while True:
            path_str = Prompt.ask("Path")
            path = Path(path_str)

            if path.exists() and path.suffix.lower() == ".csv":
                return str(path)
            console.print("[red]File not found or not a CSV. Please try again.[/red]")

    @staticmethod
    def ask_output_directory(last_dir: str = "") -> str:
        """Ask user for output directory."""
        default = last_dir if last_dir else str(Path.cwd() / "runs")
        console.print(f"\n[cyan]Enter output directory:[/cyan]")
        console.print(f"[dim]Default: {default}[/dim]")

        path_str = Prompt.ask("Output dir")
        if not path_str:
            path_str = default

        path = Path(path_str)
        path.mkdir(parents=True, exist_ok=True)
        return str(path)

    @staticmethod
    def ask_run_selection(runs: list) -> str:
        """Ask user to select a run."""
        if not runs:
            console.print("[yellow]No previous runs found.[/yellow]")
            return ""

        console.print("\n[cyan]Select a run:[/cyan]")
        for i, run in enumerate(runs, 1):
            console.print(f"  {i}. {run.run_id}")
            console.print(f"     Path: {run.root_path}")
            console.print(f"     Status: {run.status}")
            console.print(f"     Time: {run.timestamp}\n")

        choice = Prompt.ask("Choice", default="1")

        try:
            idx = int(choice) - 1
            if 0 <= idx < len(runs):
                return runs[idx].run_id
        except ValueError:
            pass

        console.print("[red]Invalid selection.[/red]")
        return ""

    @staticmethod
    def confirm_action(message: str) -> bool:
        """Ask for confirmation."""
        return Confirm.ask(f"[yellow]{message}[/yellow]")

    @staticmethod
    def ask_menu_choice(max_choice: int) -> int:
        """Ask for numeric menu choice."""
        choice = Prompt.ask("Choice", default="1")
        try:
            num = int(choice)
            if 1 <= num <= max_choice:
                return num
        except ValueError:
            pass
        return 1

    @staticmethod
    def ask_simulate_or_apply() -> str:
        """Ask whether to simulate or apply."""
        console.print("\n[cyan]Select mode:[/cyan]")
        console.print("  1. Simulate (preview changes)")
        console.print("  2. Apply (make actual changes)")
        console.print("  3. Cancel")

        choice = Prompt.ask("Choice", default="1")
        if choice == "2":
            return "apply"
        elif choice == "3":
            return "cancel"
        return "simulate"
