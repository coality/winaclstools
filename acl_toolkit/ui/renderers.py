"""Rich renderers for displaying data."""

from typing import List

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from core.models import (
    AceEntry,
    IdentitySummary,
    FolderSummary,
    PlanEntry,
    PlanAction,
    PermissionType,
)


console = Console()


class AuditRenderer:
    """Renders audit data with Rich formatting."""

    @staticmethod
    def render_ace_table(entries: List[AceEntry], limit: int = 50) -> Table:
        """Render ACE entries as a table."""
        table = Table(title="ACL Audit Results")
        table.add_column("Path", style="cyan", no_wrap=False)
        table.add_column("Identity", style="magenta")
        table.add_column("Type", style="green")
        table.add_column("Permission", style="yellow")
        table.add_column("Rights Raw", style="dim")

        for entry in entries[:limit]:
            table.add_row(
                entry.path[:60] + "..." if len(entry.path) > 60 else entry.path,
                entry.identity,
                entry.access_type.value,
                entry.permission_normalized.value,
                entry.rights_raw[:30],
            )

        if len(entries) > limit:
            console.print(f"[dim]... and {len(entries) - limit} more entries[/dim]")

        return table

    @staticmethod
    def render_identity_table(summaries: List[IdentitySummary]) -> Table:
        """Render identity summaries as a table."""
        table = Table(title="Identity Summary")
        table.add_column("Identity", style="cyan")
        table.add_column("Occurrences", justify="right", style="yellow")
        table.add_column("Paths", justify="right", style="blue")
        table.add_column("Permissions", style="magenta")
        table.add_column("Type", style="green")
        table.add_column("Confidence", justify="right")
        table.add_column("Comment", style="dim")

        for summary in summaries:
            table.add_row(
                summary.identity,
                str(summary.occurrences),
                str(summary.paths_count),
                "|".join(summary.permissions_seen),
                summary.suggested_type.value,
                f"{summary.confidence:.0%}",
                summary.comment[:40],
            )

        return table

    @staticmethod
    def render_folder_table(summaries: List[FolderSummary], limit: int = 50) -> Table:
        """Render folder summaries as a table."""
        table = Table(title="Folder Summary")
        table.add_column("Path", style="cyan")
        table.add_column("ACE Count", justify="right", style="yellow")
        table.add_column("Identities", justify="right", style="magenta")
        table.add_column("Permissions", style="blue")
        table.add_column("Non-Standard", style="red")
        table.add_column("Comment", style="dim")

        for summary in summaries[:limit]:
            table.add_row(
                summary.path[:60] + "..." if len(summary.path) > 60 else summary.path,
                str(summary.ace_count),
                str(summary.identities_count),
                "|".join(summary.permissions_seen),
                "YES" if summary.has_non_standard_permissions else "No",
                summary.comment[:40],
            )

        if len(summaries) > limit:
            console.print(f"[dim]... and {len(summaries) - limit} more folders[/dim]")

        return table

    @staticmethod
    def render_plan_table(plan: List[PlanEntry]) -> Table:
        """Render remediation plan as a table with color coding."""
        table = Table(title="Remediation Plan")
        table.add_column("Action", style="white")
        table.add_column("Path", style="cyan")
        table.add_column("Identity", style="magenta")
        table.add_column("Permission", style="yellow")
        table.add_column("Comment", style="dim")

        for entry in plan:
            action_color = {
                PlanAction.ADD: "green",
                PlanAction.REMOVE: "red",
                PlanAction.KEEP: "blue",
            }.get(entry.action, "white")

            action_text = Text(entry.action.value, style=action_color)

            table.add_row(
                action_text,
                entry.path[:50] + "..." if len(entry.path) > 50 else entry.path,
                entry.identity,
                entry.permission.value,
                entry.comment[:40],
            )

        return table

    @staticmethod
    def render_summary_panels(
        total_aces: int,
        total_identities: int,
        total_folders: int,
        plan_counts: dict,
    ) -> Panel:
        """Render summary as styled panels."""
        text = Text()
        text.append("Audit Summary\n", style="bold cyan")
        text.append(f"Total ACE entries: {total_aces}\n", style="yellow")
        text.append(f"Unique identities: {total_identities}\n", style="magenta")
        text.append(f"Folders analyzed: {total_folders}\n", style="green")

        if plan_counts:
            text.append("\nPlan Summary:\n", style="bold cyan")
            text.append(f"  ADD: {plan_counts.get('ADD', 0)}\n", style="green")
            text.append(f"  REMOVE: {plan_counts.get('REMOVE', 0)}\n", style="red")
            text.append(f"  KEEP: {plan_counts.get('KEEP', 0)}\n", style="blue")

        return Panel(text, title="Summary", border_style="cyan")
