"""Main wizard interface for ACL Toolkit."""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Optional, List

from rich.console import Console
from rich.layout import Layout
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.prompt import Prompt

from core import (
    AuditProcessor,
    IdentityClassifier,
    PermissionType,
    PlanAction,
    PolicyEngine,
    PowerShellGenerator,
    RemediationPlanner,
    RemediationTarget,
    RunManager,
)
from ui.prompts import WizardPrompts
from ui.renderers import AuditRenderer

console = Console()


class ACLWizard:
    """Main wizard for ACL Toolkit operations."""

    def __init__(self, config_dir: str, runs_dir: str):
        self.config_dir = Path(config_dir)
        self.runs_dir = Path(runs_dir)
        self.run_manager = RunManager(str(self.runs_dir))

        self.settings = self._load_settings()
        self.accounts = self._load_accounts()
        self.classifier = IdentityClassifier(
            ignored_accounts=self.accounts.get("IgnoredAccounts", []),
            service_accounts=self.accounts.get("ServiceAccounts", []),
            service_patterns=self.accounts.get("ServicePatterns", []),
            group_patterns=self.accounts.get("GroupPatterns", []),
            builtin_accounts=self.accounts.get("BuiltinAccounts", []),
        )

        self.audit_processor = AuditProcessor(classifier=self.classifier)
        self.planner = RemediationPlanner()
        self.policy_engine = PolicyEngine()
        self.ps_generator = PowerShellGenerator()

        self.current_root_path: Optional[str] = None
        self.current_audit_entries = []
        self.current_plan = []

    def _load_settings(self) -> dict:
        """Load settings from JSON file."""
        settings_path = self.config_dir / "settings.json"
        if settings_path.exists():
            with open(settings_path, "r") as f:
                return json.load(f)
        return {
            "lastPath": "",
            "lastOutputDir": "",
            "defaultOutputDir": str(self.runs_dir),
        }

    def _save_settings(self) -> None:
        """Save settings to JSON file."""
        settings_path = self.config_dir / "settings.json"
        with open(settings_path, "w") as f:
            json.dump(self.settings, f, indent=2)

    def _load_accounts(self) -> dict:
        """Load accounts configuration from JSON file."""
        accounts_path = self.config_dir / "accounts.json"
        if accounts_path.exists():
            with open(accounts_path, "r") as f:
                return json.load(f)
        return {
            "IgnoredAccounts": [],
            "ServiceAccounts": [],
            "ServicePatterns": [],
            "GroupPatterns": [],
            "BuiltinAccounts": [],
        }

    def run(self) -> None:
        """Run the main wizard loop."""
        while True:
            console.clear()
            self._print_header()

            menu_items = [
                "New Run",
                "Select Existing Run",
                "Launch Audit",
                "Display Audit Summary",
                "Generate Initial Remediation Target",
                "Load Remediation Target",
                "Generate Remediation Plan",
                "Generate Simulation Script",
                "Generate Apply Script",
                "Execute PowerShell Script",
                "Settings",
                "Quit",
            ]

            for i, item in enumerate(menu_items, 1):
                console.print(f"  [cyan]{i}.[/cyan] {item}")

            console.print()
            choice = WizardPrompts.ask_menu_choice(len(menu_items))

            if choice == 1:
                self._new_run()
            elif choice == 2:
                self._select_run()
            elif choice == 3:
                self._launch_audit()
            elif choice == 4:
                self._display_summary()
            elif choice == 5:
                self._generate_initial_target()
            elif choice == 6:
                self._load_target()
            elif choice == 7:
                self._generate_plan()
            elif choice == 8:
                self._generate_simulate_script()
            elif choice == 9:
                self._generate_apply_script()
            elif choice == 10:
                self._execute_script()
            elif choice == 11:
                self._show_settings()
            elif choice == 12:
                break

    def _print_header(self) -> None:
        """Print the application header."""
        header = Panel(
            "[bold cyan]ACL Toolkit[/bold cyan]\n"
            "[dim]Windows/NAS ACL Audit and Remediation Tool[/dim]",
            border_style="cyan",
        )
        console.print(header)
        console.print()

        if self.run_manager.current_run:
            console.print(
                f"[dim]Current run: {self.run_manager.current_run.run_id}[/dim]"
            )
            console.print(f"[dim]Root: {self.run_manager.current_run.root_path}[/dim]")
            console.print(
                f"[dim]Output: {self.run_manager.current_run.output_dir}[/dim]"
            )
        console.print()

    def _new_run(self) -> None:
        """Start a new audit run."""
        console.print("\n[bold]New Run[/bold]\n")

        root_path = WizardPrompts.ask_root_path(self.settings.get("lastPath", ""))
        output_dir = WizardPrompts.ask_output_directory(
            self.settings.get("lastOutputDir", "")
        )

        self.run_manager.create_run(root_path, output_dir)
        self.current_root_path = root_path

        self.settings["lastPath"] = root_path
        self.settings["lastOutputDir"] = output_dir
        self._save_settings()

        console.print(
            f"[green]Run created: {self.run_manager.current_run.run_id}[/green]"
        )
        WizardPrompts.confirm_action("Press Enter to continue...")

    def _select_run(self) -> None:
        """Select an existing run."""
        runs = self.run_manager.list_runs()
        if not runs:
            console.print("[yellow]No runs found.[/yellow]")
            WizardPrompts.confirm_action("Press Enter to continue...")
            return

        run_id = WizardPrompts.ask_run_selection(runs)
        if run_id:
            run = self.run_manager.get_run(run_id)
            if run:
                self.run_manager.current_run = run
                self.current_root_path = run.root_path
                self._load_current_audit_data()
                console.print(f"[green]Selected run: {run_id}[/green]")

        WizardPrompts.confirm_action("Press Enter to continue...")

    def _load_current_audit_data(self) -> None:
        """Load audit data from current run if available."""
        if not self.run_manager.current_run:
            return

        audit_path = self.run_manager.get_output_path("audit_acl.csv")
        if Path(audit_path).exists():
            self.current_audit_entries = self.audit_processor.load_audit_csv(audit_path)

    def _launch_audit(self) -> None:
        """Launch PowerShell audit script."""
        if not self.run_manager.current_run:
            console.print("[red]No active run. Please start a new run first.[/red]")
            WizardPrompts.confirm_action("Press Enter to continue...")
            return

        console.print("\n[bold]Launching Audit...[/bold]\n")

        audit_script = self.ps_generator.generate_audit_script(
            self.current_root_path,
            self.run_manager.get_output_path("audit_raw.json"),
        )

        ps_script_path = self.run_manager.get_output_path("audit_acl.ps1")
        self.ps_generator.save_script(audit_script, ps_script_path)

        console.print(f"[dim]PowerShell script saved to: {ps_script_path}[/dim]")

        if WizardPrompts.confirm_action("Execute audit now (requires PowerShell)?"):
            self.run_manager.update_status("auditing")

            try:
                result = subprocess.run(
                    [
                        "powershell.exe",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        ps_script_path,
                        "-RootPath",
                        self.current_root_path,
                        "-OutputJson",
                        self.run_manager.get_output_path("audit_raw.json"),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=3600,
                )

                if result.returncode == 0:
                    console.print("[green]Audit completed successfully.[/green]")
                    self._process_audit_results()
                else:
                    console.print(f"[red]Audit failed: {result.stderr}[/red]")

            except subprocess.TimeoutExpired:
                console.print("[red]Audit timed out.[/red]")
            except Exception as e:
                console.print(f"[red]Error running audit: {e}[/red]")

            self.run_manager.update_status("audit_complete")

        WizardPrompts.confirm_action("Press Enter to continue...")

    def _process_audit_results(self) -> None:
        """Process audit JSON results into CSV files."""
        raw_json_path = self.run_manager.get_output_path("audit_raw.json")

        if not Path(raw_json_path).exists():
            console.print("[red]Audit JSON not found.[/red]")
            return

        import json

        with open(raw_json_path, "r", encoding="utf-8") as f:
            raw_data = json.load(f)

        if not isinstance(raw_data, list):
            raw_data = [raw_data]

        run_id = (
            self.run_manager.current_run.run_id
            if self.run_manager.current_run
            else "unknown"
        )

        entries = []
        for item in raw_data:
            entry = self.audit_processor.load_audit_csv("dummy")[0].from_dict(
                {
                    "Path": item.get("Path", ""),
                    "Identity": item.get("Identity", ""),
                    "AccessType": item.get("AccessType", "Allow"),
                    "RightsRaw": str(item.get("RightsRaw", "")),
                    "PermissionNormalized": PermissionType.from_raw(
                        str(item.get("RightsRaw", ""))
                    ).value,
                    "ObjectType": "Directory",
                    "SourceRunId": run_id,
                }
            )
            entries.append(entry)

        entries = [
            e for e in entries if Path(e.path).exists() and Path(e.path).is_dir()
        ]

        self.current_audit_entries = entries
        self.run_manager.update_status("processing")

        audit_csv = self.run_manager.get_output_path("audit_acl.csv")
        self.audit_processor.save_audit_csv(entries, audit_csv)

        identities = self.audit_processor.generate_identities_summary(entries)
        identities_csv = self.run_manager.get_output_path("identities.csv")
        self.audit_processor.save_identities_csv(identities, identities_csv)

        folders = self.audit_processor.generate_folders_summary(entries)
        folders_csv = self.run_manager.get_output_path("folders_summary.csv")
        self.audit_processor.save_folders_summary_csv(folders, folders_csv)

        self.run_manager.update_status("ready")
        console.print("[green]Audit results processed and saved.[/green]")

    def _display_summary(self) -> None:
        """Display audit summary."""
        if not self.current_audit_entries:
            console.print("[yellow]No audit data loaded.[/yellow]")
            WizardPrompts.confirm_action("Press Enter to continue...")
            return

        console.print("\n")
        table = AuditRenderer.render_ace_table(self.current_audit_entries[:20])
        console.print(table)

        identities = self.audit_processor.generate_identities_summary(
            self.current_audit_entries
        )
        identity_table = AuditRenderer.render_identity_table(identities)
        console.print(identity_table)

        panel = AuditRenderer.render_summary_panels(
            total_aces=len(self.current_audit_entries),
            total_identities=len(identities),
            total_folders=len(set(e.path for e in self.current_audit_entries)),
            plan_counts={},
        )
        console.print(panel)

        WizardPrompts.confirm_action("Press Enter to continue...")

    def _generate_initial_target(self) -> None:
        """Generate initial remediation target from audit."""
        if not self.current_audit_entries:
            console.print("[yellow]No audit data. Please run audit first.[/yellow]")
            WizardPrompts.confirm_action("Press Enter to continue...")
            return

        console.print("\n[bold]Generating Initial Remediation Target...[/bold]\n")

        target_path = self.run_manager.get_output_path("remediation_target.csv")

        targets = self.planner.generate_initial_target(
            self.current_audit_entries,
            target_path,
        )

        console.print(f"[green]Generated {len(targets)} target entries.[/green]")
        console.print(f"[dim]Saved to: {target_path}[/dim]")
        console.print(
            "\n[yellow]IMPORTANT: Edit the target CSV to set Apply=TRUE[/yellow]"
        )
        console.print("[yellow]for entries you want to remediate.[/yellow]")

        WizardPrompts.confirm_action("Press Enter to continue...")

    def _load_target(self) -> None:
        """Load a remediation target file."""
        console.print("\n[bold]Load Remediation Target[/bold]\n")

        target_path = WizardPrompts.ask_remediation_target_file()

        try:
            targets = self.planner.load_remediation_target(target_path)
            console.print(f"[green]Loaded {len(targets)} target entries.[/green]")

            apply_count = sum(1 for t in targets if t.apply)
            console.print(f"[cyan]Entries with Apply=TRUE: {apply_count}[/cyan]")

            WizardPrompts.confirm_action("Press Enter to continue...")
        except Exception as e:
            console.print(f"[red]Error loading target: {e}[/red]")
            WizardPrompts.confirm_action("Press Enter to continue...")

    def _generate_plan(self) -> None:
        """Generate remediation plan."""
        if not self.current_audit_entries:
            console.print("[yellow]No audit data. Please run audit first.[/yellow]")
            WizardPrompts.confirm_action("Press Enter to continue...")
            return

        target_path = WizardPrompts.ask_remediation_target_file()

        try:
            targets = self.planner.load_remediation_target(target_path)
            plan = self.planner.compare_and_plan(self.current_audit_entries, targets)

            plan_path = self.run_manager.get_output_path("remediation_plan.csv")
            self.planner.save_plan_csv(plan, plan_path)

            self.current_plan = plan

            counts = self.planner.get_action_counts(plan)
            console.print(f"\n[green]Plan generated:[/green]")
            console.print(f"  ADD: {counts['ADD']}")
            console.print(f"  REMOVE: {counts['REMOVE']}")
            console.print(f"  KEEP: {counts['KEEP']}")
            console.print(f"\n[dim]Saved to: {plan_path}[/dim]")

            table = AuditRenderer.render_plan_table(plan[:50])
            console.print(table)

            WizardPrompts.confirm_action("Press Enter to continue...")
        except Exception as e:
            console.print(f"[red]Error generating plan: {e}[/red]")
            WizardPrompts.confirm_action("Press Enter to continue...")

    def _generate_simulate_script(self) -> None:
        """Generate simulation PowerShell script."""
        if not self.current_plan:
            console.print(
                "[yellow]No plan generated. Please generate plan first.[/yellow]"
            )
            WizardPrompts.confirm_action("Press Enter to continue...")
            return

        console.print("\n[bold]Generating Simulation Script...[/bold]\n")

        script = self.ps_generator.generate_simulate_script_from_plan(
            self.current_plan,
            self.run_manager.get_output_path("simulate_plan.ps1"),
        )

        script_path = self.run_manager.get_output_path("simulate_plan.ps1")
        self.ps_generator.save_script(script, script_path)

        console.print(f"[green]Simulation script saved to: {script_path}[/green]")

        WizardPrompts.confirm_action("Press Enter to continue...")

    def _generate_apply_script(self) -> None:
        """Generate apply PowerShell script."""
        target_path = WizardPrompts.ask_remediation_target_file()

        try:
            targets = self.planner.load_remediation_target(target_path)
            apply_targets = [t for t in targets if t.apply]

            console.print(
                f"\n[cyan]Generating apply script for {len(apply_targets)} entries...[/cyan]"
            )

            script = self.ps_generator.generate_apply_script(
                apply_targets,
                self.run_manager.get_output_path("apply_acl.ps1"),
                simulate=False,
            )

            script_path = self.run_manager.get_output_path("apply_acl.ps1")
            self.ps_generator.save_script(script, script_path)

            console.print(f"[green]Apply script saved to: {script_path}[/green]")
            console.print(
                "\n[yellow]IMPORTANT: Review the script before execution.[/yellow]"
            )

            WizardPrompts.confirm_action("Press Enter to continue...")
        except Exception as e:
            console.print(f"[red]Error generating apply script: {e}[/red]")
            WizardPrompts.confirm_action("Press Enter to continue...")

    def _execute_script(self) -> None:
        """Execute a PowerShell script."""
        console.print("\n[bold]Execute PowerShell Script[/bold]\n")

        script_path = self.run_manager.get_output_path("apply_acl.ps1")
        if not Path(script_path).exists():
            console.print("[red]Apply script not found. Generate it first.[/red]")
            WizardPrompts.confirm_action("Press Enter to continue...")
            return

        mode = WizardPrompts.ask_simulate_or_apply()

        if mode == "cancel":
            return

        if mode == "simulate":
            script_path = self.run_manager.get_output_path("simulate_plan.ps1")
            if not Path(script_path).exists():
                console.print("[red]Simulation script not found.[/red]")
                WizardPrompts.confirm_action("Press Enter to continue...")
                return

        console.print(f"\n[yellow]Executing: {script_path}[/yellow]\n")

        try:
            cmd = ["powershell.exe", "-ExecutionPolicy", "Bypass", "-File", script_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)

            if result.returncode == 0:
                console.print("[green]Script completed successfully.[/green]")
            else:
                console.print(f"[red]Script failed: {result.stderr}[/red]")

            if result.stdout:
                console.print(f"\n[dim]{result.stdout}[/dim]")

        except Exception as e:
            console.print(f"[red]Error executing script: {e}[/red]")

        WizardPrompts.confirm_action("Press Enter to continue...")

    def _show_settings(self) -> None:
        """Show and edit settings."""
        console.print("\n[bold]Current Settings[/bold]\n")
        console.print(f"Last Path: {self.settings.get('lastPath', 'N/A')}")
        console.print(f"Last Output Dir: {self.settings.get('lastOutputDir', 'N/A')}")
        console.print(
            f"Default Output Dir: {self.settings.get('defaultOutputDir', 'N/A')}"
        )

        console.print("\n[bold]Accounts Configuration[/bold]\n")
        console.print(
            f"Ignored Accounts: {len(self.accounts.get('IgnoredAccounts', []))}"
        )
        console.print(
            f"Service Accounts: {len(self.accounts.get('ServiceAccounts', []))}"
        )
        console.print(
            f"Service Patterns: {len(self.accounts.get('ServicePatterns', []))}"
        )
        console.print(f"Group Patterns: {len(self.accounts.get('GroupPatterns', []))}")
        console.print(
            f"Builtin Accounts: {len(self.accounts.get('BuiltinAccounts', []))}"
        )

        WizardPrompts.confirm_action("Press Enter to continue...")
