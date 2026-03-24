"""Remediation planner - generates action plan from audit vs target."""

import csv
from pathlib import Path
from typing import List, Dict, Tuple, Optional

from core.models import (
    AceEntry,
    RemediationTarget,
    PlanEntry,
    PlanAction,
    PermissionType,
)


class RemediationPlanner:
    """Generates remediation plan by comparing audit to target."""

    def load_remediation_target(self, filepath: str) -> List[RemediationTarget]:
        """Load remediation targets from CSV."""
        targets = []
        with open(filepath, "r", newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                targets.append(RemediationTarget.from_dict(row))
        return targets

    def save_remediation_target(
        self, targets: List[RemediationTarget], filepath: str
    ) -> None:
        """Save remediation targets to CSV."""
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f, fieldnames=["Path", "Identity", "Permission", "Apply", "Comment"]
            )
            writer.writeheader()
            for target in targets:
                writer.writerow(target.to_dict())

    def generate_initial_target(
        self,
        audit_entries: List[AceEntry],
        filepath: str,
    ) -> List[RemediationTarget]:
        """Generate initial remediation target from audit data."""
        folder_aces: Dict[str, Dict[str, str]] = {}

        for entry in audit_entries:
            if entry.path not in folder_aces:
                folder_aces[entry.path] = {}

            folder_aces[entry.path][entry.identity] = entry.permission_normalized.value

        targets = []
        for path, identities in sorted(folder_aces.items()):
            for identity, permission in sorted(identities.items()):
                targets.append(
                    RemediationTarget(
                        path=path,
                        identity=identity,
                        permission=PermissionType(permission),
                        apply=False,
                        comment="Initial - needs review",
                    )
                )

        self.save_remediation_target(targets, filepath)
        return targets

    def compare_and_plan(
        self,
        audit_entries: List[AceEntry],
        target_entries: List[RemediationTarget],
    ) -> List[PlanEntry]:
        """Compare audit to target and generate action plan."""
        audit_map: Dict[Tuple[str, str], str] = {}
        for entry in audit_entries:
            key = (entry.path, entry.identity)
            audit_map[key] = entry.permission_normalized.value

        target_map: Dict[Tuple[str, str], RemediationTarget] = {}
        for entry in target_entries:
            if entry.apply:
                key = (entry.path, entry.identity)
                target_map[key] = entry

        plan: List[PlanEntry] = []

        for key, audit_permission in sorted(audit_map.items()):
            if key in target_map:
                target = target_map[key]
                if audit_permission == target.permission.value:
                    plan.append(
                        PlanEntry(
                            action=PlanAction.KEEP,
                            path=key[0],
                            identity=key[1],
                            permission=PermissionType(audit_permission),
                            approved=True,
                            comment="Already correct",
                        )
                    )
                else:
                    plan.append(
                        PlanEntry(
                            action=PlanAction.REMOVE,
                            path=key[0],
                            identity=key[1],
                            permission=PermissionType(audit_permission),
                            approved=True,
                            comment=f"Replace with {target.permission.value}",
                        )
                    )
                    plan.append(
                        PlanEntry(
                            action=PlanAction.ADD,
                            path=key[0],
                            identity=key[1],
                            permission=target.permission,
                            approved=True,
                            comment=f"New permission from target",
                        )
                    )
            else:
                plan.append(
                    PlanEntry(
                        action=PlanAction.REMOVE,
                        path=key[0],
                        identity=key[1],
                        permission=PermissionType(audit_permission),
                        approved=True,
                        comment="Not in target",
                    )
                )

        for key, target in sorted(target_map.items()):
            if key not in audit_map:
                plan.append(
                    PlanEntry(
                        action=PlanAction.ADD,
                        path=key[0],
                        identity=key[1],
                        permission=target.permission,
                        approved=True,
                        comment="New entry from target",
                    )
                )

        return plan

    def save_plan_csv(self, plan: List[PlanEntry], filepath: str) -> None:
        """Save remediation plan to CSV."""
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "Action",
                    "Path",
                    "Identity",
                    "Permission",
                    "Approved",
                    "Comment",
                ],
            )
            writer.writeheader()
            for entry in plan:
                writer.writerow(entry.to_dict())

    def get_action_counts(self, plan: List[PlanEntry]) -> Dict[str, int]:
        """Get count of each action type."""
        counts = {"ADD": 0, "REMOVE": 0, "KEEP": 0}
        for entry in plan:
            counts[entry.action.value] += 1
        return counts
