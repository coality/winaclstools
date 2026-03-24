"""Policy engine for applying remediation."""

import csv
from pathlib import Path
from typing import List, Dict, Set

from core.models import (
    RemediationTarget,
    SddlBackup,
    PermissionType,
)


class PolicyEngine:
    """Handles remediation application and rollback."""

    def load_remediation_target(self, filepath: str) -> List[RemediationTarget]:
        """Load remediation targets from CSV."""
        targets = []
        with open(filepath, "r", newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                targets.append(RemediationTarget.from_dict(row))
        return targets

    def save_sddl_backup(self, backups: List[SddlBackup], filepath: str) -> None:
        """Save SDDL backup entries to CSV."""
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["Path", "Sddl", "RunId"])
            writer.writeheader()
            for backup in backups:
                writer.writerow(backup.to_dict())

    def load_sddl_backup(self, filepath: str) -> List[SddlBackup]:
        """Load SDDL backup entries from CSV."""
        backups = []
        with open(filepath, "r", newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                backups.append(SddlBackup.from_dict(row))
        return backups

    def get_target_permissions_for_path(
        self,
        targets: List[RemediationTarget],
        path: str,
    ) -> List[RemediationTarget]:
        """Get all apply=TRUE targets for a given path."""
        return [t for t in targets if t.path == path and t.apply]

    def get_all_target_paths(self, targets: List[RemediationTarget]) -> Set[str]:
        """Get all unique paths that have targets."""
        return {t.path for t in targets if t.apply}

    def permission_to_powershell_rights(self, permission: PermissionType) -> str:
        """Convert PermissionType to PowerShell rights string."""
        mapping = {
            PermissionType.FULL: "FullControl",
            PermissionType.READ: "ReadAndExecute",
            PermissionType.WRITE: "Modify",
        }
        return mapping.get(permission, "ReadAndExecute")
