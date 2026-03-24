"""Audit processing and CSV generation."""

import csv
from pathlib import Path
from typing import List, Dict, Set

from core.models import (
    AceEntry,
    IdentitySummary,
    FolderSummary,
    PermissionType,
    IdentityType,
    AccessType,
)


class AuditProcessor:
    """Processes audit data and generates reports."""

    def __init__(self, classifier=None):
        self.classifier = classifier

    def load_audit_csv(self, filepath: str) -> List[AceEntry]:
        """Load ACE entries from audit CSV."""
        entries = []
        with open(filepath, "r", newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                entries.append(AceEntry.from_dict(row))
        return entries

    def save_audit_csv(self, entries: List[AceEntry], filepath: str) -> None:
        """Save ACE entries to audit CSV."""
        if not entries:
            Path(filepath).touch()
            return

        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "Path",
                    "Identity",
                    "AccessType",
                    "RightsRaw",
                    "PermissionNormalized",
                    "ObjectType",
                    "SourceRunId",
                ],
            )
            writer.writeheader()
            for entry in entries:
                writer.writerow(entry.to_dict())

    def generate_identities_summary(
        self, entries: List[AceEntry]
    ) -> List[IdentitySummary]:
        """Generate identity summary from ACE entries."""
        identity_data: Dict[str, Dict] = {}

        for entry in entries:
            if entry.identity not in identity_data:
                identity_data[entry.identity] = {
                    "occurrences": 0,
                    "paths": set(),
                    "permissions_seen": set(),
                }

            data = identity_data[entry.identity]
            data["occurrences"] += 1
            data["paths"].add(entry.path)
            data["permissions_seen"].add(entry.permission_normalized.value)

        summaries = []
        for identity, data in identity_data.items():
            summary = IdentitySummary(
                identity=identity,
                occurrences=data["occurrences"],
                paths_count=len(data["paths"]),
                permissions_seen=sorted(data["permissions_seen"]),
            )
            if self.classifier:
                self.classifier.process_summary(summary)
            summaries.append(summary)

        return sorted(summaries, key=lambda s: s.occurrences, reverse=True)

    def save_identities_csv(
        self, summaries: List[IdentitySummary], filepath: str
    ) -> None:
        """Save identity summaries to CSV."""
        if not summaries:
            Path(filepath).touch()
            return

        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "Identity",
                    "Occurrences",
                    "PathsCount",
                    "PermissionsSeen",
                    "SuggestedType",
                    "Confidence",
                    "Comment",
                ],
            )
            writer.writeheader()
            for summary in summaries:
                writer.writerow(summary.to_dict())

    def generate_folders_summary(self, entries: List[AceEntry]) -> List[FolderSummary]:
        """Generate folder summary from ACE entries."""
        folder_data: Dict[str, Dict] = {}
        standard_permissions: Set[str] = {p.value for p in PermissionType}

        for entry in entries:
            if entry.path not in folder_data:
                folder_data[entry.path] = {
                    "ace_count": 0,
                    "identities": set(),
                    "permissions_seen": set(),
                    "has_non_standard": False,
                }

            data = folder_data[entry.path]
            data["ace_count"] += 1
            data["identities"].add(entry.identity)
            data["permissions_seen"].add(entry.permission_normalized.value)

            if entry.permission_normalized.value not in standard_permissions:
                data["has_non_standard"] = True

        summaries = []
        for path, data in folder_data.items():
            summary = FolderSummary(
                path=path,
                ace_count=data["ace_count"],
                identities_count=len(data["identities"]),
                permissions_seen=sorted(data["permissions_seen"]),
                has_non_standard_permissions=data["has_non_standard"],
                comment="Non-standard permissions detected"
                if data["has_non_standard"]
                else "",
            )
            summaries.append(summary)

        return sorted(summaries, key=lambda s: s.path)

    def save_folders_summary_csv(
        self, summaries: List[FolderSummary], filepath: str
    ) -> None:
        """Save folder summaries to CSV."""
        if not summaries:
            Path(filepath).touch()
            return

        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "Path",
                    "AceCount",
                    "IdentitiesCount",
                    "PermissionsSeen",
                    "HasNonStandardPermissions",
                    "Comment",
                ],
            )
            writer.writeheader()
            for summary in summaries:
                writer.writerow(summary.to_dict())
