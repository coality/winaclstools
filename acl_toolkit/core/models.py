"""Data models for ACL Toolkit."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class PermissionType(Enum):
    """Business permission types."""

    FULL = "FULL"
    READ = "READ"
    WRITE = "WRITE"

    @classmethod
    def from_raw(cls, raw_rights: str) -> "PermissionType":
        """Normalize raw rights to PermissionType."""
        raw_upper = raw_rights.upper()
        if "FULLCONTROL" in raw_upper:
            return cls.FULL
        elif "MODIFY" in raw_upper or "WRITE" in raw_upper:
            return cls.WRITE
        elif "READANDEXECUTE" in raw_upper or "READ" in raw_upper:
            return cls.READ
        return cls.READ


class AccessType(Enum):
    """Access type (Allow/Deny)."""

    ALLOW = "Allow"
    DENY = "Deny"


class IdentityType(Enum):
    """Suggested identity classification."""

    BUILTIN = "Builtin"
    SERVICE = "Service"
    GROUP = "Group"
    HUMAN_PROBABLE = "HumanProbable"
    UNKNOWN = "Unknown"


@dataclass
class AceEntry:
    """Represents a single ACE entry for a directory."""

    path: str
    identity: str
    access_type: AccessType
    rights_raw: str
    permission_normalized: PermissionType
    object_type: str = "Directory"
    source_run_id: str = ""

    def to_dict(self) -> dict:
        """Convert to dictionary for CSV/JSON serialization."""
        return {
            "Path": self.path,
            "Identity": self.identity,
            "AccessType": self.access_type.value,
            "RightsRaw": self.rights_raw,
            "PermissionNormalized": self.permission_normalized.value,
            "ObjectType": self.object_type,
            "SourceRunId": self.source_run_id,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "AceEntry":
        """Create from dictionary."""
        return cls(
            path=data["Path"],
            identity=data["Identity"],
            access_type=AccessType(data["AccessType"]),
            rights_raw=data["RightsRaw"],
            permission_normalized=PermissionType(data["PermissionNormalized"]),
            object_type=data.get("ObjectType", "Directory"),
            source_run_id=data.get("SourceRunId", ""),
        )


@dataclass
class IdentitySummary:
    """Summary of an identity's occurrences across directories."""

    identity: str
    occurrences: int = 0
    paths_count: int = 0
    permissions_seen: list = field(default_factory=list)
    suggested_type: IdentityType = IdentityType.UNKNOWN
    confidence: float = 0.0
    comment: str = ""

    def to_dict(self) -> dict:
        """Convert to dictionary for CSV/JSON serialization."""
        return {
            "Identity": self.identity,
            "Occurrences": self.occurrences,
            "PathsCount": self.paths_count,
            "PermissionsSeen": "|".join(self.permissions_seen),
            "SuggestedType": self.suggested_type.value,
            "Confidence": self.confidence,
            "Comment": self.comment,
        }


@dataclass
class FolderSummary:
    """Summary of ACL entries for a folder."""

    path: str
    ace_count: int = 0
    identities_count: int = 0
    permissions_seen: list = field(default_factory=list)
    has_non_standard_permissions: bool = False
    comment: str = ""

    def to_dict(self) -> dict:
        """Convert to dictionary for CSV/JSON serialization."""
        return {
            "Path": self.path,
            "AceCount": self.ace_count,
            "IdentitiesCount": self.identities_count,
            "PermissionsSeen": "|".join(self.permissions_seen),
            "HasNonStandardPermissions": self.has_non_standard_permissions,
            "Comment": self.comment,
        }


@dataclass
class RemediationTarget:
    """A remediation target rule for a directory."""

    path: str
    identity: str
    permission: PermissionType
    apply: bool = True
    comment: str = ""

    def to_dict(self) -> dict:
        """Convert to dictionary for CSV/JSON serialization."""
        return {
            "Path": self.path,
            "Identity": self.identity,
            "Permission": self.permission.value,
            "Apply": "TRUE" if self.apply else "FALSE",
            "Comment": self.comment,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "RemediationTarget":
        """Create from dictionary."""
        return cls(
            path=data["Path"],
            identity=data["Identity"],
            permission=PermissionType(data["Permission"]),
            apply=data.get("Apply", "TRUE") == "TRUE",
            comment=data.get("Comment", ""),
        )


class PlanAction(Enum):
    """Actions in remediation plan."""

    ADD = "ADD"
    REMOVE = "REMOVE"
    KEEP = "KEEP"


@dataclass
class PlanEntry:
    """A single entry in the remediation plan."""

    action: PlanAction
    path: str
    identity: str
    permission: PermissionType
    approved: bool = True
    comment: str = ""

    def to_dict(self) -> dict:
        """Convert to dictionary for CSV/JSON serialization."""
        return {
            "Action": self.action.value,
            "Path": self.path,
            "Identity": self.identity,
            "Permission": self.permission.value,
            "Approved": "TRUE" if self.approved else "FALSE",
            "Comment": self.comment,
        }


@dataclass
class SddlBackup:
    """SDDL backup entry for rollback."""

    path: str
    sddl: str
    run_id: str

    def to_dict(self) -> dict:
        """Convert to dictionary for CSV/JSON serialization."""
        return {
            "Path": self.path,
            "Sddl": self.sddl,
            "RunId": self.run_id,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "SddlBackup":
        """Create from dictionary."""
        return cls(
            path=data["Path"],
            sddl=data["Sddl"],
            run_id=data["RunId"],
        )


@dataclass
class RunConfig:
    """Configuration for an audit run."""

    run_id: str
    root_path: str
    output_dir: str
    timestamp: str = ""
    status: str = "pending"

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "run_id": self.run_id,
            "root_path": self.root_path,
            "output_dir": self.output_dir,
            "timestamp": self.timestamp,
            "status": self.status,
        }
