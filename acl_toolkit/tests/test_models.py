"""Tests for core models."""

import pytest
from core.models import (
    AceEntry,
    AccessType,
    FolderSummary,
    IdentitySummary,
    IdentityType,
    PermissionType,
    PlanAction,
    PlanEntry,
    RemediationTarget,
    SddlBackup,
    RunConfig,
)


class TestPermissionType:
    """Tests for PermissionType enum and methods."""

    def test_from_raw_fullcontrol(self):
        """Test normalization of FullControl."""
        assert PermissionType.from_raw("FullControl") == PermissionType.FULL
        assert PermissionType.from_raw("fullcontrol") == PermissionType.FULL

    def test_from_raw_readandexecute(self):
        """Test normalization of ReadAndExecute."""
        assert PermissionType.from_raw("ReadAndExecute") == PermissionType.READ
        assert PermissionType.from_raw("Read, Execute") == PermissionType.READ
        assert PermissionType.from_raw("Read") == PermissionType.READ

    def test_from_raw_modify(self):
        """Test normalization of Modify."""
        assert PermissionType.from_raw("Modify") == PermissionType.WRITE
        assert PermissionType.from_raw("Write") == PermissionType.WRITE
        assert PermissionType.from_raw("Write, Read") == PermissionType.WRITE

    def test_from_raw_unknown_defaults_to_read(self):
        """Test that unknown rights default to READ."""
        assert PermissionType.from_raw("Unknown") == PermissionType.READ
        assert PermissionType.from_raw("") == PermissionType.READ

    def test_permission_values(self):
        """Test permission type values."""
        assert PermissionType.FULL.value == "FULL"
        assert PermissionType.READ.value == "READ"
        assert PermissionType.WRITE.value == "WRITE"


class TestAceEntry:
    """Tests for AceEntry model."""

    def test_to_dict(self):
        """Test AceEntry serialization to dict."""
        entry = AceEntry(
            path=r"\\nas\share\Finance",
            identity=r"DOM\jdupont",
            access_type=AccessType.ALLOW,
            rights_raw="Modify",
            permission_normalized=PermissionType.WRITE,
            object_type="Directory",
            source_run_id="run_001",
        )

        result = entry.to_dict()

        assert result["Path"] == r"\\nas\share\Finance"
        assert result["Identity"] == r"DOM\jdupont"
        assert result["AccessType"] == "Allow"
        assert result["RightsRaw"] == "Modify"
        assert result["PermissionNormalized"] == "WRITE"
        assert result["ObjectType"] == "Directory"
        assert result["SourceRunId"] == "run_001"

    def test_from_dict(self):
        """Test AceEntry deserialization from dict."""
        data = {
            "Path": r"\\nas\share\Finance",
            "Identity": r"DOM\jdupont",
            "AccessType": "Allow",
            "RightsRaw": "Modify",
            "PermissionNormalized": "WRITE",
            "ObjectType": "Directory",
            "SourceRunId": "run_001",
        }

        entry = AceEntry.from_dict(data)

        assert entry.path == r"\\nas\share\Finance"
        assert entry.identity == r"DOM\jdupont"
        assert entry.access_type == AccessType.ALLOW
        assert entry.rights_raw == "Modify"
        assert entry.permission_normalized == PermissionType.WRITE
        assert entry.object_type == "Directory"
        assert entry.source_run_id == "run_001"

    def test_object_type_always_directory(self):
        """Test that ObjectType is always Directory for our use case."""
        entry = AceEntry(
            path=r"\\nas\share\Finance",
            identity=r"DOM\jdupont",
            access_type=AccessType.ALLOW,
            rights_raw="Modify",
            permission_normalized=PermissionType.WRITE,
        )

        assert entry.object_type == "Directory"


class TestIdentitySummary:
    """Tests for IdentitySummary model."""

    def test_to_dict(self):
        """Test IdentitySummary serialization."""
        summary = IdentitySummary(
            identity=r"DOM\jdupont",
            occurrences=5,
            paths_count=3,
            permissions_seen=["READ", "WRITE"],
            suggested_type=IdentityType.HUMAN_PROBABLE,
            confidence=0.75,
            comment="Test comment",
        )

        result = summary.to_dict()

        assert result["Identity"] == r"DOM\jdupont"
        assert result["Occurrences"] == 5
        assert result["PathsCount"] == 3
        assert result["PermissionsSeen"] == "READ|WRITE"
        assert result["SuggestedType"] == "HumanProbable"
        assert result["Confidence"] == 0.75
        assert result["Comment"] == "Test comment"


class TestRemediationTarget:
    """Tests for RemediationTarget model."""

    def test_to_dict_apply_true(self):
        """Test RemediationTarget serialization with Apply=True."""
        target = RemediationTarget(
            path=r"\\nas\share\Finance",
            identity=r"DOM\Finance_RW",
            permission=PermissionType.WRITE,
            apply=True,
            comment="RW access",
        )

        result = target.to_dict()

        assert result["Path"] == r"\\nas\share\Finance"
        assert result["Identity"] == r"DOM\Finance_RW"
        assert result["Permission"] == "WRITE"
        assert result["Apply"] == "TRUE"
        assert result["Comment"] == "RW access"

    def test_to_dict_apply_false(self):
        """Test RemediationTarget serialization with Apply=False."""
        target = RemediationTarget(
            path=r"\\nas\share\Finance",
            identity=r"DOM\Finance_RO",
            permission=PermissionType.READ,
            apply=False,
        )

        result = target.to_dict()
        assert result["Apply"] == "FALSE"

    def test_from_dict(self):
        """Test RemediationTarget deserialization."""
        data = {
            "Path": r"\\nas\share\Finance",
            "Identity": r"DOM\Finance_RW",
            "Permission": "WRITE",
            "Apply": "TRUE",
            "Comment": "Test",
        }

        target = RemediationTarget.from_dict(data)

        assert target.path == r"\\nas\share\Finance"
        assert target.identity == r"DOM\Finance_RW"
        assert target.permission == PermissionType.WRITE
        assert target.apply is True
        assert target.comment == "Test"

    def test_permission_values_valid(self):
        """Test that only valid permission values are used."""
        for perm in PermissionType:
            target = RemediationTarget(
                path=r"\\nas\share\test",
                identity=r"DOM\user",
                permission=perm,
                apply=True,
            )
            assert target.permission.value in ["FULL", "READ", "WRITE"]


class TestPlanEntry:
    """Tests for PlanEntry model."""

    def test_to_dict_add(self):
        """Test PlanEntry serialization for ADD action."""
        entry = PlanEntry(
            action=PlanAction.ADD,
            path=r"\\nas\share\Finance",
            identity=r"DOM\Domain Admins",
            permission=PermissionType.FULL,
            approved=True,
            comment="New entry",
        )

        result = entry.to_dict()

        assert result["Action"] == "ADD"
        assert result["Path"] == r"\\nas\share\Finance"
        assert result["Identity"] == r"DOM\Domain Admins"
        assert result["Permission"] == "FULL"
        assert result["Approved"] == "TRUE"

    def test_to_dict_remove(self):
        """Test PlanEntry serialization for REMOVE action."""
        entry = PlanEntry(
            action=PlanAction.REMOVE,
            path=r"\\nas\share\Finance",
            identity=r"Everyone",
            permission=PermissionType.READ,
            approved=True,
        )

        result = entry.to_dict()
        assert result["Action"] == "REMOVE"

    def test_to_dict_keep(self):
        """Test PlanEntry serialization for KEEP action."""
        entry = PlanEntry(
            action=PlanAction.KEEP,
            path=r"\\nas\share\Finance",
            identity=r"DOM\Finance_RW",
            permission=PermissionType.WRITE,
            approved=True,
        )

        result = entry.to_dict()
        assert result["Action"] == "KEEP"


class TestSddlBackup:
    """Tests for SddlBackup model."""

    def test_to_dict(self):
        """Test SddlBackup serialization."""
        backup = SddlBackup(
            path=r"\\nas\share\Finance",
            sddl="O:S-1-5-21-...G:S-1-5-21-...",
            run_id="run_001",
        )

        result = backup.to_dict()

        assert result["Path"] == r"\\nas\share\Finance"
        assert result["Sddl"] == "O:S-1-5-21-...G:S-1-5-21-..."
        assert result["RunId"] == "run_001"

    def test_from_dict(self):
        """Test SddlBackup deserialization."""
        data = {
            "Path": r"\\nas\share\Finance",
            "Sddl": "O:S-1-5-21-...G:S-1-5-21-...",
            "RunId": "run_001",
        }

        backup = SddlBackup.from_dict(data)

        assert backup.path == r"\\nas\share\Finance"
        assert backup.sddl == "O:S-1-5-21-...G:S-1-5-21-..."
        assert backup.run_id == "run_001"


class TestRunConfig:
    """Tests for RunConfig model."""

    def test_to_dict(self):
        """Test RunConfig serialization."""
        config = RunConfig(
            run_id="run_001",
            root_path=r"\\nas\share",
            output_dir=r"C:\temp\run_001",
            timestamp="2024-01-01T12:00:00",
            status="completed",
        )

        result = config.to_dict()

        assert result["run_id"] == "run_001"
        assert result["root_path"] == r"\\nas\share"
        assert result["output_dir"] == r"C:\temp\run_001"
        assert result["timestamp"] == "2024-01-01T12:00:00"
        assert result["status"] == "completed"
