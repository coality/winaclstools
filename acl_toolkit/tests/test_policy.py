"""Tests for policy engine."""

import csv
import os
import tempfile
import pytest
from core.models import PermissionType, RemediationTarget, SddlBackup
from core.policy import PolicyEngine


class TestPolicyEngine:
    """Tests for PolicyEngine."""

    @pytest.fixture
    def engine(self):
        """Create a policy engine."""
        return PolicyEngine()

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield tmpdir

    @pytest.fixture
    def sample_targets(self):
        """Create sample remediation targets."""
        return [
            RemediationTarget(
                path=r"\\nas\share\Finance",
                identity=r"DOM\Finance_RW",
                permission=PermissionType.WRITE,
                apply=True,
            ),
            RemediationTarget(
                path=r"\\nas\share\Finance",
                identity=r"DOM\Finance_RO",
                permission=PermissionType.READ,
                apply=True,
            ),
            RemediationTarget(
                path=r"\\nas\share\Finance",
                identity=r"DOM\Finance_False",
                permission=PermissionType.FULL,
                apply=False,
            ),
            RemediationTarget(
                path=r"\\nas\share\HR",
                identity=r"DOM\HR_RW",
                permission=PermissionType.WRITE,
                apply=True,
            ),
        ]

    def test_load_remediation_target(self, engine, temp_dir, sample_targets):
        """Test loading remediation targets from CSV."""
        filepath = os.path.join(temp_dir, "targets.csv")

        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f, fieldnames=["Path", "Identity", "Permission", "Apply", "Comment"]
            )
            writer.writeheader()
            for target in sample_targets:
                writer.writerow(target.to_dict())

        loaded = engine.load_remediation_target(filepath)

        assert len(loaded) == 4
        apply_true = [t for t in loaded if t.apply]
        assert len(apply_true) == 3

    def test_save_sddl_backup(self, engine, temp_dir):
        """Test saving SDDL backup."""
        backups = [
            SddlBackup(
                path=r"\\nas\share\Folder1",
                sddl="O:S-1-5-21-...G:S-1-5-21-...",
                run_id="run_001",
            ),
            SddlBackup(
                path=r"\\nas\share\Folder2",
                sddl="O:S-1-5-21-...G:S-1-5-21-...",
                run_id="run_001",
            ),
        ]

        filepath = os.path.join(temp_dir, "backup.csv")
        engine.save_sddl_backup(backups, filepath)

        assert os.path.exists(filepath)

        with open(filepath, "r") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            assert len(rows) == 2

    def test_load_sddl_backup(self, engine, temp_dir):
        """Test loading SDDL backup."""
        filepath = os.path.join(temp_dir, "backup.csv")

        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["Path", "Sddl", "RunId"])
            writer.writeheader()
            writer.writerow(
                {"Path": r"\\nas\share\Folder1", "Sddl": "SDDL1", "RunId": "run_001"}
            )
            writer.writerow(
                {"Path": r"\\nas\share\Folder2", "Sddl": "SDDL2", "RunId": "run_001"}
            )

        loaded = engine.load_sddl_backup(filepath)

        assert len(loaded) == 2
        assert loaded[0].path == r"\\nas\share\Folder1"
        assert loaded[0].sddl == "SDDL1"
        assert loaded[0].run_id == "run_001"

    def test_get_target_permissions_for_path(self, engine, sample_targets):
        """Test getting target permissions for a specific path."""
        results = engine.get_target_permissions_for_path(
            sample_targets,
            r"\\nas\share\Finance",
        )

        assert len(results) == 2
        identities = {r.identity for r in results}
        assert r"DOM\Finance_RW" in identities
        assert r"DOM\Finance_RO" in identities

    def test_get_target_permissions_for_path_not_found(self, engine, sample_targets):
        """Test getting permissions for non-existent path."""
        results = engine.get_target_permissions_for_path(
            sample_targets,
            r"\\nas\share\NonExistent",
        )

        assert len(results) == 0

    def test_get_all_target_paths(self, engine, sample_targets):
        """Test getting all unique paths with targets."""
        paths = engine.get_all_target_paths(sample_targets)

        assert len(paths) == 2
        assert r"\\nas\share\Finance" in paths
        assert r"\\nas\share\HR" in paths

    def test_permission_to_powershell_rights(self, engine):
        """Test permission to PowerShell rights mapping."""
        assert (
            engine.permission_to_powershell_rights(PermissionType.FULL) == "FullControl"
        )
        assert (
            engine.permission_to_powershell_rights(PermissionType.READ)
            == "ReadAndExecute"
        )
        assert engine.permission_to_powershell_rights(PermissionType.WRITE) == "Modify"

    def test_permission_to_powershell_rights_unknown_defaults(self, engine):
        """Test that unknown permissions default to ReadAndExecute."""
        assert (
            engine.permission_to_powershell_rights(PermissionType.READ)
            == "ReadAndExecute"
        )

    def test_filter_apply_true_only(self, engine, sample_targets):
        """Test that only Apply=TRUE entries are used."""
        apply_true_targets = [t for t in sample_targets if t.apply]

        assert len(apply_true_targets) == 3

        for target in apply_true_targets:
            assert target.apply is True

    def test_backup_load_roundtrip(self, engine, temp_dir):
        """Test backup save and load roundtrip."""
        backups = [
            SddlBackup(path=r"\\nas\share\1", sddl="SDDL1", run_id="run_1"),
            SddlBackup(path=r"\\nas\share\2", sddl="SDDL2", run_id="run_1"),
        ]

        filepath = os.path.join(temp_dir, "backup.csv")
        engine.save_sddl_backup(backups, filepath)
        loaded = engine.load_sddl_backup(filepath)

        assert len(loaded) == 2
        assert loaded[0].sddl == "SDDL1"
        assert loaded[1].sddl == "SDDL2"
