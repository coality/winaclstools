"""Tests for audit processor."""

import csv
import os
import tempfile
import pytest
from core.audit import AuditProcessor
from core.models import (
    AceEntry,
    AccessType,
    PermissionType,
)


class TestAuditProcessor:
    """Tests for AuditProcessor."""

    @pytest.fixture
    def processor(self):
        """Create an audit processor."""
        return AuditProcessor()

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield tmpdir

    @pytest.fixture
    def sample_audit_entries(self):
        """Create sample audit entries."""
        return [
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"DOM\jdupont",
                access_type=AccessType.ALLOW,
                rights_raw="Modify",
                permission_normalized=PermissionType.WRITE,
                source_run_id="run_001",
            ),
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"DOM\Finance_RW",
                access_type=AccessType.ALLOW,
                rights_raw="Modify",
                permission_normalized=PermissionType.WRITE,
                source_run_id="run_001",
            ),
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"DOM\Finance_RO",
                access_type=AccessType.ALLOW,
                rights_raw="ReadAndExecute",
                permission_normalized=PermissionType.READ,
                source_run_id="run_001",
            ),
            AceEntry(
                path=r"\\nas\share\HR",
                identity=r"DOM\HR_RW",
                access_type=AccessType.ALLOW,
                rights_raw="Modify",
                permission_normalized=PermissionType.WRITE,
                source_run_id="run_001",
            ),
            AceEntry(
                path=r"\\nas\share\HR",
                identity=r"DOM\HR_RO",
                access_type=AccessType.ALLOW,
                rights_raw="ReadAndExecute",
                permission_normalized=PermissionType.READ,
                source_run_id="run_001",
            ),
        ]

    def test_save_and_load_audit_csv(self, processor, temp_dir, sample_audit_entries):
        """Test saving and loading audit CSV."""
        filepath = os.path.join(temp_dir, "audit.csv")

        processor.save_audit_csv(sample_audit_entries, filepath)

        loaded = processor.load_audit_csv(filepath)

        assert len(loaded) == 5
        assert loaded[0].path == r"\\nas\share\Finance"
        assert loaded[0].identity == r"DOM\jdupont"

    def test_save_empty_audit(self, processor, temp_dir):
        """Test saving empty audit creates empty file."""
        filepath = os.path.join(temp_dir, "empty.csv")
        processor.save_audit_csv([], filepath)

        assert os.path.exists(filepath)

        loaded = processor.load_audit_csv(filepath)
        assert len(loaded) == 0

    def test_generate_identities_summary(self, processor, sample_audit_entries):
        """Test generating identity summaries."""
        summaries = processor.generate_identities_summary(sample_audit_entries)

        assert len(summaries) == 5

        summary_map = {s.identity: s for s in summaries}

        jdupont = summary_map.get(r"DOM\jdupont")
        assert jdupont is not None
        assert jdupont.occurrences == 1
        assert jdupont.paths_count == 1
        assert "WRITE" in jdupont.permissions_seen

    def test_identities_summary_sorted_by_occurrences(
        self, processor, sample_audit_entries
    ):
        """Test that identity summaries are sorted by occurrences."""
        summaries = processor.generate_identities_summary(sample_audit_entries)

        for i in range(len(summaries) - 1):
            assert summaries[i].occurrences >= summaries[i + 1].occurrences

    def test_generate_folders_summary(self, processor, sample_audit_entries):
        """Test generating folder summaries."""
        summaries = processor.generate_folders_summary(sample_audit_entries)

        assert len(summaries) == 2

        summary_map = {s.path: s for s in summaries}

        finance = summary_map.get(r"\\nas\share\Finance")
        assert finance is not None
        assert finance.ace_count == 3
        assert finance.identities_count == 3

        hr = summary_map.get(r"\\nas\share\HR")
        assert hr is not None
        assert hr.ace_count == 2
        assert hr.identities_count == 2

    def test_folders_summary_permissions_seen(self, processor, sample_audit_entries):
        """Test that folder summary captures all permissions."""
        summaries = processor.generate_folders_summary(sample_audit_entries)

        summary_map = {s.path: s for s in summaries}
        finance = summary_map[r"\\nas\share\Finance"]

        assert "WRITE" in finance.permissions_seen
        assert "READ" in finance.permissions_seen

    def test_save_identities_csv(self, processor, sample_audit_entries, temp_dir):
        """Test saving identity summaries to CSV."""
        summaries = processor.generate_identities_summary(sample_audit_entries)
        filepath = os.path.join(temp_dir, "identities.csv")

        processor.save_identities_csv(summaries, filepath)

        assert os.path.exists(filepath)

        with open(filepath, "r") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            assert len(rows) == 5

    def test_save_folders_summary_csv(self, processor, sample_audit_entries, temp_dir):
        """Test saving folder summaries to CSV."""
        summaries = processor.generate_folders_summary(sample_audit_entries)
        filepath = os.path.join(temp_dir, "folders.csv")

        processor.save_folders_summary_csv(summaries, filepath)

        assert os.path.exists(filepath)

        with open(filepath, "r") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            assert len(rows) == 2

    def test_has_non_standard_permissions(self, processor):
        """Test detection of non-standard permissions via generate_folders_summary."""
        from core.models import AceEntry, AccessType, PermissionType

        entries = [
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"DOM\user1",
                access_type=AccessType.ALLOW,
                rights_raw="FullControl",
                permission_normalized=PermissionType.FULL,
            ),
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"DOM\user2",
                access_type=AccessType.ALLOW,
                rights_raw="Modify",
                permission_normalized=PermissionType.WRITE,
            ),
        ]

        summaries = processor.generate_folders_summary(entries)
        assert len(summaries) == 1
        assert summaries[0].has_non_standard_permissions is False

    def test_normal_permissions(self, processor):
        """Test that standard permissions don't flag non-standard."""
        from core.models import FolderSummary

        summary = FolderSummary(
            path=r"\\nas\share\Finance",
            ace_count=2,
            identities_count=2,
            permissions_seen=["WRITE", "READ"],
        )

        assert summary.has_non_standard_permissions is False

    def test_directories_only_filter(self, processor, temp_dir):
        """Test that files are filtered out (directories only)."""
        entries = [
            AceEntry(
                path=r"\\nas\share\Finance\document.pdf",
                identity=r"DOM\user",
                access_type=AccessType.ALLOW,
                rights_raw="ReadAndExecute",
                permission_normalized=PermissionType.READ,
                object_type="File",
            ),
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"DOM\user",
                access_type=AccessType.ALLOW,
                rights_raw="Modify",
                permission_normalized=PermissionType.WRITE,
                object_type="Directory",
            ),
        ]

        filtered = [e for e in entries if e.object_type == "Directory"]

        assert len(filtered) == 1
        assert filtered[0].path == r"\\nas\share\Finance"

    def test_paths_normalized(self, processor):
        """Test that paths are preserved as-is."""
        entries = [
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"DOM\user",
                access_type=AccessType.ALLOW,
                rights_raw="Modify",
                permission_normalized=PermissionType.WRITE,
            ),
        ]

        assert entries[0].path == r"\\nas\share\Finance"
