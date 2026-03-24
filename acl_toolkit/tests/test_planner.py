"""Tests for remediation planner."""

import csv
import os
import tempfile
import pytest
from core.models import (
    AceEntry,
    AccessType,
    PermissionType,
    PlanAction,
    RemediationTarget,
)
from core.planner import RemediationPlanner


class TestRemediationPlanner:
    """Tests for RemediationPlanner."""

    @pytest.fixture
    def planner(self):
        """Create a planner instance."""
        return RemediationPlanner()

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for test files."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield tmpdir

    def test_compare_and_plan_basic_case(self, planner):
        """Test Case 1: Basic ADD/REMOVE/KEEP scenario."""
        audit_entries = [
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"DOM\jdupont",
                access_type=AccessType.ALLOW,
                rights_raw="Modify",
                permission_normalized=PermissionType.WRITE,
            ),
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"DOM\Finance_RW",
                access_type=AccessType.ALLOW,
                rights_raw="Modify",
                permission_normalized=PermissionType.WRITE,
            ),
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"DOM\Finance_RO",
                access_type=AccessType.ALLOW,
                rights_raw="ReadAndExecute",
                permission_normalized=PermissionType.READ,
            ),
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"Everyone",
                access_type=AccessType.ALLOW,
                rights_raw="ReadAndExecute",
                permission_normalized=PermissionType.READ,
            ),
        ]

        targets = [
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
                identity=r"DOM\Domain Admins",
                permission=PermissionType.FULL,
                apply=True,
            ),
        ]

        plan = planner.compare_and_plan(audit_entries, targets)

        actions = {entry.action for entry in plan}
        assert PlanAction.REMOVE in actions
        assert PlanAction.ADD in actions
        assert PlanAction.KEEP in actions

        remove_entries = [e for e in plan if e.action == PlanAction.REMOVE]
        assert len(remove_entries) == 2
        removed_identities = {e.identity for e in remove_entries}
        assert r"DOM\jdupont" in removed_identities
        assert "Everyone" in removed_identities

        add_entries = [e for e in plan if e.action == PlanAction.ADD]
        assert len(add_entries) == 1
        assert add_entries[0].identity == r"DOM\Domain Admins"

        keep_entries = [e for e in plan if e.action == PlanAction.KEEP]
        assert len(keep_entries) == 2

    def test_compare_and_plan_permission_change(self, planner):
        """Test Case 2: Same identity, different permission."""
        audit_entries = [
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"DOM\Finance_RW",
                access_type=AccessType.ALLOW,
                rights_raw="ReadAndExecute",
                permission_normalized=PermissionType.READ,
            ),
        ]

        targets = [
            RemediationTarget(
                path=r"\\nas\share\Finance",
                identity=r"DOM\Finance_RW",
                permission=PermissionType.WRITE,
                apply=True,
            ),
        ]

        plan = planner.compare_and_plan(audit_entries, targets)

        assert len(plan) == 2

        remove_entry = next(e for e in plan if e.action == PlanAction.REMOVE)
        assert remove_entry.permission == PermissionType.READ

        add_entry = next(e for e in plan if e.action == PlanAction.ADD)
        assert add_entry.permission == PermissionType.WRITE

    def test_compare_and_plan_no_target_for_path(self, planner):
        """Test when audit has entries but no target defined."""
        audit_entries = [
            AceEntry(
                path=r"\\nas\share\Temp",
                identity=r"DOM\user1",
                access_type=AccessType.ALLOW,
                rights_raw="Modify",
                permission_normalized=PermissionType.WRITE,
            ),
        ]

        targets = []

        plan = planner.compare_and_plan(audit_entries, targets)

        assert len(plan) == 1
        assert plan[0].action == PlanAction.REMOVE

    def test_compare_and_plan_target_not_in_audit(self, planner):
        """Test when target has entries not in audit."""
        audit_entries = []

        targets = [
            RemediationTarget(
                path=r"\\nas\share\NewFolder",
                identity=r"DOM\Domain Admins",
                permission=PermissionType.FULL,
                apply=True,
            ),
        ]

        plan = planner.compare_and_plan(audit_entries, targets)

        assert len(plan) == 1
        assert plan[0].action == PlanAction.ADD

    def test_compare_and_plan_apply_false_ignored(self, planner):
        """Test that targets with Apply=FALSE are ignored."""
        audit_entries = [
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"DOM\user",
                access_type=AccessType.ALLOW,
                rights_raw="Modify",
                permission_normalized=PermissionType.WRITE,
            ),
        ]

        targets = [
            RemediationTarget(
                path=r"\\nas\share\Finance",
                identity=r"DOM\user",
                permission=PermissionType.WRITE,
                apply=False,
            ),
        ]

        plan = planner.compare_and_plan(audit_entries, targets)

        keep_entries = [e for e in plan if e.action == PlanAction.KEEP]
        assert len(keep_entries) == 0

        remove_entries = [e for e in plan if e.action == PlanAction.REMOVE]
        assert len(remove_entries) == 1

    def test_save_and_load_remediation_target(self, planner, temp_dir):
        """Test saving and loading remediation targets."""
        targets = [
            RemediationTarget(
                path=r"\\nas\share\Finance",
                identity=r"DOM\Finance_RW",
                permission=PermissionType.WRITE,
                apply=True,
                comment="RW access",
            ),
            RemediationTarget(
                path=r"\\nas\share\Finance",
                identity=r"DOM\Finance_RO",
                permission=PermissionType.READ,
                apply=False,
            ),
        ]

        filepath = os.path.join(temp_dir, "target.csv")
        planner.save_remediation_target(targets, filepath)

        loaded = planner.load_remediation_target(filepath)

        assert len(loaded) == 2
        assert loaded[0].path == r"\\nas\share\Finance"
        assert loaded[0].identity == r"DOM\Finance_RW"
        assert loaded[0].permission == PermissionType.WRITE
        assert loaded[0].apply is True
        assert loaded[1].apply is False

    def test_generate_initial_target(self, planner, temp_dir):
        """Test generating initial remediation target from audit."""
        audit_entries = [
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"DOM\user1",
                access_type=AccessType.ALLOW,
                rights_raw="Modify",
                permission_normalized=PermissionType.WRITE,
            ),
            AceEntry(
                path=r"\\nas\share\Finance",
                identity=r"DOM\user2",
                access_type=AccessType.ALLOW,
                rights_raw="ReadAndExecute",
                permission_normalized=PermissionType.READ,
            ),
        ]

        filepath = os.path.join(temp_dir, "initial_target.csv")
        targets = planner.generate_initial_target(audit_entries, filepath)

        assert len(targets) == 2
        assert all(not t.apply for t in targets)
        assert all(t.comment == "Initial - needs review" for t in targets)

        with open(filepath, "r") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            assert len(rows) == 2

    def test_get_action_counts(self, planner):
        """Test counting actions in plan."""
        from core.models import PlanEntry

        plan = [
            PlanEntry(PlanAction.ADD, r"\\nas\share\1", "id1", PermissionType.FULL),
            PlanEntry(PlanAction.ADD, r"\\nas\share\2", "id2", PermissionType.READ),
            PlanEntry(PlanAction.REMOVE, r"\\nas\share\3", "id3", PermissionType.WRITE),
            PlanEntry(PlanAction.KEEP, r"\\nas\share\4", "id4", PermissionType.READ),
        ]

        counts = planner.get_action_counts(plan)

        assert counts["ADD"] == 2
        assert counts["REMOVE"] == 1
        assert counts["KEEP"] == 1

    def test_empty_audit_and_targets(self, planner):
        """Test comparison with empty audit and targets."""
        plan = planner.compare_and_plan([], [])
        assert len(plan) == 0

    def test_multiple_paths(self, planner):
        """Test plan with multiple paths."""
        audit_entries = [
            AceEntry(
                path=r"\\nas\share\Folder1",
                identity=r"DOM\user1",
                access_type=AccessType.ALLOW,
                rights_raw="Modify",
                permission_normalized=PermissionType.WRITE,
            ),
            AceEntry(
                path=r"\\nas\share\Folder2",
                identity=r"DOM\user2",
                access_type=AccessType.ALLOW,
                rights_raw="ReadAndExecute",
                permission_normalized=PermissionType.READ,
            ),
        ]

        targets = [
            RemediationTarget(
                path=r"\\nas\share\Folder1",
                identity=r"DOM\user1",
                permission=PermissionType.WRITE,
                apply=True,
            ),
            RemediationTarget(
                path=r"\\nas\share\Folder3",
                identity=r"DOM\user3",
                permission=PermissionType.FULL,
                apply=True,
            ),
        ]

        plan = planner.compare_and_plan(audit_entries, targets)

        keep_entries = [e for e in plan if e.action == PlanAction.KEEP]
        assert len(keep_entries) == 1

        add_entries = [e for e in plan if e.action == PlanAction.ADD]
        assert len(add_entries) == 1

        remove_entries = [e for e in plan if e.action == PlanAction.REMOVE]
        assert len(remove_entries) == 1
