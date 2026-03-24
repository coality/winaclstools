"""Tests for PowerShell script generation."""

import json
import os
import tempfile
import pytest
from core.models import PermissionType, PlanAction, PlanEntry, RemediationTarget
from core.powershell import PowerShellGenerator


class TestPowerShellGenerator:
    """Tests for PowerShellGenerator."""

    @pytest.fixture
    def generator(self):
        """Create a PowerShell generator."""
        return PowerShellGenerator()

    def test_generate_audit_script(self, generator):
        """Test audit script generation."""
        script = generator.generate_audit_script(r"\\nas\share", r"C:\temp\output.json")

        assert "param(" in script
        assert "$RootPath" in script
        assert "$OutputJson" in script
        assert "Get-Acl" in script
        assert "Directory" in script or "Directory" in script

    def test_generate_apply_script_simulate(self, generator):
        """Test apply script generation in simulate mode."""
        targets = [
            RemediationTarget(
                path=r"\\nas\share\Finance",
                identity=r"DOM\Finance_RW",
                permission=PermissionType.WRITE,
                apply=True,
            ),
        ]

        script = generator.generate_apply_script(
            targets,
            r"C:\temp\apply.ps1",
            simulate=True,
        )

        assert "SIMULATION MODE" in script
        assert "[switch]" in script
        assert "FullControl" in script or "Full" in script
        assert "Modify" in script or "WRITE" in script

    def test_generate_apply_script_apply(self, generator):
        """Test apply script generation in apply mode."""
        targets = [
            RemediationTarget(
                path=r"\\nas\share\Finance",
                identity=r"DOM\Finance_RW",
                permission=PermissionType.WRITE,
                apply=True,
            ),
        ]

        script = generator.generate_apply_script(
            targets,
            r"C:\temp\apply.ps1",
            simulate=False,
        )

        assert "APPLY MODE" in script or "Apply" in script
        assert "Set-Acl" in script

    def test_generate_backup_script(self, generator):
        """Test backup script generation."""
        paths = [
            r"\\nas\share\Folder1",
            r"\\nas\share\Folder2",
        ]

        script = generator.generate_backup_script(
            paths,
            r"C:\temp\backup.csv",
            "run_001",
        )

        assert "param(" in script
        assert "$PathsJson" in script
        assert "Get-Acl" in script
        assert "SDDL" in script or "Sddl" in script
        assert "run_001" in script

    def test_generate_simulate_script_from_plan(self, generator):
        """Test simulate script generation from plan."""
        plan = [
            PlanEntry(
                action=PlanAction.ADD,
                path=r"\\nas\share\Finance",
                identity=r"DOM\Domain Admins",
                permission=PermissionType.FULL,
                comment="New entry",
            ),
            PlanEntry(
                action=PlanAction.REMOVE,
                path=r"\\nas\share\Finance",
                identity=r"Everyone",
                permission=PermissionType.READ,
                comment="Not needed",
            ),
            PlanEntry(
                action=PlanAction.KEEP,
                path=r"\\nas\share\Finance",
                identity=r"DOM\Finance_RW",
                permission=PermissionType.WRITE,
                comment="OK",
            ),
        ]

        script = generator.generate_simulate_script_from_plan(
            plan,
            r"C:\temp\simulate.ps1",
        )

        assert "[+ADD]" in script or "ADD" in script
        assert "[-REMOVE]" in script or "REMOVE" in script
        assert "[KEEP]" in script or "KEEP" in script
        assert "SIMULATION COMPLETE" in script

    def test_save_script_utf8_bom(self, generator, temp_dir):
        """Test saving script with UTF-8 BOM."""
        script = "param([string]$Test)"
        filepath = os.path.join(temp_dir, "test_script.ps1")

        generator.save_script(script, filepath)

        with open(filepath, "rb") as f:
            content = f.read()

        assert content.startswith(b"\xef\xbb\xbf")

    def test_permission_to_powershell_rights_full(self, generator):
        """Test permission to PowerShell rights mapping for FULL."""
        from core.policy import PolicyEngine

        policy = PolicyEngine()

        result = policy.permission_to_powershell_rights(PermissionType.FULL)
        assert result == "FullControl"

    def test_permission_to_powershell_rights_read(self, generator):
        """Test permission to PowerShell rights mapping for READ."""
        from core.policy import PolicyEngine

        policy = PolicyEngine()

        result = policy.permission_to_powershell_rights(PermissionType.READ)
        assert result == "ReadAndExecute"

    def test_permission_to_powershell_rights_write(self, generator):
        """Test permission to PowerShell rights mapping for WRITE."""
        from core.policy import PolicyEngine

        policy = PolicyEngine()

        result = policy.permission_to_powershell_rights(PermissionType.WRITE)
        assert result == "Modify"

    def test_script_contains_container_inherit(self, generator):
        """Test that apply script uses ContainerInherit."""
        targets = [
            RemediationTarget(
                path=r"\\nas\share\Finance",
                identity=r"DOM\user",
                permission=PermissionType.WRITE,
                apply=True,
            ),
        ]

        script = generator.generate_apply_script(
            targets,
            r"C:\temp\apply.ps1",
            simulate=False,
        )

        assert "ContainerInherit" in script or "ObjectInherit" in script

    def test_script_handles_multiple_targets(self, generator):
        """Test script generation with multiple targets."""
        targets = [
            RemediationTarget(
                path=r"\\nas\share\Folder1",
                identity=r"DOM\user1",
                permission=PermissionType.FULL,
                apply=True,
            ),
            RemediationTarget(
                path=r"\\nas\share\Folder2",
                identity=r"DOM\user2",
                permission=PermissionType.READ,
                apply=True,
            ),
            RemediationTarget(
                path=r"\\nas\share\Folder3",
                identity=r"DOM\user3",
                permission=PermissionType.WRITE,
                apply=True,
            ),
        ]

        script = generator.generate_apply_script(
            targets,
            r"C:\temp\apply.ps1",
            simulate=False,
        )

        assert "APPLY MODE" in script
        assert "$TargetsJson" in script
        assert "$targets = $TargetsJson | ConvertFrom-Json" in script
        assert "FullControl" in script
        assert "ReadAndExecute" in script
        assert "Modify" in script
