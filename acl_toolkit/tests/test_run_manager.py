"""Tests for run manager."""

import json
import os
import tempfile
import pytest
from pathlib import Path
from core.models import RunConfig
from core.run_manager import RunManager


class TestRunManager:
    """Tests for RunManager."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield tmpdir

    @pytest.fixture
    def run_manager(self, temp_dir):
        """Create a run manager."""
        return RunManager(temp_dir)

    def test_create_run(self, run_manager):
        """Test creating a new run."""
        config = run_manager.create_run(r"\\nas\share", r"C:\temp\run1")

        assert config.run_id.startswith("run_")
        assert config.root_path == r"\\nas\share"
        assert config.output_dir == r"C:\temp\run1"
        assert config.status == "created"
        assert config.timestamp != ""

    def test_create_run_default_output_dir(self, run_manager, temp_dir):
        """Test creating run with default output directory."""
        config = run_manager.create_run(r"\\nas\share")

        assert config.run_id.startswith("run_")
        assert config.output_dir.startswith(temp_dir)

    def test_update_status(self, run_manager):
        """Test updating run status."""
        run_manager.create_run(r"\\nas\share")
        initial_status = run_manager.current_run.status

        run_manager.update_status("auditing")

        assert run_manager.current_run.status == "auditing"
        assert initial_status == "created"

    def test_get_run(self, run_manager):
        """Test getting a run by ID."""
        created = run_manager.create_run(r"\\nas\share", r"C:\temp\run1")
        run_id = created.run_id

        loaded = run_manager.get_run(run_id)

        assert loaded is not None
        assert loaded.run_id == run_id
        assert loaded.root_path == r"\\nas\share"

    def test_get_run_not_found(self, run_manager):
        """Test getting non-existent run."""
        loaded = run_manager.get_run("non_existent_id")
        assert loaded is None

    def test_list_runs(self, run_manager):
        """Test listing all runs."""
        run_manager.create_run(r"\\nas\share\1")
        run_manager.create_run(r"\\nas\share\2")

        runs = run_manager.list_runs()

        assert len(runs) == 2

    def test_list_runs_sorted_by_timestamp(self, run_manager):
        """Test that runs are sorted by timestamp descending."""
        run_manager.create_run(r"\\nas\share\1")
        run_manager.create_run(r"\\nas\share\2")

        runs = run_manager.list_runs()

        for i in range(len(runs) - 1):
            assert runs[i].timestamp >= runs[i + 1].timestamp

    def test_get_output_path(self, run_manager):
        """Test getting output path for a file."""
        run_manager.create_run(r"\\nas\share", r"C:\temp\my_run")
        path = run_manager.get_output_path("audit.csv")

        assert "audit.csv" in path
        assert "my_run" in path

    def test_get_output_path_no_current_run(self, run_manager):
        """Test error when no current run."""
        with pytest.raises(ValueError):
            run_manager.get_output_path("audit.csv")

    def test_run_config_to_dict(self):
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

    def test_run_config_to_from_dict(self):
        """Test RunConfig roundtrip serialization."""
        original = RunConfig(
            run_id="run_001",
            root_path=r"\\nas\share",
            output_dir=r"C:\temp\run_001",
            timestamp="2024-01-01T12:00:00",
            status="completed",
        )

        data = original.to_dict()
        restored = RunConfig(**data)

        assert restored.run_id == original.run_id
        assert restored.root_path == original.root_path
        assert restored.status == original.status

    def test_run_output_dir_created(self, run_manager, temp_dir):
        """Test that output directory is created."""
        output_path = os.path.join(temp_dir, "new_run")
        run_manager.create_run(r"\\nas\share", output_path)

        assert os.path.exists(output_path)
        assert os.path.isdir(output_path)
