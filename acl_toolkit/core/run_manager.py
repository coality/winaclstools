"""Run manager for tracking audit runs."""

import json
import os
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

from core.models import RunConfig


class RunManager:
    """Manages audit run lifecycle."""

    def __init__(self, runs_dir: str):
        self.runs_dir = Path(runs_dir)
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.current_run: Optional[RunConfig] = None

    def create_run(self, root_path: str, output_dir: Optional[str] = None) -> RunConfig:
        """Create a new audit run."""
        run_id = (
            f"run_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}"
        )

        if output_dir is None:
            output_dir = str(self.runs_dir / run_id)

        run_dir = self.runs_dir / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        Path(output_dir).mkdir(parents=True, exist_ok=True)

        self.current_run = RunConfig(
            run_id=run_id,
            root_path=root_path,
            output_dir=output_dir,
            timestamp=datetime.now().isoformat(),
            status="created",
        )
        self._save_run_config()
        self._save_run_config_to_run_dir()
        return self.current_run

    def update_status(self, status: str) -> None:
        """Update current run status."""
        if self.current_run:
            self.current_run.status = status
            self._save_run_config()

    def get_run(self, run_id: str) -> Optional[RunConfig]:
        """Load a run by ID."""
        for run_dir in self.runs_dir.iterdir():
            if run_dir.is_dir():
                config_path = run_dir / "run_config.json"
                if config_path.exists():
                    with open(config_path, "r") as f:
                        data = json.load(f)
                        if data.get("run_id") == run_id:
                            return RunConfig(**data)
        return None

    def list_runs(self) -> list[RunConfig]:
        """List all runs."""
        runs = []
        for run_dir in self.runs_dir.iterdir():
            if run_dir.is_dir():
                config_path = run_dir / "run_config.json"
                if config_path.exists():
                    with open(config_path, "r") as f:
                        data = json.load(f)
                        runs.append(RunConfig(**data))
        return sorted(runs, key=lambda r: r.timestamp, reverse=True)

    def _save_run_config(self) -> None:
        """Save current run config to disk in output directory."""
        if self.current_run:
            config_path = Path(self.current_run.output_dir) / "run_config.json"
            with open(config_path, "w") as f:
                json.dump(self.current_run.to_dict(), f, indent=2)

    def _save_run_config_to_run_dir(self) -> None:
        """Save current run config to runs_dir for tracking."""
        if self.current_run:
            config_path = self.runs_dir / self.current_run.run_id / "run_config.json"
            with open(config_path, "w") as f:
                json.dump(self.current_run.to_dict(), f, indent=2)

    def get_output_path(self, filename: str) -> str:
        """Get full path for an output file in current run."""
        if not self.current_run:
            raise ValueError("No active run")
        return str(Path(self.current_run.output_dir) / filename)
