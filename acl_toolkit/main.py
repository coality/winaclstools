"""ACL Toolkit - Windows/NAS ACL Audit and Remediation Tool."""

import sys
from pathlib import Path

from ui.wizard import ACLWizard


def main():
    """Main entry point for ACL Toolkit."""
    project_root = Path(__file__).parent
    config_dir = project_root / "config"
    runs_dir = project_root / "runs"

    config_dir.mkdir(parents=True, exist_ok=True)
    runs_dir.mkdir(parents=True, exist_ok=True)

    wizard = ACLWizard(str(config_dir), str(runs_dir))

    try:
        wizard.run()
    except KeyboardInterrupt:
        print("\n\nInterrupted by user. Goodbye!")
        sys.exit(0)
    except Exception as e:
        print(f"\n\nFatal error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
