"""Pytest configuration and shared fixtures."""

import pytest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture
def temp_dir(tmp_path):
    """Provide a temporary directory for tests."""
    return str(tmp_path)
