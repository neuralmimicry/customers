"""Tracked files name no internal host, private address or personal home path."""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "scripts" / "qa" / "check_internal_hosts.py"


@pytest.mark.skipif(not (ROOT / ".git").exists(), reason="needs the git checkout")
@pytest.mark.parametrize("mode", ["--self-test", "--tree"])
def test_check_internal_hosts(mode):
    # The script prints FILE:LINE for each finding, or how to reproduce a withheld one.
    run = subprocess.run([sys.executable, str(CHECK), mode], cwd=ROOT, capture_output=True, text=True)
    if run.returncode:
        pytest.fail(run.stdout + run.stderr, pytrace=False)
