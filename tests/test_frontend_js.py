"""Run the Node test of the graph builder (static/js/script.js) when node is available."""
import os
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_buildgraph_js():
    result = subprocess.run(["node", os.path.join(ROOT, "tests", "js", "test_buildgraph.js")],
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
