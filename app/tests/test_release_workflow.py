"""Verify the actual trusted-fork release condition, without publishing anything."""
import re
from pathlib import Path

import pytest

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/main.yml"


@pytest.mark.parametrize("repo,event,ref,allowed", [
    ("Laisky/metube", "push", "refs/heads/master", True),
    ("Laisky/metube", "workflow_dispatch", "refs/heads/master", True),
    ("Laisky/metube", "pull_request", "refs/heads/master", False),
    ("Laisky/metube", "pull_request_target", "refs/heads/master", False),
    ("Laisky/metube", "push", "refs/heads/feature", False),
    ("Laisky/metube", "workflow_dispatch", "refs/heads/feature", False),
    ("Laisky/metube", "push", "refs/tags/master", False),
    ("other/metube", "push", "refs/heads/master", False),
    ("other/metube", "workflow_dispatch", "refs/heads/master", False),
])
def test_publish_event_boundary(repo, event, ref, allowed):
    workflow = WORKFLOW.read_text()
    gate = workflow.split("  publish-fork:\n", 1)[1]
    condition = re.search(r"^    if: (.+)$", gate, re.MULTILINE).group(1)
    match = re.fullmatch(
        r"github\.repository == '([^']+)' && \(github\.event_name == '([^']+)'"
        r" \|\| github\.event_name == '([^']+)'\) && github\.ref == '([^']+)'",
        condition,
    )
    assert match is not None
    trusted, first, second, branch = match.groups()
    assert (repo == trusted and event in (first, second) and ref == branch) is allowed
    assert "    needs: image-check\n" in gate
    assert "      packages: write\n" in gate
    assert "permissions:\n  contents: read\n" in workflow
    assert "  cancel-in-progress: true\n" in workflow
    assert "  deploy:" not in workflow
