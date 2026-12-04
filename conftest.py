"""Repository-wide pytest settings.

REX_FAIL_ON_SKIP=1 (set in CI) makes any skipped test fail the run, naming the test and its reason. A skip in
CI means a check silently did not run, which is worse than a failure (tests/repo/test_no_skips.py). On a
developer machine skips stay allowed: the reason says what to install or set.
"""

from __future__ import annotations

import os

import pytest


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if os.environ.get("REX_FAIL_ON_SKIP") != "1":
        return
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    skipped = reporter.stats.get("skipped", []) if reporter else []
    if not skipped:
        return
    for report in skipped:
        reason = report.longrepr[2] if isinstance(report.longrepr, tuple) else str(report.longrepr)
        print(f"\nREX-SKIP {report.nodeid}: {reason}")
    print(f"REX-SKIP {len(skipped)} skipped test(s): REX_FAIL_ON_SKIP=1 allows none")
    session.exitstatus = pytest.ExitCode.TESTS_FAILED
