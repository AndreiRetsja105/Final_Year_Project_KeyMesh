"""Shared pytest setup: write the result of every test into logs/pytest.log,
next to the audit events that the services logged during that test."""
import logging

results = logging.getLogger("keymesh.tests")

# TestClient logs every HTTP request; keep only warnings so the log stays readable
logging.getLogger("httpx").setLevel(logging.WARNING)


def pytest_runtest_logreport(report):
    # 'call' is the test itself (setup/teardown are only logged if they fail)
    if report.when == "call" or report.outcome == "failed":
        level = logging.INFO if report.passed else logging.ERROR
        results.log(level, "%s %s (%.2fs)", report.outcome.upper(), report.nodeid, report.duration)
