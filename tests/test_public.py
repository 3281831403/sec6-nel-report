"""Public smoke tests for NEL policies."""

from __future__ import annotations

from nelx import audit, parse_nel, should_report


def test_policy_fields_are_parsed() -> None:
    parsed = parse_nel('report_to="default", max_age=3600, include_subdomains')
    assert parsed["report_to"] == "default"
    assert parsed["max_age"] == 3600
    assert parsed["include_subdomains"] is True
    assert parsed["codes"] == []


def test_missing_fields_use_documented_defaults() -> None:
    parsed = parse_nel('report_to="default"')
    assert parsed["max_age"] == 86400
    assert parsed["success_fraction"] == 0.0
    assert parsed["failure_fraction"] == 1.0


def test_zero_max_age_disables_reports() -> None:
    policy = parse_nel('report_to="default", max_age=0')
    assert should_report(policy, "https://example.com/a", True) is False
    assert should_report(policy, "https://example.com/a", False) is False


def test_failures_are_reported_by_default() -> None:
    policy = parse_nel('report_to="default"')
    assert should_report(policy, "https://example.com/a", True) is True
    assert should_report(policy, "https://example.com/a", False) is False


def test_audit_counts_reports() -> None:
    report = audit(
        [
            {"headers": {"nel": 'report_to="default"'}, "url": "https://example.com/a", "failed": True},
            {"headers": {"nel": 'report_to="default", max_age=0'}, "url": "https://example.com/b", "failed": True},
        ]
    )
    assert report["reported"] == 1
    assert report["skipped"] == 1