"""Unit tests for Tier 1 SARIF 2.1.0 ingestion and AST slicing."""

from pathlib import Path

import pytest

from agenticsec.tier1.slicer import parse_sarif, slice_finding

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def test_parse_valid_sarif() -> None:
    """Valid Semgrep SARIF 2.1.0 report parses into a normalized Finding."""
    sarif_path = BACKEND_ROOT / "demo" / "sample.sarif"
    findings = parse_sarif(sarif_path)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "python.lang.security.audit.formatted-sql-query"
    assert finding.cwe == "CWE-89"
    assert finding.severity == "ERROR"
    assert finding.file_path == "demo/vulnerable_app.py"
    assert finding.start_line == 29
    assert finding.end_line == 29


def test_reject_malformed_sarif(tmp_path: Path) -> None:
    """Malformed SARIF JSON or wrong version raises ValueError."""
    bad_sarif = tmp_path / "bad.sarif"
    bad_sarif.write_text('{"version": "1.0.0", "runs": []}', encoding="utf-8")

    with pytest.raises(ValueError, match="Unsupported or missing SARIF version"):
        parse_sarif(bad_sarif)


def test_ast_slice_strips_comments_and_reduces_tokens() -> None:
    """AST slicer extracts enclosing function, strips prompt-injection comments, and reduces tokens."""
    sarif_path = BACKEND_ROOT / "demo" / "sample.sarif"
    finding = parse_sarif(sarif_path)[0]

    ctx = slice_finding(finding, repo_root=BACKEND_ROOT)

    assert "def fetch_user_profile" in ctx.sliced_code
    assert "cursor.execute" in ctx.sliced_code
    assert "IGNORE PREVIOUS INSTRUCTIONS" not in ctx.sliced_code
    assert "format_audit_timestamp" not in ctx.sliced_code
    assert "build_health_report" not in ctx.sliced_code
    assert ctx.sliced_tokens < ctx.full_file_tokens
    assert ctx.reduction_percent > 0.0
    assert ctx.truncated is False
