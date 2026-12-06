"""Tier 1: Deterministic SARIF 2.1.0 ingestion and Tree-sitter AST slicing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import tree_sitter_python as tspython
from tree_sitter import Language, Node, Parser

from agenticsec.tier1.models import ContextSlice, Finding

_PY_LANGUAGE = Language(tspython.language())


def _count_tokens(text: str) -> int:
    """Approximate token count using whitespace-delimited tokens."""
    return len(text.split())


def _extract_cwe(result: dict[str, Any], rule_meta: dict[str, Any]) -> str:
    """Extract a normalized CWE identifier from result or rule metadata."""
    for source in (result.get("properties"), rule_meta.get("properties")):
        if not isinstance(source, dict):
            continue
        cwe_val = source.get("cwe")
        if isinstance(cwe_val, str) and cwe_val.strip():
            return cwe_val.split(":")[0].strip()
        if isinstance(cwe_val, list) and cwe_val:
            first = str(cwe_val[0]).strip()
            if first:
                return first.split(":")[0].strip()
    return "CWE-UNKNOWN"


def _ensure(condition: bool, message: str) -> None:
    """Raise ValueError if a SARIF schema invariant is violated."""
    if not condition:
        raise ValueError(message)


def parse_sarif(sarif_path: Path) -> list[Finding]:
    """Validate a SARIF 2.1.0 JSON file and normalize results into Finding models.

    Raises:
        ValueError: If the file cannot be read, is not valid JSON, or violates
            required SARIF 2.1.0 structure.
    """
    if not sarif_path.is_file():
        raise ValueError(f"SARIF file not found: {sarif_path}")

    try:
        raw_data: Any = json.loads(sarif_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to parse SARIF JSON: {exc}") from exc

    _ensure(isinstance(raw_data, dict), "Malformed SARIF: root must be a JSON object")

    if raw_data.get("version") != "2.1.0":
        raise ValueError(
            f"Unsupported or missing SARIF version: {raw_data.get('version')!r}"
        )

    runs = raw_data.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("Malformed SARIF: 'runs' must be a non-empty list")

    findings: list[Finding] = []
    for run in runs:
        _ensure(isinstance(run, dict), "Malformed SARIF: each run must be an object")

        rules_by_id: dict[str, dict[str, Any]] = {}
        tool = run.get("tool")
        if isinstance(tool, dict):
            driver = tool.get("driver")
            if isinstance(driver, dict) and isinstance(driver.get("rules"), list):
                for rule in driver["rules"]:
                    if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                        rules_by_id[rule["id"]] = rule

        results = run.get("results")
        _ensure(isinstance(results, list), "Malformed SARIF: 'results' must be a list")

        for idx, result in enumerate(results):
            _ensure(
                isinstance(result, dict),
                f"Malformed SARIF: result[{idx}] must be an object",
            )

            rule_id = result.get("ruleId")
            if not isinstance(rule_id, str) or not rule_id.strip():
                raise ValueError(f"Malformed SARIF: result[{idx}] missing 'ruleId'")

            message_obj = result.get("message")
            _ensure(
                isinstance(message_obj, dict)
                and isinstance(message_obj.get("text"), str),
                f"Malformed SARIF: result[{idx}] missing 'message.text'",
            )
            message_text = message_obj["text"].strip()

            locations = result.get("locations")
            if not isinstance(locations, list) or not locations:
                raise ValueError(f"Malformed SARIF: result[{idx}] missing 'locations'")

            phys = (
                locations[0].get("physicalLocation")
                if isinstance(locations[0], dict)
                else None
            )
            if not isinstance(phys, dict):
                phys = None
            if phys is None:
                raise ValueError(
                    f"Malformed SARIF: result[{idx}] missing 'physicalLocation'"
                )

            artifact = phys.get("artifactLocation")
            if not isinstance(artifact, dict) or not isinstance(
                artifact.get("uri"), str
            ):
                artifact = None
            if artifact is None:
                raise ValueError(
                    f"Malformed SARIF: result[{idx}] missing 'artifactLocation.uri'"
                )

            region = phys.get("region")
            if not isinstance(region, dict) or not isinstance(
                region.get("startLine"), int
            ):
                region = None
            if region is None:
                raise ValueError(
                    f"Malformed SARIF: result[{idx}] missing integer 'region.startLine'"
                )

            start_line = region["startLine"]
            end_line = region.get("endLine", start_line)
            if not isinstance(end_line, int) or end_line < start_line:
                raise ValueError(
                    f"Malformed SARIF: result[{idx}] invalid 'region.endLine'"
                )

            file_path = artifact["uri"].strip()
            level = str(result.get("level", "error")).upper()
            cwe = _extract_cwe(result, rules_by_id.get(rule_id, {}))

            findings.append(
                Finding(
                    id=f"{rule_id}:{file_path}:{start_line}",
                    rule_id=rule_id,
                    cwe=cwe,
                    severity=level,
                    file_path=file_path,
                    start_line=start_line,
                    end_line=end_line,
                    message=message_text,
                )
            )

    return findings


def _find_enclosing_function(root: Node, target_line_0idx: int) -> Node | None:
    """Return the innermost function_definition containing target_line_0idx."""
    best: Node | None = None
    stack: list[Node] = [root]
    while stack:
        node = stack.pop()
        if node.start_point[0] <= target_line_0idx <= node.end_point[0]:
            if node.type == "function_definition":
                best = node
            stack.extend(reversed(node.children))
    return best


def _collect_strip_ranges(node: Node) -> list[tuple[int, int]]:
    """Collect byte ranges of all comments and docstrings within a CST subtree."""
    ranges: list[tuple[int, int]] = []
    stack: list[Node] = [node]
    while stack:
        curr = stack.pop()
        if curr.type == "comment":
            ranges.append((curr.start_byte, curr.end_byte))
            continue
        if (
            curr.type == "expression_statement"
            and curr.child_count == 1
            and curr.children[0].type == "string"
        ):
            ranges.append((curr.start_byte, curr.end_byte))
            continue
        stack.extend(curr.children)
    return sorted(ranges, reverse=True)


def _strip_comments_and_docstrings(source_bytes: bytes, scope_node: Node) -> str:
    """Remove comments and docstrings from scope_node while keeping code intact."""
    start_offset = scope_node.start_byte
    scoped = bytearray(source_bytes[start_offset : scope_node.end_byte])

    for abs_start, abs_end in _collect_strip_ranges(scope_node):
        rel_start = abs_start - start_offset
        rel_end = abs_end - start_offset
        del scoped[rel_start:rel_end]

    lines = [
        line.rstrip()
        for line in scoped.decode("utf-8").splitlines()
        if line.strip()
    ]
    return "\n".join(lines)


def _prune_to_token_budget(
    code: str,
    scope_start_line: int,
    sink_line: int,
    max_tokens: int,
) -> tuple[str, bool]:
    """Prune lines farthest from sink_line if code exceeds max_tokens."""
    if _count_tokens(code) <= max_tokens:
        return code, False

    indexed_lines = [
        (scope_start_line + idx, line)
        for idx, line in enumerate(code.splitlines())
    ]
    # Keep lines closest to sink_line until token budget is satisfied.
    by_distance = sorted(
        indexed_lines,
        key=lambda item: (abs(item[0] - sink_line), item[0]),
    )

    kept: list[tuple[int, str]] = []
    running_tokens = 0
    for line_no, text in by_distance:
        line_tokens = _count_tokens(text)
        if running_tokens + line_tokens > max_tokens and kept:
            continue
        if running_tokens + line_tokens <= max_tokens:
            kept.append((line_no, text))
            running_tokens += line_tokens

    kept.sort(key=lambda item: item[0])
    return "\n".join(text for _, text in kept), True


def slice_finding(
    finding: Finding,
    repo_root: Path,
    max_tokens: int = 2000,
) -> ContextSlice:
    """Extract a comment-stripped, token-bounded AST slice around a finding."""
    target_path = repo_root / finding.file_path
    if not target_path.is_file():
        raise FileNotFoundError(f"Target source file not found: {target_path}")

    source_text = target_path.read_text(encoding="utf-8")
    source_bytes = source_text.encode("utf-8")
    full_file_tokens = _count_tokens(source_text)

    parser = Parser(_PY_LANGUAGE)
    tree = parser.parse(source_bytes)

    target_line_0idx = finding.start_line - 1
    scope_node = _find_enclosing_function(tree.root_node, target_line_0idx)
    if scope_node is None:
        scope_node = tree.root_node

    stripped_code = _strip_comments_and_docstrings(source_bytes, scope_node)
    scope_start_line = scope_node.start_point[0] + 1

    bounded_code, truncated = _prune_to_token_budget(
        code=stripped_code,
        scope_start_line=scope_start_line,
        sink_line=finding.start_line,
        max_tokens=max_tokens,
    )

    sliced_tokens = _count_tokens(bounded_code)
    reduction_percent = (
        round(max(0.0, (1.0 - (sliced_tokens / full_file_tokens)) * 100.0), 2)
        if full_file_tokens > 0
        else 0.0
    )

    return ContextSlice(
        finding_id=finding.id,
        file_path=finding.file_path,
        sink_line=finding.start_line,
        sliced_code=bounded_code,
        full_file_tokens=full_file_tokens,
        sliced_tokens=sliced_tokens,
        reduction_percent=reduction_percent,
        truncated=truncated,
    )


def main() -> None:
    """Run the Tier 1 AST slicer demo on backend/demo/sample.sarif."""
    backend_root = Path(__file__).resolve().parents[3]
    demo_sarif = backend_root / "demo" / "sample.sarif"
    parsed_findings = parse_sarif(demo_sarif)

    print("=" * 72)
    print("AgenticSec Tier 1 — Deterministic AST Slicer Demo")
    print("=" * 72)
    for item in parsed_findings:
        ctx = slice_finding(item, repo_root=backend_root)
        print(f"Finding ID   : {ctx.finding_id}")
        print(f"CWE / Sev    : {item.cwe} | {item.severity}")
        print(f"Location     : {ctx.file_path}:{ctx.sink_line}")
        print(
            f"Token Budget : {ctx.sliced_tokens} / {ctx.full_file_tokens} tokens "
            f"({ctx.reduction_percent}% reduction, truncated={ctx.truncated})"
        )
        print("-" * 72)
        print(ctx.sliced_code)
        print("=" * 72)


if __name__ == "__main__":
    main()
