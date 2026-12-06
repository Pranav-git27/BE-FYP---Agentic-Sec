"""Pydantic v2 models for Tier 1 SARIF findings and AST context slices."""

from pydantic import BaseModel, Field


class Finding(BaseModel):
    """Normalized SAST finding extracted from a SARIF 2.1.0 report."""

    id: str = Field(..., min_length=1)
    rule_id: str = Field(..., min_length=1)
    cwe: str = Field(..., min_length=1)
    severity: str = Field(..., min_length=1)
    file_path: str = Field(..., min_length=1)
    start_line: int = Field(..., ge=1)
    end_line: int = Field(..., ge=1)
    message: str = Field(..., min_length=1)


class ContextSlice(BaseModel):
    """Bounded, comment-stripped AST slice around a vulnerable sink."""

    finding_id: str = Field(..., min_length=1)
    file_path: str = Field(..., min_length=1)
    sink_line: int = Field(..., ge=1)
    sliced_code: str
    full_file_tokens: int = Field(..., ge=0)
    sliced_tokens: int = Field(..., ge=0)
    reduction_percent: float = Field(..., ge=0.0, le=100.0)
    truncated: bool = False
