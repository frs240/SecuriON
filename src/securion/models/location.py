"""Structured source-code location (CLI_AND_DATA_CONTRACTS.md section 4)."""

from __future__ import annotations

import posixpath
import re
from pathlib import PurePosixPath

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_DRIVE_LETTER = re.compile(r"^[A-Za-z]:/")


class CodeLocation(BaseModel):
    """Where a finding sits in source.

    Fields the engine did not supply stay ``None`` — line/column numbers are
    never invented (CLI_AND_DATA_CONTRACTS.md section 4).
    """

    model_config = ConfigDict(frozen=False)

    file_path: str
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)
    start_column: int | None = Field(default=None, ge=1)
    end_column: int | None = Field(default=None, ge=1)
    symbol: str | None = None

    @field_validator("file_path")
    @classmethod
    def _relative_posix_path(cls, value: str) -> str:
        text = value.strip().replace("\\", "/")
        if not text:
            raise ValueError("file_path must not be empty")
        if text.startswith("/") or text.startswith("//") or _DRIVE_LETTER.match(text):
            raise ValueError("file_path must be relative to the scan root, not absolute")
        normalised = posixpath.normpath(text)
        if normalised.startswith("..") or normalised == ".":
            raise ValueError("file_path must stay inside the scan root")
        return normalised

    @model_validator(mode="after")
    def _fill_end_line(self) -> CodeLocation:
        if self.start_line is not None and self.end_line is None:
            self.end_line = self.start_line
        if (
            self.start_line is not None
            and self.end_line is not None
            and self.end_line < self.start_line
        ):
            raise ValueError("end_line must not precede start_line")
        return self

    @property
    def location_available(self) -> bool:
        return self.start_line is not None

    @property
    def posix_path(self) -> str:
        return str(PurePosixPath(self.file_path))
