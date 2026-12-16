"""Pydantic request models and small validation helpers."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9!#$%&'+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'+/=?^_`{|}~-]+)*"
    r"@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$"
)


def is_valid_email(value: str) -> bool:
    cleaned = (value or "").strip()
    if not cleaned or len(cleaned) > 254 or ".." in cleaned:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return False
    return bool(_EMAIL_RE.match(cleaned))


def _check_email(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if not is_valid_email(cleaned):
        raise ValueError("must be a valid email address")
    return cleaned


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class CheckRequest(StrictModel):
    url: str = Field(min_length=1, max_length=4096)
    user_email: str | None = Field(default=None, max_length=254)

    @field_validator("user_email")
    @classmethod
    def validate_user_email(cls, value: str | None) -> str | None:
        return _check_email(value)


class BulkCheckRequest(StrictModel):
    """Up to 50 URLs checked in one request. Invalid entries are reported individually."""

    urls: list[str] = Field(min_length=1, max_length=50)
    user_email: str | None = Field(default=None, max_length=254)

    @field_validator("urls")
    @classmethod
    def validate_urls(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            text = item.strip()
            if not text:
                raise ValueError("URLs must not be empty")
            if len(text) > 4096:
                raise ValueError("each URL must be at most 4096 characters")
            cleaned.append(text)
        return cleaned

    @field_validator("user_email")
    @classmethod
    def validate_user_email(cls, value: str | None) -> str | None:
        return _check_email(value)


def _check_note(value: str, *, field: str = "Note") -> str:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{field}s must not contain control characters")
    return value


class ReportCreate(StrictModel):
    verdict_id: int = Field(gt=0, le=2_147_483_647)
    note: str = Field(default="", max_length=500)
    reporter_email: str | None = Field(default=None, max_length=254)

    @field_validator("note")
    @classmethod
    def validate_note(cls, value: str) -> str:
        return _check_note(value)

    @field_validator("reporter_email")
    @classmethod
    def validate_reporter_email(cls, value: str | None) -> str | None:
        return _check_email(value)


class ReportUpdate(StrictModel):
    status: Literal["open", "reviewed", "dismissed"]


class ListCreate(StrictModel):
    kind: Literal["allow", "block"]
    domain: str = Field(min_length=1, max_length=2048)
    note: str = Field(default="", max_length=500)

    @field_validator("note")
    @classmethod
    def validate_note(cls, value: str) -> str:
        return _check_note(value)


