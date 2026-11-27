"""Typed schedule and durable run-history records."""

from __future__ import annotations

import hashlib
from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


def plan_id_for_run(run_id: str) -> str:
    digest = hashlib.sha256(run_id.encode()).hexdigest()[:20]
    return f"plan-scheduled-{digest}"


class NotifyMode(StrEnum):
    PER_EVENT = "per_event"
    DIGEST = "digest"


class ScheduleRunStatus(StrEnum):
    CLAIMED = "claimed"
    PROCESSING = "processing"
    WAITING = "waiting"
    PROPOSED = "proposed"
    CANCELED = "canceled"
    VERIFIED = "verified"
    FAILED = "failed"
    SKIPPED = "skipped"
    # Executed, and its outcome never reported within the tenant's compliance check-in
    # threshold: neither verified nor failed (migrations/0005).
    NOT_REPORTED = "not_reported"


class ScheduleCreate(BaseModel):
    scenario_id: str = "remediation-dispatch"
    params: dict[str, Any]
    cadence: str
    # The IANA zone the cadence is read in: the person creating it says which.
    timezone: str
    binding: str | None = None
    notify: NotifyMode = NotifyMode.DIGEST
    enabled: bool = True
    created_by: str
    run_now: bool = False

    @field_validator("scenario_id", "cadence", "timezone", "created_by")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be blank")
        return value.strip()


class Schedule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: str(uuid4()))
    scenario_id: str
    params: dict[str, Any]
    cadence: str
    timezone: str
    binding: str | None = None
    notify: NotifyMode = NotifyMode.DIGEST
    enabled: bool = True
    last_run: datetime | None = None
    next_run: datetime
    created_by: str
    created_by_id: str | None = None
    created_at: datetime
    updated_at: datetime
    last_outcome: ScheduleRunStatus | None = None
    last_note: str = ""
    # The latest occurrence no tick claimed before the next came due, and why.
    last_skipped_at: datetime | None = None
    last_skipped_note: str = ""


class ScheduleRun(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    schedule_id: str
    scheduled_for: datetime
    claimed_at: datetime
    status: ScheduleRunStatus = ScheduleRunStatus.CLAIMED
    processing_from: ScheduleRunStatus | None = None
    processing_started_at: datetime | None = None
    processing_token: str | None = None
    lease_until: datetime | None = None
    execution_started_at: datetime | None = None
    plan_id: str | None = None
    execution_run_id: str | None = None
    execute_after: datetime | None = None
    # A notify-window run's own notifications (outbox dedup keys): it executes only
    # if one of them reached someone.
    notice_keys: list[str] = Field(default_factory=list)
    # Executed, and its device's result not yet reported: the scheduler reads it again
    # no earlier than this (schedule.runner.IME_CHECKIN after its last read).
    verify_after: datetime | None = None
    completed_at: datetime | None = None
    canceled_at: datetime | None = None
    canceled_by: str | None = None
    canceled_by_id: str | None = None
    grant_class_key: str | None = None
    grant_id: str | None = None
    grant_version: int | None = None
    reserved_targets: int = 0
    policy_local_date: str | None = None
    note: str = ""


__all__ = [
    "NotifyMode",
    "Schedule",
    "ScheduleCreate",
    "ScheduleRun",
    "ScheduleRunStatus",
]
