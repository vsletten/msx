"""Atomic per-tenant JSON schedule store and five-field cron evaluator."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from msx_agent.hosting import LEASE_SECONDS
from msx_agent.identity import audit_actor_id
from msx_agent.persistence.file import FileJsonRepo, FileLocks
from msx_agent.persistence.protocols import Locks, ScheduleRepo
from msx_agent.schedule.model import (
    Schedule,
    ScheduleCreate,
    ScheduleRun,
    ScheduleRunStatus,
    plan_id_for_run,
)
from msx_agent.workflow import emit

# The longest Gregorian gap between occurrences of a date is eight years: Feb 29,
# 2096 to Feb 29, 2104 (1900, 2100 and 2200 aren't leap years). A cadence with no
# occurrence in that span never has one.
SEARCH_HORIZON = timedelta(days=8 * 366)


class CronExpression:
    """Validated five-field cron with lists, ranges, wildcards, and steps."""

    def __init__(self, expression: str) -> None:
        fields = expression.split()
        if len(fields) != 5:
            raise ValueError("cadence must be a five-field cron expression")
        self.expression = expression
        self.minutes, self._minute_any = self._parse(fields[0], 0, 59)
        self.hours, self._hour_any = self._parse(fields[1], 0, 23)
        self.days, self._day_any = self._parse(fields[2], 1, 31)
        self.months, self._month_any = self._parse(fields[3], 1, 12)
        self.weekdays, self._weekday_any = self._parse(fields[4], 0, 7, sunday=True)

    @staticmethod
    def _parse(
        value: str, minimum: int, maximum: int, *, sunday: bool = False
    ) -> tuple[set[int], bool]:
        values: set[int] = set()
        wildcard = value == "*"
        for part in value.split(","):
            base, slash, raw_step = part.partition("/")
            step = int(raw_step) if slash else 1
            if step < 1:
                raise ValueError("cron step must be positive")
            if base == "*":
                start, end = minimum, maximum
            elif "-" in base:
                raw_start, raw_end = base.split("-", 1)
                start, end = int(raw_start), int(raw_end)
            else:
                start = end = int(base)
            if start < minimum or end > maximum or start > end:
                raise ValueError(f"cron field {value!r} is outside {minimum}-{maximum}")
            values.update(range(start, end + 1, step))
        if sunday and 7 in values:
            values.remove(7)
            values.add(0)
        return values, wildcard

    def matches(self, local: datetime) -> bool:
        return (
            local.minute in self.minutes and local.hour in self.hours and self._date_matches(local)
        )

    def _date_matches(self, local: datetime) -> bool:
        # Python Monday=0; cron Sunday=0.
        weekday = (local.weekday() + 1) % 7
        day_matches = local.day in self.days
        weekday_matches = weekday in self.weekdays
        if self._day_any:
            date_matches = weekday_matches
        elif self._weekday_any:
            date_matches = day_matches
        else:
            date_matches = day_matches or weekday_matches
        return local.month in self.months and date_matches

    def next_after(self, instant: datetime, timezone: str) -> datetime:
        if instant.tzinfo is None:
            raise ValueError("schedule clock must be timezone-aware")
        try:
            zone = ZoneInfo(timezone)
        except ZoneInfoNotFoundError as exc:
            raise ValueError(f"unknown IANA timezone {timezone!r}") from exc
        # Instants are compared in UTC: two wall times in one zone compare by their
        # clock faces, so in a fall-back hour 01:45 PDT would sort after 01:30 PST
        # though it came first.
        start = instant.astimezone(UTC).replace(second=0, microsecond=0) + timedelta(minutes=1)
        limit = start + SEARCH_HORIZON
        day = start.astimezone(zone).replace(hour=0, minute=0, fold=0)
        hours, minutes = sorted(self.hours), sorted(self.minutes)
        # Search allowed wall-clock candidates, rather than every intervening minute.
        # A wall time a fall-back repeats is its first occurrence (cron runs it
        # once); one a spring-forward skips is read at the offset before the change.
        while day.astimezone(UTC) < limit:
            if self._date_matches(day):
                for hour in hours:
                    for minute in minutes:
                        candidate = day.replace(hour=hour, minute=minute, fold=0).astimezone(UTC)
                        if start <= candidate < limit:
                            return candidate
            day += timedelta(days=1)
        raise ValueError("cron expression never occurs (no date matches it in any eight years)")


class ScheduleStore:
    """Durable check-and-set store; file locking protects concurrent timer ticks."""

    def __init__(
        self,
        path: Path,
        *,
        repo: ScheduleRepo | None = None,
        locks: Locks | None = None,
    ) -> None:
        self.path = path
        self.lock_path = path.with_suffix(path.suffix + ".lock")
        self.repo = repo or FileJsonRepo(path)
        self.locks = locks or FileLocks({"schedule": self.lock_path})
        self.lease_seconds = LEASE_SECONDS

    @contextmanager
    def _locked(self) -> Iterator[None]:
        with self.locks.mutex("schedule"):
            yield

    def _read(self) -> tuple[list[Schedule], list[ScheduleRun]]:
        raw = self.repo.read()
        return (
            [Schedule.model_validate(item) for item in raw.get("schedules", [])],
            [ScheduleRun.model_validate(item) for item in raw.get("runs", [])],
        )

    def _write(self, schedules: list[Schedule], runs: list[ScheduleRun]) -> None:
        payload = {
            "schedules": [json.loads(item.model_dump_json()) for item in schedules],
            "runs": [json.loads(item.model_dump_json()) for item in runs],
        }
        self.repo.write(payload)

    def add(self, request: ScheduleCreate, *, now: datetime) -> Schedule:
        now = _aware(now)
        cron = CronExpression(request.cadence)
        # Validate the zone even when run_now is selected.
        cron.next_after(now, request.timezone)
        next_run = now if request.run_now else cron.next_after(now, request.timezone)
        schedule = Schedule(
            **request.model_dump(exclude={"run_now"}),
            next_run=next_run,
            created_by_id=audit_actor_id(request.created_by),
            created_at=now,
            updated_at=now,
        )
        with self._locked():
            schedules, runs = self._read()
            schedules.append(schedule)
            self._write(schedules, runs)
        return schedule

    def list(self) -> list[Schedule]:
        with self.locks.read("schedule"):
            schedules, _ = self._read()
        return sorted(schedules, key=lambda item: item.created_at, reverse=True)

    def get(self, schedule_id: str) -> Schedule:
        with self.locks.read("schedule"):
            schedules, _ = self._read()
        found = next((item for item in schedules if item.id == schedule_id), None)
        if found is None:
            self.repo.check_visible("schedule", schedule_id)
            raise KeyError(schedule_id)
        return found

    def pause(self, schedule_id: str, *, now: datetime, enabled: bool = False) -> Schedule:
        now = _aware(now)
        with self._locked():
            schedules, runs = self._read()
            found = next((item for item in schedules if item.id == schedule_id), None)
            if found is None:
                self.repo.check_visible("schedule", schedule_id)
                raise KeyError(schedule_id)
            if enabled and not found.enabled and found.next_run <= now:
                # A paused schedule owes nothing for its pause: it resumes at its next
                # occurrence, and runs it didn't make while paused aren't missed.
                found.next_run = CronExpression(found.cadence).next_after(now, found.timezone)
            found.enabled = enabled
            found.updated_at = now
            self._write(schedules, runs)
            return found

    def remove(
        self, schedule_id: str, *, now: datetime | None = None, by: str = "schedule removal"
    ) -> None:
        observed = _aware(now or datetime.now(UTC))
        with self._locked():
            schedules, runs = self._read()
            retained = [item for item in schedules if item.id != schedule_id]
            if len(retained) == len(schedules):
                self.repo.check_visible("schedule", schedule_id)
                raise KeyError(schedule_id)
            if any(
                run.schedule_id == schedule_id and run.status is ScheduleRunStatus.PROCESSING
                for run in runs
            ):
                raise ValueError("schedule has a processing run; retry removal after it finishes")
            for run in runs:
                if run.schedule_id == schedule_id and run.status in {
                    ScheduleRunStatus.CLAIMED,
                    ScheduleRunStatus.WAITING,
                }:
                    run.status = ScheduleRunStatus.CANCELED
                    run.completed_at = observed
                    run.canceled_at = observed
                    run.canceled_by = by
                    run.canceled_by_id = audit_actor_id(by)
                    run.note = (
                        "Canceled because the schedule was removed; no writes executed"
                        if run.execution_started_at is None
                        # Executed, its outcome not yet reported: the plan keeps it.
                        else f"Schedule removed before plan {run.plan_id} reported its "
                        "outcome; it stays executed and can be verified from its record"
                    )
            # Run history remains as an immutable audit record.
            self._write(retained, runs)

    def claim_processing(
        self,
        run_id: str,
        *,
        now: datetime,
        lease: timedelta | None = None,
    ) -> ScheduleRun | None:
        """Atomically lease one claimed/waiting run to exactly one processor."""

        now = _aware(now)
        lease = lease or timedelta(seconds=self.lease_seconds)
        with self._locked():
            schedules, runs = self._read()
            index = next((i for i, item in enumerate(runs) if item.id == run_id), None)
            if index is None:
                raise KeyError(run_id)
            run = runs[index]
            if run.status is ScheduleRunStatus.PROCESSING:
                expiry = run.lease_until or (
                    run.processing_started_at + lease if run.processing_started_at else None
                )
                if expiry is None or now < expiry:
                    return None
                prior = run.processing_from or ScheduleRunStatus.CLAIMED
            elif run.status in {ScheduleRunStatus.CLAIMED, ScheduleRunStatus.WAITING}:
                prior = run.status
            else:
                return None
            run.processing_from = prior
            run.processing_started_at = now
            run.processing_token = uuid.uuid4().hex
            run.lease_until = now + lease
            run.status = ScheduleRunStatus.PROCESSING
            runs[index] = run
            self._write(schedules, runs)
            return run

    def heartbeat(self, run_id: str, token: str, *, now: datetime) -> None:
        now = _aware(now)
        with self._locked():
            schedules, runs = self._read()
            run = next((item for item in runs if item.id == run_id), None)
            if (
                run is None
                or run.status is not ScheduleRunStatus.PROCESSING
                or run.processing_token != token
            ):
                raise ValueError("schedule ownership changed; stale worker may not renew")
            run.lease_until = now + timedelta(seconds=self.lease_seconds)
            self._write(schedules, runs)

    def release_processing(self, run_id: str, token: str, *, now: datetime) -> ScheduleRun:
        """Return a contended tick to its prior state, fenced by its claim token."""
        run = self.get_run(run_id)
        if run.status is not ScheduleRunStatus.PROCESSING or run.processing_token != token:
            raise ValueError("schedule ownership changed; stale worker may not release")
        run.status = run.processing_from or ScheduleRunStatus.CLAIMED
        run.processing_from = None
        run.processing_started_at = None
        run.note = "database busy before lifecycle completion; retry this run"
        # update_run compares the token again under the lock, so an intervening
        # replacement claim cannot be released by this stale snapshot.
        return self.update_run(run, now=now)

    def reserve_grant_capacity(
        self,
        run_id: str,
        *,
        class_key: str,
        targets: int,
        local_date: str,
        max_targets_per_day: int | None,
    ) -> bool:
        """Atomically reserve a grant's daily capacity across every schedule."""

        if targets < 0:
            raise ValueError("reserved targets cannot be negative")
        with self._locked():
            schedules, runs = self._read()
            index = next((i for i, item in enumerate(runs) if item.id == run_id), None)
            if index is None:
                raise KeyError(run_id)
            run = runs[index]
            if run.grant_class_key is not None:
                return (
                    run.grant_class_key == class_key
                    and run.reserved_targets == targets
                    and run.policy_local_date == local_date
                )
            used = sum(
                item.reserved_targets
                for item in runs
                if item.id != run_id
                and item.grant_class_key == class_key
                and item.policy_local_date == local_date
            )
            if max_targets_per_day is not None and used + targets > max_targets_per_day:
                return False
            run.grant_class_key = class_key
            run.reserved_targets = targets
            run.policy_local_date = local_date
            runs[index] = run
            self._write(schedules, runs)
            return True

    def claim_due(
        self,
        *,
        now: datetime,
        schedule_id: str | None = None,
    ) -> list[ScheduleRun]:
        """Claim each enabled schedule's due occurrence.

        An occurrence is missed only once the schedule's next one is due too: the
        latest due occurrence runs, and the earliest one it supersedes is recorded
        as skipped, with why, on the schedule itself. A schedule whose cadence or
        zone can't be evaluated is paused with that reason; the others still run."""
        now = _aware(now)
        claimed: list[ScheduleRun] = []
        created: list[ScheduleRun] = []
        changed = False
        with self._locked():
            schedules, runs = self._read()
            known = {run.id for run in runs}
            for schedule in schedules:
                if schedule_id is not None and schedule.id != schedule_id:
                    continue
                if not schedule.enabled or schedule.next_run > now:
                    continue
                changed = True
                try:
                    due, superseded, following = _due_occurrences(schedule, now)
                except ValueError as exc:
                    schedule.enabled = False
                    schedule.last_outcome = ScheduleRunStatus.FAILED
                    schedule.last_note = (
                        f"Paused: msx can't work out when this schedule runs next ({exc}). "
                        "Fix its cadence or time zone and create it again."
                    )
                    schedule.updated_at = now
                    continue
                schedule.next_run = following
                schedule.updated_at = now
                if superseded:
                    first = superseded[0]
                    skipped = ScheduleRun(
                        id=_run_id(schedule.id, first),
                        schedule_id=schedule.id,
                        scheduled_for=first,
                        claimed_at=now,
                        status=ScheduleRunStatus.SKIPPED,
                        completed_at=now,
                        note=_skipped_note(superseded, due),
                    )
                    if skipped.id not in known:
                        runs.append(skipped)
                        created.append(skipped)
                        known.add(skipped.id)
                        schedule.last_skipped_at = first
                        schedule.last_skipped_note = skipped.note
                run_id = _run_id(schedule.id, due)
                if run_id in known:
                    continue
                run = ScheduleRun(
                    id=run_id,
                    schedule_id=schedule.id,
                    scheduled_for=due,
                    claimed_at=now,
                )
                runs.append(run)
                known.add(run_id)
                claimed.append(run)
                created.append(run)
                schedule.last_outcome = run.status
                schedule.last_note = "Tick claimed atomically before plan creation"
                schedule.last_run = due
            if changed:
                self._write(schedules, runs)
            for run in created:
                _emit_run_transition(run, None)
        return claimed

    def list_runs(self, schedule_id: str | None = None) -> list[ScheduleRun]:
        with self.locks.read("schedule"):
            _, runs = self._read()
        filtered = (
            runs if schedule_id is None else [r for r in runs if r.schedule_id == schedule_id]
        )
        return sorted(filtered, key=lambda item: item.scheduled_for, reverse=True)

    def get_run(self, run_id: str) -> ScheduleRun:
        with self.locks.read("schedule"):
            _, runs = self._read()
        found = next((item for item in runs if item.id == run_id), None)
        if found is None:
            self.repo.check_visible("run", run_id)
            raise KeyError(run_id)
        return found

    def update_run(self, run: ScheduleRun, *, now: datetime) -> ScheduleRun:
        now = _aware(now)
        with self._locked():
            schedules, runs = self._read()
            index = next((i for i, item in enumerate(runs) if item.id == run.id), None)
            if index is None:
                raise KeyError(run.id)
            current = runs[index]
            previous_status = current.status
            if run.processing_token != current.processing_token and (
                run.processing_token or current.processing_token
            ):
                raise ValueError("schedule ownership changed; stale worker may not update")
            if run.status is not ScheduleRunStatus.PROCESSING:
                run.processing_token = None
                run.lease_until = None
            elif current.lease_until is not None:
                run.lease_until = max(run.lease_until or current.lease_until, current.lease_until)
            immutable_fields = (
                "execution_started_at",
                "execution_run_id",
                "grant_class_key",
                "grant_id",
                "grant_version",
                "reserved_targets",
                "policy_local_date",
            )
            for field in immutable_fields:
                prior = getattr(current, field)
                incoming = getattr(run, field)
                if prior not in {None, 0} and incoming != prior:
                    setattr(run, field, prior)
            terminal = {
                ScheduleRunStatus.VERIFIED,
                ScheduleRunStatus.FAILED,
                ScheduleRunStatus.CANCELED,
                ScheduleRunStatus.SKIPPED,
                ScheduleRunStatus.NOT_REPORTED,
            }
            if current.status in terminal and run.status != current.status:
                run.status = current.status
                run.completed_at = current.completed_at
                run.note = current.note
            runs[index] = run
            schedule = next((item for item in schedules if item.id == run.schedule_id), None)
            if schedule is not None:
                schedule.last_outcome = run.status
                schedule.last_note = run.note
                schedule.updated_at = now
            self._write(schedules, runs)
            _emit_run_transition(run, previous_status)
        return run

    def cancel(self, schedule_id: str, run_id: str, *, by: str, now: datetime) -> ScheduleRun:
        now = _aware(now)
        with self._locked():
            schedules, runs = self._read()
            index = next((i for i, item in enumerate(runs) if item.id == run_id), None)
            if index is None or runs[index].schedule_id != schedule_id:
                raise KeyError(run_id)
            run = runs[index]
            if run.status is not ScheduleRunStatus.WAITING:
                return run
            run.status = ScheduleRunStatus.CANCELED
            run.canceled_at = now
            run.canceled_by = by
            run.canceled_by_id = audit_actor_id(by)
            run.completed_at = now
            run.note = f"Canceled during notify window by {by}"
            runs[index] = run
            schedule = next((item for item in schedules if item.id == schedule_id), None)
            if schedule is not None:
                schedule.last_outcome = run.status
                schedule.last_note = run.note
                schedule.updated_at = now
            self._write(schedules, runs)
            _emit_run_transition(run, ScheduleRunStatus.WAITING)
            return run

    def reconcile_plan(self, plan_id: str, status: str, *, now: datetime) -> ScheduleRun | None:
        """Keep a parked run's audit state aligned with manual plan lifecycle actions."""

        now = _aware(now)
        with self._locked():
            schedules, runs = self._read()
            run = next((item for item in runs if item.plan_id == plan_id), None)
            if run is None:
                return None
            previous_status = run.status
            if status == "verified":
                run.status = ScheduleRunStatus.VERIFIED
                run.completed_at = now
                run.note = f"plan {plan_id} manually completed as verified"
            elif status == "rejected":
                run.status = ScheduleRunStatus.CANCELED
                run.completed_at = now
                run.note = f"plan {plan_id} was rejected through the plan lifecycle"
            elif status == "failed":
                run.status = ScheduleRunStatus.FAILED
                run.completed_at = now
                run.note = f"plan {plan_id} manually completed as failed"
            elif status == "approved":
                run.note = f"plan {plan_id} approved; manual execution remains pending"
            elif status == "executed":
                run.note = f"plan {plan_id} executed; manual verification remains pending"
            else:
                return run
            schedule = next((item for item in schedules if item.id == run.schedule_id), None)
            if schedule is not None:
                schedule.last_outcome = run.status
                schedule.last_note = run.note
                schedule.updated_at = now
            self._write(schedules, runs)
            _emit_run_transition(run, previous_status)
            return run


def _emit_run_transition(run: ScheduleRun, previous: ScheduleRunStatus | None) -> None:
    """One ID-only event per committed business outcome, including manual reconciliation."""
    if previous is run.status or run.status is ScheduleRunStatus.PROCESSING:
        return  # lease ownership is operational, not another firing or outcome
    if previous is ScheduleRunStatus.PROCESSING and run.status is ScheduleRunStatus.CLAIMED:
        return  # back in the queue (a busy database, an unreported outcome), not fired again
    name = {
        ScheduleRunStatus.CLAIMED: "fired",
        ScheduleRunStatus.PROPOSED: "parked",
    }.get(run.status, run.status.value)
    emit(
        f"schedule.{name}",
        run.plan_id or plan_id_for_run(run.id),
        related=[f"run:{run.id}", f"schedule:{run.schedule_id}"],
        failed=run.status is ScheduleRunStatus.FAILED,
    )


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("schedule clock must be timezone-aware")
    return value.astimezone(UTC)


def _due_occurrences(
    schedule: Schedule, now: datetime
) -> tuple[datetime, list[datetime], datetime]:
    """(the latest due occurrence, the first and last it supersedes, the next one)."""
    cron = CronExpression(schedule.cadence)
    due = schedule.next_run
    first_missed: datetime | None = None
    last_missed: datetime | None = None
    following = cron.next_after(due, schedule.timezone)
    while following <= now:
        first_missed = first_missed or due
        last_missed = due
        due, following = following, cron.next_after(following, schedule.timezone)
    if first_missed is None or last_missed is None:
        return due, [], following
    # One skip record per outage, naming its first and last missed occurrence.
    return due, list(dict.fromkeys([first_missed, last_missed])), following


def _skipped_note(superseded: list[datetime], ran: datetime) -> str:
    first = superseded[0].isoformat()
    if len(superseded) == 1:
        missed = f"The {first} run was missed"
    else:
        missed = f"Runs from {first} to {superseded[-1].isoformat()} were missed"
    # What msx knows: no tick claimed it (msx was down, or its ticks failed or were
    # held up) before the next run came due. It doesn't guess which.
    return (
        f"{missed}: no msx tick claimed it before the next run came due at "
        f"{ran.isoformat()}. Skipped without writes; that run went ahead instead."
    )


def _run_id(schedule_id: str, due: datetime) -> str:
    digest = hashlib.sha256(f"{schedule_id}|{due.isoformat()}".encode()).hexdigest()[:20]
    return f"run-{digest}"


__all__ = ["CronExpression", "ScheduleStore"]
