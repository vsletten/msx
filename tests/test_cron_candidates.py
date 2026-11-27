"""Cron candidate search keeps the wall-clock contract, compared as instants."""

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from msx_agent.schedule.store import CronExpression


def minute_scan(cron, instant, timezone):
    """Independent reference: every wall-clock minute from the instant's local
    midnight, each once (a repeated one at its first occurrence, a skipped one at
    the offset before the change), and the first match not before the instant,
    compared as instants. (Comparing wall times returned 01:30 PDT for 01:15 PST,
    a time already past.)"""
    start = instant.astimezone(UTC).replace(second=0, microsecond=0) + timedelta(minutes=1)
    local = start.astimezone(ZoneInfo(timezone)).replace(hour=0, minute=0, fold=0)
    for _ in range(367 * 24 * 60):
        if cron.matches(local) and local.astimezone(UTC) >= start:
            return local.astimezone(UTC)
        local += timedelta(minutes=1)
    raise ValueError("no occurrence")


@pytest.mark.parametrize(
    "expression,instant,timezone",
    [
        ("* * * * *", "2026-10-08T23:59:59+00:00", "UTC"),
        ("*/15 8-17 * * 1-5", "2026-10-09T17:59:00+00:00", "UTC"),
        ("0 0 1 1 *", "2026-10-08T00:00:00+00:00", "UTC"),
        ("5,35 7,19 * * *", "2026-10-08T19:35:00+00:00", "Asia/Kolkata"),
        ("0 0 29 2 *", "2023-03-01T00:00:00+00:00", "UTC"),
        ("0 0 31 4 1", "2026-04-01T00:00:00+00:00", "UTC"),
        ("0 0 * * 7", "2026-10-04T00:00:00+00:00", "UTC"),
        ("0 0 */2 * 1", "2026-10-05T00:00:00+00:00", "UTC"),
        ("30 2 * * *", "2026-03-08T09:59:00+00:00", "America/Los_Angeles"),
        ("30 1 * * *", "2026-11-01T08:29:00+00:00", "America/Los_Angeles"),
        ("30 1 * * *", "2026-11-01T09:15:00+00:00", "America/Los_Angeles"),
        ("0 0 1 1 *", "2026-01-01T00:00:00+00:00", "UTC"),
    ],
)
def test_candidate_search_matches_minute_scan(expression, instant, timezone):
    cron = CronExpression(expression)
    instant = datetime.fromisoformat(instant)
    assert cron.next_after(instant, timezone) == minute_scan(cron, instant, timezone)


@pytest.mark.parametrize(
    "after,expected",
    [
        (datetime(2024, 3, 1, tzinfo=UTC), datetime(2028, 2, 29, tzinfo=UTC)),
        # 2100 is no leap year: the longest Gregorian gap between leap days, eight years.
        (datetime(2096, 3, 1, tzinfo=UTC), datetime(2104, 2, 29, tzinfo=UTC)),
    ],
)
def test_a_leap_day_cadence_finds_its_next_leap_day(after, expected):
    assert CronExpression("0 0 29 2 *").next_after(after, "UTC") == expected


def test_a_cadence_that_never_occurs_is_refused():
    with pytest.raises(ValueError, match="never occurs"):
        CronExpression("0 0 31 2 *").next_after(datetime(2024, 3, 1, tzinfo=UTC), "UTC")


def test_annual_cadence_search_is_bounded_by_dates(monkeypatch):
    cron = CronExpression("0 0 1 1 *")
    examined = []
    # Count predicates, not elapsed time: a slow CI machine must not cause a
    # false failure, but reverting to the minute scan must fail this bound.
    for name in ("matches", "_date_matches"):
        original = getattr(cron, name)

        def counted(local, original=original):
            examined.append(local)
            return original(local)

        monkeypatch.setattr(cron, name, counted)
    assert cron.next_after(datetime(2026, 1, 1, tzinfo=UTC), "UTC") == datetime(
        2027, 1, 1, tzinfo=UTC
    )
    assert len(examined) <= 367


@pytest.mark.parametrize(
    "instant,timezone,message",
    [
        (datetime(2026, 1, 1), "UTC", "timezone-aware"),
        (datetime(2026, 1, 1, tzinfo=UTC), "Not/AZone", "unknown IANA"),
    ],
)
def test_candidate_search_rejects_invalid_clock_or_zone(instant, timezone, message):
    with pytest.raises(ValueError, match=message):
        CronExpression("* * * * *").next_after(instant, timezone)
