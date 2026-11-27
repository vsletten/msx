"""Expiry watchdog: deterministic runway, receipts, notifications, and read-only proof."""

from datetime import date

from msx_agent import sources
from msx_agent.watchdog.expiry import DEFAULT_WINDOW, NotifyMode, run_watchdog

AS_OF = date(2026, 7, 13)


def test_watchdog_orders_runway_and_builds_verification_runbook(client) -> None:
    brief = run_watchdog(client, AS_OF, within_days=30)

    assert brief.items[0].kind == "apns"
    assert brief.items[0].days_remaining == 7
    assert brief.items[0].severity == "critical"
    assert [item.days_remaining for item in brief.items] == sorted(
        item.days_remaining for item in brief.items
    )
    assert [item.severity for item in brief.items] == [
        "critical",
        "critical",
        "ok",
        "ok",
        "ok",
    ]
    assert all(item.renewal_runbook for item in brief.items if item.severity == "critical")
    assert all(not item.renewal_runbook for item in brief.items if item.severity != "critical")
    assert brief.items[0].renewal_runbook[-1].kind == "verification"
    assert "Re-GET" in brief.items[0].renewal_runbook[-1].instruction
    assert "expiration date advanced" in brief.items[0].renewal_runbook[-1].instruction
    assert "renew the existing certificate" in brief.items[0].renewal_runbook[0].instruction
    assert "30-day grace period" in brief.items[0].renewal_runbook[0].instruction


def test_every_output_line_is_receipt_backed_by_learn(client) -> None:
    brief = run_watchdog(client, AS_OF)

    assert brief.headline_receipts
    assert all(
        receipt.source.startswith("https://learn.microsoft.com")
        for receipt in brief.headline_receipts
    )
    for item in brief.items:
        assert item.receipt.source.startswith("https://learn.microsoft.com")
        for step in item.renewal_runbook:
            assert step.receipt.source.startswith("https://learn.microsoft.com")
    for mode in (brief.notify.per_event, brief.notify.digest):
        for line in mode:
            assert line.receipts
            assert all(
                receipt.source.startswith("https://learn.microsoft.com")
                for receipt in line.receipts
            )


def test_watchdog_is_read_only(client) -> None:
    run_watchdog(client, AS_OF)
    assert client.write_calls == []
    assert all(call.method == "GET" for call in client.transcript)
    assert [call.url for call in client.transcript] == [
        "https://graph.microsoft.com/v1.0/deviceManagement/applePushNotificationCertificate",
        "https://graph.microsoft.com/v1.0/deviceAppManagement/vppTokens",
        "https://graph.microsoft.com/beta/deviceManagement/depOnboardingSettings",
    ]


def test_both_notification_modes_render(client) -> None:
    brief = run_watchdog(client, AS_OF)

    digest = brief.render(NotifyMode.DIGEST)
    per_event = brief.render(NotifyMode.PER_EVENT)
    assert "NOTIFY (digest)" in digest
    assert brief.headline in digest
    assert "NOTIFY (per_event)" in per_event
    assert "renewal deadline" in per_event


def test_negative_threshold_is_rejected(client) -> None:
    try:
        run_watchdog(client, AS_OF, within_days=-1)
    except ValueError as exc:
        assert "non-negative" in str(exc)
    else:
        raise AssertionError("negative threshold should be rejected")


def test_default_runway_is_intunes_seven_day_connector_warning(client) -> None:
    brief = run_watchdog(client, AS_OF)

    assert brief.within_days == 7
    assert brief.default_window == DEFAULT_WINDOW
    assert DEFAULT_WINDOW.source == sources.INTUNE_TENANT_STATUS
    assert "within seven days" in DEFAULT_WINDOW.reason
    assert "critical within 7 days" in brief.headline


def test_outside_the_runway_is_ok_with_no_second_tier(client) -> None:
    # 7 days left on the push certificate: inside a 7-day runway, outside a 6-day one.
    inside = run_watchdog(client, AS_OF, within_days=7)
    outside = run_watchdog(client, AS_OF, within_days=6)

    assert inside.items[0].severity == "critical"
    assert outside.items[0].severity == "ok"
    assert {item.severity for item in inside.items + outside.items} <= {"critical", "ok"}
    assert "warning" not in inside.headline + outside.headline


def test_the_watchdog_says_when_a_certificate_expires_as_people_say_it(client) -> None:
    # The push certificate expires 7 days after AS_OF.
    def apns(days_later: int) -> str:
        brief = run_watchdog(client, date.fromordinal(AS_OF.toordinal() + days_later))
        rendered = brief.render(NotifyMode.PER_EVENT)
        return next(
            line
            for line in rendered.splitlines()
            if "push" in line.lower() and "renewal deadline" in line
        )

    assert "expires in 1 day;" in apns(6)
    assert "expires today;" in apns(7)
    assert "expired 2 days ago;" in apns(9)
    assert "-" not in apns(9).split("expired")[1].split(";")[0]
