"""Service errors retain diagnostics inside a single JSON log line."""

import io
import json
import logging

import pytest

from msx_agent.portal.logging import JsonFormatter


def _logger():
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    logger = logging.Logger("uvicorn.error")
    logger.addHandler(handler)
    return logger, stream


def test_plain_log_preserves_metadata_without_diagnostic_fields():
    logger, stream = _logger()
    logger.info("Server %s", "ready")

    lines = stream.getvalue().splitlines()
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["level"] == "info"
    assert payload["msg"] == "Server ready"
    assert payload["logger"] == "uvicorn.error"
    assert payload["time"]
    assert "exc_info" not in payload
    assert "stack_info" not in payload


@pytest.mark.parametrize("stack_info", [False, True])
def test_exception_log_preserves_chained_traceback_in_json(stack_info):
    logger, stream = _logger()
    try:
        try:
            raise ValueError("original failure")
        except ValueError as error:
            raise RuntimeError("request failed") from error
    except RuntimeError:
        logger.exception("Exception in ASGI application", stack_info=stack_info)

    lines = stream.getvalue().splitlines()
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["msg"] == "Exception in ASGI application"
    assert payload["level"] == "error"
    assert "Traceback (most recent call last)" in payload["exc_info"]
    assert "test_exception_log_preserves_chained_traceback_in_json" in payload["exc_info"]
    assert "ValueError: original failure" in payload["exc_info"]
    assert "RuntimeError: request failed" in payload["exc_info"]
    assert "direct cause" in payload["exc_info"]
    if stack_info:
        assert "Stack (most recent call last)" in payload["stack_info"]
        assert "test_exception_log_preserves_chained_traceback_in_json" in payload["stack_info"]
    else:
        assert "stack_info" not in payload


def test_stack_only_log_preserves_stack_without_exception():
    logger, stream = _logger()
    logger.warning("Diagnostic stack", stack_info=True)

    lines = stream.getvalue().splitlines()
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert "Stack (most recent call last)" in payload["stack_info"]
    assert "test_stack_only_log_preserves_stack_without_exception" in payload["stack_info"]
    assert "exc_info" not in payload


def test_cached_exception_text_is_preserved():
    record = logging.LogRecord("uvicorn.error", logging.ERROR, __file__, 1, "Error", (), None)
    record.exc_text = "RuntimeError: cached failure"

    payload = json.loads(JsonFormatter().format(record))

    assert payload["exc_info"] == "RuntimeError: cached failure"


def test_msx_loggers_fields_are_kept_and_a_librarys_are_not():
    """The Graph client logs each answer's time, attempt and asked-for wait as fields;
    until 2026-10-27 the formatter dropped them, so a 429's wait never reached the logs."""
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    ours = logging.Logger("msx_agent.graph.live")
    library = logging.Logger("httpx")
    for logger in (ours, library):
        logger.addHandler(handler)
        logger.info("answer", extra={"graph_status": 429, "graph_retry_after_s": 3.0})

    ours_line, library_line = (json.loads(line) for line in stream.getvalue().splitlines())
    assert ours_line["graph_status"] == 429 and ours_line["graph_retry_after_s"] == 3.0
    assert "graph_status" not in library_line
    assert set(library_line) == {"level", "msg", "logger", "time"}
