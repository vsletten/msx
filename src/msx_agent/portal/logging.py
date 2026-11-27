"""HOST-1: JSON service logs; request access logging is owned by the edge."""

import json
import logging
from datetime import UTC, datetime

# What every LogRecord carries; anything else on a record came from a caller's ``extra``.
_RECORD_FIELDS = frozenset(vars(logging.LogRecord("", 0, "", 0, "", (), None))) | {
    "message",
    "asctime",
}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "level": record.levelname.lower(),
            "msg": record.getMessage(),
            "logger": record.name,
            "time": datetime.now(UTC).isoformat(),
        }
        if record.name.startswith("msx_agent."):
            # msx's own fields (a Graph call's status, time and asked-for wait), never a
            # library's: msx chooses what it logs, and its extras carry no secrets.
            for key, value in vars(record).items():
                if key not in _RECORD_FIELDS and key not in payload:
                    payload[key] = value
        if record.exc_info and not record.exc_text:
            record.exc_text = self.formatException(record.exc_info)
        if record.exc_text:
            payload["exc_info"] = record.exc_text
        if record.stack_info:
            payload["stack_info"] = self.formatStack(record.stack_info)
        return json.dumps(payload, default=str)


LOG_CONFIG = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"json": {"()": JsonFormatter}},
    "handlers": {
        "stdout": {
            "class": "logging.StreamHandler",
            "formatter": "json",
            "stream": "ext://sys.stdout",
        }
    },
    "root": {"handlers": ["stdout"], "level": "INFO"},
    "loggers": {
        "uvicorn": {"handlers": ["stdout"], "level": "INFO", "propagate": False},
        "uvicorn.error": {"handlers": ["stdout"], "level": "INFO", "propagate": False},
        "uvicorn.access": {"handlers": [], "level": "WARNING", "propagate": False},
        # httpx logs every request's full URL at INFO, query included: a Teams
        # Workflows URL's signature, a Graph filter's UPN. Its warnings still show.
        "httpx": {"level": "WARNING"},
        "httpcore": {"level": "WARNING"},
    },
}
