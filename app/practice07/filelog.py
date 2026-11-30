
"""Safe structured JSONL security logging."""

import json
import logging
from dataclasses import fields
from logging.handlers import RotatingFileHandler
import sys
from threading import RLock
from uuid import uuid4

from .events import Event, EVENT_LEVELS
from .settings import LogSettings


SAFE_FAILURE = "security log write failed\n"


def report_failure() -> None:
    try:
        sys.stderr.write(SAFE_FAILURE)
        sys.stderr.flush()
    except Exception:
        pass


class JsonLineFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        event = getattr(record, "security_event", None)

        if not isinstance(event, Event):
            raise TypeError("security event required")

        payload = {
            field.name: getattr(event, field.name)
            for field in fields(Event)
        }

        payload["level"] = EVENT_LEVELS[event.event]

        return json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )


class SafeRotatingHandler(RotatingFileHandler):
    def __init__(self, settings: LogSettings):
        super().__init__(
            settings.path,
            maxBytes=settings.max_bytes,
            backupCount=settings.backup_count,
            encoding="utf-8",
            delay=False,
        )
        self.failures = 0

    def handleError(self, record):
        self.failures += 1
        report_failure()


class EventSink:
    def __init__(self, settings: LogSettings):
        settings.path.parent.mkdir(
            parents=True,
            exist_ok=True,
            mode=0o700,
        )

        self.handler = SafeRotatingHandler(settings)
        self.handler.setFormatter(JsonLineFormatter())

        self.logger = logging.getLogger(
            "digital-dean.security." + uuid4().hex
        )
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        self.logger.addHandler(self.handler)

        self.lock = RLock()
        self.closed = False

    def emit(self, event: Event) -> bool:
        if not isinstance(event, Event):
            raise TypeError("security event required")

        with self.lock:
            if self.closed:
                return False

            before = self.handler.failures

            try:
                level = getattr(
                    logging,
                    EVENT_LEVELS[event.event],
                )

                self.logger.log(
                    level,
                    "",
                    extra={"security_event": event},
                )

                return self.handler.failures == before

            except Exception:
                report_failure()
                return False

    def close(self) -> None:
        with self.lock:
            if not self.closed:
                self.closed = True
                self.logger.removeHandler(self.handler)
                self.handler.close()


def safe_emit(sink: EventSink, event: Event) -> bool:
    try:
        return sink.emit(event)
    except Exception:
        report_failure()
        return False
