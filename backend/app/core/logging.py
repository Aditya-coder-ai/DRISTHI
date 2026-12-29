"""Structured logging configuration for DRISTHI Central Backend."""

import logging
import re
import sys
from typing import Any


class CredentialRedactingFilter(logging.Filter):
    """Prevents sensitive password or key patterns from leaking into log outputs."""

    PASSWORD_PATTERN = re.compile(
        r'(?i)(password|passwd|secret|x-api-key|api[_-]?key|token)["\']?\s*[:=]\s*["\']?([^"\'\s&]+)["\']?'
    )
    DRISHTI_TOKEN_PATTERN = re.compile(r'\bdrishti_(?:live|ing|edl)_[A-Za-z0-9_-]{8,}\b')

    @classmethod
    def _redact_text(cls, value: str) -> str:
        redacted = cls.PASSWORD_PATTERN.sub(r'\1: [REDACTED]', value)
        return cls.DRISHTI_TOKEN_PATTERN.sub('[REDACTED_DRISHTI_KEY]', redacted)

    def filter(self, record: logging.LogRecord) -> bool:
        if record.args:
            try:
                rendered = record.getMessage()
            except Exception:
                rendered = str(record.msg)
            record.msg = self._redact_text(rendered)
            record.args = ()
        elif isinstance(record.msg, str):
            record.msg = self._redact_text(record.msg)
        return True


def get_backend_logger(name: str = "drishti.backend") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        formatter = logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
        handler.setFormatter(formatter)
        handler.addFilter(CredentialRedactingFilter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger


logger = get_backend_logger()

