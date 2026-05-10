"""
GDPR Article 30 – Records of processing activities.
Every pseudonymize/resolve call is logged with: timestamp, action, caller IP,
pseudonym (never the real ID), and outcome.
"""

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

LOG_PATH = Path(os.environ.get("AUDIT_LOG_PATH", "/logs/audit.jsonl"))


def _get_logger() -> logging.Logger:
    logger = logging.getLogger("gdpr_audit")
    if logger.handlers:
        return logger
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(LOG_PATH, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return logger


def log_event(
    action: str,          # "pseudonymize" | "resolve" | "key_load_error"
    pseudonym: str,       # always log pseudonym, NEVER the real ID
    caller_ip: str,
    success: bool,
    detail: str = "",
) -> None:
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "pseudonym": pseudonym,
        "caller_ip": caller_ip,
        "success": success,
        "detail": detail,
    }
    _get_logger().info(json.dumps(entry, ensure_ascii=False))
