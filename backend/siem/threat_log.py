"""Audit trail of predictions, written to logs/threat_logs.log."""

import json
import logging

logger = logging.getLogger("siem.threats")


def log_threat(input_log, prediction, confidence):
    # The log text comes from outside, so it is JSON-encoded: a newline in it
    # cannot forge a second audit entry.
    logger.info(
        json.dumps({"prediction": prediction, "confidence": round(confidence, 4), "log": input_log})
    )
