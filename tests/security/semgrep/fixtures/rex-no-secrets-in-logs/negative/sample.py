"""Negative fixture for rex-no-secrets-in-logs (hard rule 9).

This file MUST NOT trigger the rule: it passes only non-secret-named variables
(user, count, request_id) to logging calls. Secrets are never named explicitly.
"""

import logging


def good_log(user: str, count: int) -> None:
    # Safe: neither 'user' nor 'count' looks secret-like.
    logging.info("request from user, count=%d", user, count)


def also_good(request_id: str) -> None:
    logger = logging.getLogger(__name__)
    logger.debug("processing request_id=%s", request_id)
