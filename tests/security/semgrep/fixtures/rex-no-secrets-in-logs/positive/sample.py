"""Positive fixture for rex-no-secrets-in-logs (hard rule 9).

This file MUST trigger the rule: it passes variables with secret-like names
(api_key, password, token) directly to logging calls.
"""

import logging


def bad_log(api_key: str, password: str) -> None:
    # Forbidden: passing a secret-named variable to a logging call.
    logging.info("auth attempt", api_key)
    logging.error("login failed for password", password)


def also_bad(token: str) -> None:
    logger = logging.getLogger(__name__)
    logger.debug("using token", token)
