"""Negative fixture for rex-api-no-untrusted-parsing (hard rule 2).

This file MUST NOT trigger the rule: it uses only safe, API-appropriate operations
(JSON parsing of trusted request bodies, SQLAlchemy queries). No subprocess,
archives, pickle, or XML parsers.
"""

import json


def parse_request_body(body: bytes) -> dict:
    # JSON is fine: FastAPI parses request bodies, and this is trusted config data.
    return json.loads(body)


def greet(name: str) -> str:
    return f"hello {name}"
