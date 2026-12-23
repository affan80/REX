"""Positive fixture for rex-api-no-untrusted-parsing (hard rule 2).

This file MUST trigger the rule: it uses subprocess and pickle in services/api,
which is forbidden. The test copies this file to a temp dir under services/api/
and asserts the rule fires.
"""

import pickle
import subprocess


def run_tool(binary_path: str) -> int:
    # Forbidden: the API must not execute untrusted content (hard rule 2).
    return subprocess.run([binary_path], capture_output=True).returncode


def load_state(data: bytes) -> object:
    # Forbidden: pickle can execute arbitrary code on untrusted input.
    return pickle.loads(data)
