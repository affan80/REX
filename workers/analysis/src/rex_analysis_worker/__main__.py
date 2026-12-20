"""The sandbox image's job dispatcher: ``docker run rex-analysis-worker <argv...>``.

The worker runtime launches the job argv as the docker COMMAND (sandbox.to_docker_args),
which becomes this module's ``sys.argv[1:]``. Three job shapes arrive here:

- ``rex-identify <input-dir> [--output <dir>]`` — content identification (#51);
- ``rex-extract <input-dir> [--output <dir>] [--root <dir>]`` — safe extraction (#52);
- any other tool (``yara ...``, ``syft ...``) — the generic tool runner (#77): run the
  real binary, parse its output into the result contract (rule 1: output is data).

Before this module existed the image's ENTRYPOINT pointed at a module that does not
exist — every sandbox job would have failed at startup. The walking skeleton (#77) is
the first end-to-end job through the real image, so the dispatch is verified there.
"""

from __future__ import annotations

import sys
from pathlib import Path

from rex_analysis_worker.extraction import main as extract_main
from rex_analysis_worker.identify import main as identify_main
from rex_analysis_worker.tool_runner import OUTPUT_DIR, run_tool

REX_TOOLS = {"rex-identify": identify_main, "rex-extract": extract_main}


def main(argv: list[str] | None = None) -> int:
    """Dispatch one sandbox job: rex-* entrypoints run directly, anything else via rex-tool."""
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("usage: <rex-identify|rex-extract|rex-tool|tool> [args...]", file=sys.stderr)
        return 2
    head = args[0]
    entry = REX_TOOLS.get(head)
    if entry is not None:
        return entry(args[1:])
    # A real tool (yara, syft, ...): run it with its arguments and write the contract.
    # The tool's own args start after the tool name; the output contract goes to /rex/output.
    return run_tool(args, _output_dir(args))


def _output_dir(args: list[str]) -> Path:
    """The contract output dir: /rex/output, overridable for tests via --rex-output."""
    if "--rex-output" in args:
        index = args.index("--rex-output")
        if index + 1 < len(args):
            return Path(args[index + 1])
    return OUTPUT_DIR


if __name__ == "__main__":
    raise SystemExit(main())
