"""Command policy guard for WinDbg/CDB/KD commands issued by MCP agents.

Strictly forbids agents from modifying or resetting the debugger symbol search
path (e.g., ``.sympath <path>``, ``.sympath+``, ``.symfix``, ``.symfix+``), as
symbol paths are exclusively controlled via the server's ``--sympath`` CLI flag.
"""

from __future__ import annotations

import re

# Matches Leading thread/process/processor qualifiers such as ``~0 ``, ``~*``, ``|1 ``, ``0: kd> ``.
_LEADING_QUALIFIER_RE = re.compile(r"^(?:[~|][0-9*.#]*\s*)+")

# Matches any occurrence of .symfix / !symfix anywhere (including inside quotes,
# braces, breakpoint command strings, or semicolon chains). .symfix always mutates
# the symbol search path (pointing it at Microsoft's public symbol server).
_SYMFIX_ANYWHERE_RE = re.compile(
    r"(?:^|[;\s\{\(\"'`])[\.!]\s*symfix\b",
    re.IGNORECASE,
)

# Matches .sympath / !sympath followed by '+' or any argument before a separator.
# Bare `.sympath` (with no arguments) only queries the current symbol path,
# whereas `.sympath <arg>`, `.sympath+ <arg>`, or `.sympath ""` mutates it.
_SYMPATH_MUTATE_RE = re.compile(
    r"(?:^|[;\s\{\(\"'`])[\.!]\s*sympath(?:\s*\+|\s+[^;\s\}\)\r\n])",
    re.IGNORECASE,
)

# Blocks defining or referencing aliases containing .sympath / .symfix to prevent
# indirect bypass such as `aS sp .sympath; ${sp} C:\foo`.
_ALIAS_SYMPATH_RE = re.compile(
    r"\ba[sS]\b[^;\r\n]*[\.!]\s*sym(?:path|fix)\b",
    re.IGNORECASE,
)


class CommandPolicyError(ValueError):
    """Raised when an agent command violates server security/configuration policy."""


def validate_agent_command(command: str) -> None:
    """Validate a debugger command submitted by an MCP agent.

    Raises:
        CommandPolicyError: If the command attempts to set, append, reset, or
            alias-smuggle symbol path modifications (``.sympath`` / ``.symfix``).
    """
    if not command or not command.strip():
        raise CommandPolicyError("Command cannot be empty.")

    if _SYMFIX_ANYWHERE_RE.search(command):
        raise CommandPolicyError(
            "Forbidden command: '.symfix' is disabled by server policy. "
            "Agents are not allowed to modify the symbol path (managed via server --sympath). "
            "If symbols for a specific module are unloaded, use '.reload /f <module.sys>' instead."
        )

    if _ALIAS_SYMPATH_RE.search(command):
        raise CommandPolicyError(
            "Forbidden command: aliasing '.sympath' or '.symfix' is disabled by server policy."
        )

    if _SYMPATH_MUTATE_RE.search(command):
        raise CommandPolicyError(
            "Forbidden command: setting or modifying '.sympath' is disabled by server policy. "
            "Symbol search path is configured exclusively at server startup (--sympath). "
            "Bare '.sympath' (with no arguments) may be used to view the current path, "
            "and '.reload /f <module>' may be used to load a module's symbols."
        )

    # Secondary structural check over semicolon/brace split segments after stripping
    # thread qualifiers (e.g. `~0.sympath C:\foo` or `|1.symfix`).
    for raw_clause in re.split(r"[;\{\}\r\n]+", command):
        clause = _LEADING_QUALIFIER_RE.sub("", raw_clause.strip()).strip("\"' ")
        if not clause:
            continue
        lower = clause.lower()
        if lower.startswith((".symfix", "!symfix")):
            raise CommandPolicyError(
                "Forbidden command: '.symfix' is disabled by server policy."
            )
        if lower.startswith((".sympath", "!sympath")):
            rest = clause[len(".sympath"):].strip()
            if rest:
                raise CommandPolicyError(
                    "Forbidden command: setting or appending '.sympath' is disabled by server policy."
                )
