"""Symbol search path normalization (`--sympath` auto `srv*` wrapping).

Plain local directories supplied via ``--sympath`` are automatically expanded into
``srv*<local_cache>*<symbol_server_url>`` so kd.exe / cdb.exe can download missing symbols
from the Microsoft symbol server while caching them in the user's local directory.
"""

from __future__ import annotations

import os
from typing import List, Optional

DEFAULT_SYMBOL_SERVER_URL = "https://msdl.microsoft.com/download/symbols"


def _is_explicit_symbol_spec(entry: str) -> bool:
    lower = entry.lower()
    return "*" in lower or lower.startswith(("http://", "https://", "symsrv"))


def build_symbol_path(
    sympath: Optional[str],
    *,
    symbol_server: str = DEFAULT_SYMBOL_SERVER_URL,
    allow_network: bool = True,
) -> Optional[str]:
    """Normalize a ``--sympath`` value into a WinDbg symbol search path string.

    Rules:
    - ``None`` stays ``None`` (inherit host ``_NT_SYMBOL_PATH``, no ``-sins``).
    - Empty ``;`` segments are stripped (e.g. ``"C:\\sym;"`` -> ``"C:\\sym"``).
    - If ``allow_network`` is False (``--no-symbol-server``), entries are kept as plain paths.
    - If any non-empty entry already uses explicit symbol syntax (``*`` such as ``srv*`` /
      ``cache*``, or ``http(s)://``), the cleaned entries are passed through as written
      (no double wrapping, supports mixed local + ``srv*`` specs).
    - When all entries are plain local directories, the first directory becomes the
      downstream symbol cache inside ``srv*<dir>*<server>`` and any additional plain
      directories are searched ahead of it as plain local paths.
    """
    if sympath is None:
        return None

    parts: List[str] = [p.strip() for p in sympath.split(";") if p.strip()]
    if not parts:
        return sympath

    if not allow_network:
        return ";".join(parts)

    if any(_is_explicit_symbol_spec(p) for p in parts):
        return ";".join(parts)

    server = (symbol_server or "").strip() or DEFAULT_SYMBOL_SERVER_URL
    cache_dir = parts[0]
    srv_entry = f"srv*{cache_dir}*{server}"
    if len(parts) == 1:
        return srv_entry
    # Preserve the user's exact local directory priority ahead of any network lookup,
    # then use the first directory as the downstream cache inside srv*.
    return ";".join([*parts, srv_entry])


def _is_network_or_spec_token(token: str) -> bool:
    low = token.lower()
    return (
        not low
        or low.startswith(("http://", "https://", "symsrv", "srv", "cache"))
        or "*" in low
    )


def build_local_symbol_path(sympath: Optional[str], *, environ=None) -> str:
    """Strip all network symbol references and return a pure local symbol path.

    Used when an agent passes ``local_symbol=True`` on ``open_*`` (or when deriving a
    local-only fallback from ``_NT_SYMBOL_PATH`` when server ``--sympath`` is unset):
    - ``srv*<cache>*<url>`` -> ``<cache>`` (plain local directory, no network lookup)
    - ``srv*<url>`` / ``srv**<url>`` -> dropped (never leaks ``http(s)://`` into local path)
    - ``cache*<dir>`` -> ``<dir>``
    - ``http://...`` / ``https://...`` -> dropped
    - Plain local directory entries -> kept as-is
    - Duplicate directories (case-insensitive on Windows) are collapsed preserving order.

    Returns ``""`` when the source has no local directories at all (caller passes ``-y ""``
    plus ``-sins`` so the session remains strictly offline).
    """
    env = os.environ if environ is None else environ
    source = sympath if sympath is not None else (env.get("_NT_SYMBOL_PATH") or "")

    local_dirs: List[str] = []
    seen = set()

    def _add_local(candidate: str) -> None:
        cleaned = candidate.strip()
        if not cleaned or _is_network_or_spec_token(cleaned):
            return
        key = os.path.normcase(cleaned)
        if key not in seen:
            seen.add(key)
            local_dirs.append(cleaned)

    for raw in source.split(";"):
        seg = raw.strip()
        if not seg:
            continue
        low = seg.lower()
        if low.startswith(("srv*", "cache*")):
            for part in seg.split("*")[1:]:
                _add_local(part)
        elif low.startswith(("http://", "https://")) or "*" in seg:
            # Pure URL or unknown custom-delimiter symbol spec: fail safe offline (skip).
            continue
        else:
            _add_local(seg)

    return ";".join(local_dirs)


def resolve_session_symbols(
    sympath: Optional[str],
    *,
    local_symbol: bool = False,
    environ=None,
) -> tuple[Optional[str], bool]:
    """Return ``(effective_symbols, session_explicit)`` for a debugger session.

    ``session_explicit`` indicates whether the session should pass ``-sins`` and override
    the child ``_NT_SYMBOL_PATH`` environment variable.
    """
    if not local_symbol:
        return sympath, sympath is not None

    return build_local_symbol_path(sympath, environ=environ), True
