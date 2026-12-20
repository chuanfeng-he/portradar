"""Privacy-by-design CLI secret scrubber and workstation home-path anonymizer."""

from __future__ import annotations

import contextlib
import getpass
import re
import socket
from pathlib import Path

REDACTED_MARKER = "[REDACTED]"

_GENERIC_OS_WORDS: frozenset[str] = frozenset(
    {
        "root",
        "user",
        "users",
        "admin",
        "runner",
        "runneradmin",
        "ubuntu",
        "debian",
        "alpine",
        "vscode",
        "codespace",
        "gitpod",
        "docker",
        "nobody",
        "daemon",
        "system",
        "network",
        "service",
        "local",
        "localhost",
        "python",
        "python3",
        "node",
        "java",
        "main",
        "work",
        "home",
        "test",
        "dev",
        "app",
        "git",
        "web",
        "api",
        "bin",
        "usr",
        "var",
        "etc",
        "opt",
        "tmp",
        "run",
        "lib",
        "log",
        "proc",
        "tcp",
        "udp",
        "ssh",
    }
)

_UNIX_HOME_RE = re.compile(r"(?<![A-Za-z0-9._])/(?:home|Users)/[A-Za-z0-9._-]+")
_WIN_HOME_RE = re.compile(r"\b[A-Za-z]:[\\/]Users[\\/][A-Za-z0-9._-]+", re.IGNORECASE)

_DB_URI_SECRET_RE = re.compile(
    r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?|clickhouse|mssql)"
    r"://[^:\s/\"'@]+:)([^@\s\"']+)(@)",
    re.IGNORECASE,
)

_BEARER_RE = re.compile(
    r"((?:Authorization\s*:\s*)?Bearer\s+)([A-Za-z0-9._~+/=-]{12,}|\[REDACTED\])",
    re.IGNORECASE,
)

_LONG_FLAG_EQ_RE = re.compile(
    r"(--(?:[A-Za-z0-9-]+-)?(?:token|api-key|apikey|api_key|secret|secret-key|access-key|"
    r"private-key|client-secret|password|passwd|pwd|auth-token|jwt-secret|requirepass)=)"
    r"(\"[^\"]*\"|'[^']*'|[^\s]+)",
    re.IGNORECASE,
)

_ENV_ASSIGN_RE = re.compile(
    r"\b([A-Za-z0-9_]*(?:API_KEY|APIKEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY)=)"
    r"(\"[^\"]*\"|'[^']*'|[^\s]+)",
    re.IGNORECASE,
)

_LONG_FLAG_SPACE_RE = re.compile(
    r"(--(?:[A-Za-z0-9-]+-)?(?:token|api-key|apikey|api_key|secret|secret-key|access-key|"
    r"private-key|client-secret|password|passwd|pwd|auth-token|jwt-secret|requirepass))"
    r"(\s+)(?!-)(\"[^\"]*\"|'[^']*'|[^\s]+)",
    re.IGNORECASE,
)

_ATTACHED_MYSQL_P_RE = re.compile(r"(?:^|(?<=\s))(-p)([A-Za-z0-9!@#$%^&*._+-]{4,})(?=\s|$)")
_NON_SECRET_ATTACHED_P: frozenset[str] = frozenset(
    {"pthread", "pedantic", "pipe", "print", "print0", "printf", "profile", "posix"}
)

_SHORT_P_SPACE_RE = re.compile(r"(?:^|(?<=\s))(-p)(\s+)(\"[^\"]*\"|'[^']*'|[^\s-]+)")
_PORT_OR_BIND_VALUE_RE = re.compile(
    r"^(?:\d{1,5}|(?:\[?[0-9a-fA-F:.]+\]?|\*|localhost):\d{1,5}(?::\d{1,5})?(?:/(?:tcp|udp))?)$"
)
_NON_PASSWORD_P_BINARIES: frozenset[str] = frozenset(
    {
        "node",
        "nodejs",
        "python",
        "python3",
        "pytest",
        "mkdir",
        "install",
        "cp",
        "mv",
        "rm",
        "lsof",
        "ps",
        "ss",
        "netstat",
        "uname",
        "nice",
        "renice",
        "sed",
        " ruby",
        "perl",
    }
)

_TOKEN_PREFIX_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-(?:proj-|svcacct-|ant-api\d{2}-|live_|test_)?[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
)


def _runtime_sensitive_tokens(extra_usernames: tuple[str, ...] = ()) -> tuple[str, ...]:
    """Collect volatile in-memory OS username/hostname tokens for live-output scrubbing."""
    tokens: list[str] = []
    candidates: list[str] = list(extra_usernames)
    with contextlib.suppress(Exception):
        candidates.append(getpass.getuser().strip())
    with contextlib.suppress(Exception):
        candidates.append(socket.gethostname().strip())

    for tok in candidates:
        if len(tok) >= 3 and tok.lower() not in _GENERIC_OS_WORDS and tok not in tokens:
            tokens.append(tok)
    return tuple(tokens)


def anonymize_path(text: str, extra_usernames: tuple[str, ...] = ()) -> str:
    """Anonymize Unix, macOS, and Windows home directories to `~` and scrub local OS identifiers."""
    if not text:
        return text

    result = text
    with contextlib.suppress(Exception):
        home_str = str(Path.home())
        if len(home_str) > 3 and home_str not in {"/", "\\"}:
            result = result.replace(home_str, "~")

    result = _UNIX_HOME_RE.sub("~", result)
    result = _WIN_HOME_RE.sub("~", result)

    for ident in _runtime_sensitive_tokens(extra_usernames):
        pat = re.compile(rf"(?<![A-Za-z0-9]){re.escape(ident)}(?![A-Za-z0-9])", re.IGNORECASE)
        result = pat.sub("~user", result)

    return result


def _strip_quotes(val: str) -> str:
    if len(val) >= 2 and val[0] == val[-1] and val[0] in {'"', "'"}:
        return val[1:-1]
    return val


def _first_binary_name(cmdline: str) -> str:
    parts = cmdline.strip().split()
    if not parts:
        return ""
    first = parts[0].strip("\"'")
    base = first.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base


def redact_cmdline(
    text: str,
    extra_usernames: tuple[str, ...] = (),
) -> tuple[str, bool]:
    """Scrub CLI secrets from a process command line and anonymize workstation home paths.

    Returns `(redacted_text, found_secret_bool)`. Home-directory anonymization alone does NOT
    mark `found_secret_bool = True`; only detected credentials/tokens trigger `found_secret_bool`.
    """
    if not text:
        return ("", False)

    found_secret = False
    working = text

    def _replace_db_uri(match: re.Match[str]) -> str:
        nonlocal found_secret
        secret_part = match.group(2)
        if secret_part != REDACTED_MARKER:
            found_secret = True
        return f"{match.group(1)}{REDACTED_MARKER}{match.group(3)}"

    working = _DB_URI_SECRET_RE.sub(_replace_db_uri, working)

    def _replace_bearer(match: re.Match[str]) -> str:
        nonlocal found_secret
        token_val = match.group(2)
        if token_val != REDACTED_MARKER:
            found_secret = True
        return f"{match.group(1)}{REDACTED_MARKER}"

    working = _BEARER_RE.sub(_replace_bearer, working)

    def _replace_eq_flag(match: re.Match[str]) -> str:
        nonlocal found_secret
        raw_val = _strip_quotes(match.group(2))
        if not raw_val:
            return match.group(0)
        if raw_val != REDACTED_MARKER:
            found_secret = True
        return f"{match.group(1)}{REDACTED_MARKER}"

    working = _LONG_FLAG_EQ_RE.sub(_replace_eq_flag, working)
    working = _ENV_ASSIGN_RE.sub(_replace_eq_flag, working)

    def _replace_space_flag(match: re.Match[str]) -> str:
        nonlocal found_secret
        raw_val = _strip_quotes(match.group(3))
        if not raw_val:
            return match.group(0)
        if raw_val != REDACTED_MARKER:
            found_secret = True
        return f"{match.group(1)}{match.group(2)}{REDACTED_MARKER}"

    working = _LONG_FLAG_SPACE_RE.sub(_replace_space_flag, working)

    def _replace_attached_p(match: re.Match[str]) -> str:
        nonlocal found_secret
        attached = match.group(2)
        if attached.lower() in _NON_SECRET_ATTACHED_P or attached.isdigit():
            return match.group(0)
        found_secret = True
        return f"{match.group(1)}{REDACTED_MARKER}"

    working = _ATTACHED_MYSQL_P_RE.sub(_replace_attached_p, working)

    binary = _first_binary_name(working)
    if binary not in _NON_PASSWORD_P_BINARIES:
        def _replace_short_p(match: re.Match[str]) -> str:
            nonlocal found_secret
            raw_val = _strip_quotes(match.group(3))
            if (
                not raw_val
                or _PORT_OR_BIND_VALUE_RE.match(raw_val)
                or raw_val.startswith(("/", "./", "../", "~", "no:"))
            ):
                return match.group(0)
            if raw_val != REDACTED_MARKER:
                found_secret = True
            return f"{match.group(1)}{match.group(2)}{REDACTED_MARKER}"

        working = _SHORT_P_SPACE_RE.sub(_replace_short_p, working)

    for tok_re in _TOKEN_PREFIX_PATTERNS:
        if tok_re.search(working):
            found_secret = True
            working = tok_re.sub(REDACTED_MARKER, working)

    working = anonymize_path(working, extra_usernames=extra_usernames)
    return (working, found_secret)
