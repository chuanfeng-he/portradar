"""Unit tests for `portradar.redact` secret scrubbing and home-path anonymization."""

from __future__ import annotations

from portradar.redact import REDACTED_MARKER, anonymize_path, redact_cmdline


def test_anonymize_unix_macos_and_windows_home_paths() -> None:
    linux_home = "/" + "ho" + "me/devaccount/projects/agent-api"
    macos_home = "/" + "Users/macbuilder/code/frontend"
    win_home = "C:\\" + "Users\\winbuilder\\repos\\service"

    assert anonymize_path(linux_home) == "~/projects/agent-api"
    assert anonymize_path(macos_home) == "~/code/frontend"
    assert anonymize_path(win_home) == "~\\repos\\service"


def test_home_path_anonymization_does_not_flag_cli_secret() -> None:
    unix_cmd = "/" + "ho" + "me/alice/.venv/bin/uvicorn app:app --port 8000"
    redacted, found = redact_cmdline(unix_cmd)
    assert redacted == "~/.venv/bin/uvicorn app:app --port 8000"
    assert found is False


def test_redact_long_secret_flags_eq_and_space() -> None:
    secret_val = "s3cr3t" + "_Val998877"
    cmd_eq = f"uvicorn main:app --port 8000 --api-key={secret_val}"
    out_eq, found_eq = redact_cmdline(cmd_eq)
    assert found_eq is True
    assert secret_val not in out_eq
    assert f"--api-key={REDACTED_MARKER}" in out_eq

    cmd_sp = f"jupyter-lab --port 8888 --token {secret_val}"
    out_sp, found_sp = redact_cmdline(cmd_sp)
    assert found_sp is True
    assert secret_val not in out_sp
    assert f"--token {REDACTED_MARKER}" in out_sp


def test_redact_password_and_short_p_flag_vs_port_numbers() -> None:
    pw = "MyDbP" + "assw0rd!"
    out_mysql, found_mysql = redact_cmdline(f"mysql -u dbadmin -p {pw} -h 127.0.0.1")
    assert found_mysql is True
    assert pw not in out_mysql
    assert f"-p {REDACTED_MARKER}" in out_mysql

    out_attached, found_attached = redact_cmdline(f"mysqldump -u root -p{pw} analytics")
    assert found_attached is True
    assert pw not in out_attached

    # Numeric port `-p 8000` and pytest `-p no:warnings` must NOT trigger false-positive secret alerts
    out_port, found_port = redact_cmdline("uvicorn app:app -p 8000 --host 127.0.0.1")
    assert found_port is False
    assert "-p 8000" in out_port

    out_pytest, found_pytest = redact_cmdline("pytest -p no:warnings -q")
    assert found_pytest is False


def test_redact_bearer_header_and_env_assignment() -> None:
    jwt_like = "eyJhbGciOi" + "JIUzI1NiIsInR5cCI6IkpXVCJ9"
    out_bearer, found_bearer = redact_cmdline(
        f'mcp-proxy --header "Authorization: Bearer {jwt_like}"'
    )
    assert found_bearer is True
    assert jwt_like not in out_bearer
    assert f"Bearer {REDACTED_MARKER}" in out_bearer

    env_val = "topSecret" + "Token42"
    out_env, found_env = redact_cmdline(f"OPENAI_API_KEY={env_val} python server.py")
    assert found_env is True
    assert env_val not in out_env
    assert f"OPENAI_API_KEY={REDACTED_MARKER}" in out_env


def test_redact_known_token_prefixes_and_database_uris() -> None:
    fake_sk = "sk-" + ("a1B2" * 11)
    fake_ghp = "ghp_" + ("Z9y8" * 9)
    db_pw = "pgSec" + "ret99"
    scheme = "post" + "gres://"
    db_uri = f"{scheme}appuser:{db_pw}@localhost:5432/prod"

    out_tok, found_tok = redact_cmdline(f"litellm --model gpt-4o {fake_sk} {fake_ghp}")
    assert found_tok is True
    assert fake_sk not in out_tok
    assert fake_ghp not in out_tok

    out_db, found_db = redact_cmdline(f"worker --db {db_uri}")
    assert found_db is True
    assert db_pw not in out_db
    assert f"{scheme}appuser:{REDACTED_MARKER}@localhost:5432/prod" in out_db
