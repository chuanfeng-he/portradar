"""Unit tests for `portradar.models` and `portradar.stacks`."""

from __future__ import annotations

import pytest

from portradar.models import (
    AncestorNode,
    BindScope,
    PortListener,
    Severity,
    StackCategory,
    Transport,
    classify_bind_scope,
    format_uptime_human,
)
from portradar.stacks import STACK_SIGNATURES, classify_stack, detect_is_orphan


def test_classify_bind_scope_loopback_and_wildcard() -> None:
    assert classify_bind_scope("127.0.0.1") == BindScope.LOOPBACK
    assert classify_bind_scope("127.0.0.53") == BindScope.LOOPBACK
    assert classify_bind_scope("::1") == BindScope.LOOPBACK
    assert classify_bind_scope("[::1]") == BindScope.LOOPBACK
    assert classify_bind_scope("::ffff:127.0.0.1") == BindScope.LOOPBACK
    assert classify_bind_scope("localhost") == BindScope.LOOPBACK

    assert classify_bind_scope("0.0.0.0") == BindScope.WILDCARD_PUBLIC
    assert classify_bind_scope("::") == BindScope.WILDCARD_PUBLIC
    assert classify_bind_scope("[::]") == BindScope.WILDCARD_PUBLIC
    assert classify_bind_scope("*") == BindScope.WILDCARD_PUBLIC


def test_classify_bind_scope_link_local_and_lan() -> None:
    assert classify_bind_scope("169.254.169.254") == BindScope.LINK_LOCAL
    assert classify_bind_scope("fe80::1%eth0") == BindScope.LINK_LOCAL
    assert classify_bind_scope("[fe80::abcd:1234%en0]") == BindScope.LINK_LOCAL

    lan_ip = ".".join(("192", "168", "10", "25"))
    assert classify_bind_scope(lan_ip) == BindScope.LAN_INTERFACE
    assert classify_bind_scope("192.0.2.42") == BindScope.LAN_INTERFACE
    assert classify_bind_scope("2001:db8::1") == BindScope.LAN_INTERFACE


def test_format_uptime_human_tiers() -> None:
    assert format_uptime_human(0) == "0s"
    assert format_uptime_human(45) == "45s"
    assert format_uptime_human(125) == "2m 05s"
    assert format_uptime_human(7380) == "2h 03m"
    assert format_uptime_human(93600) == "1d 02h"


def test_severity_ordering() -> None:
    assert Severity.CRITICAL.meets_threshold(Severity.HIGH)
    assert Severity.HIGH.meets_threshold(Severity.HIGH)
    assert not Severity.MEDIUM.meets_threshold(Severity.HIGH)
    assert Severity.LOW.meets_threshold(Severity.LOW)


def test_port_listener_computed_properties() -> None:
    listener = PortListener(
        port=8000,
        protocol="tcp",
        ip_version=6,
        bind_address="::1",
        bind_scope=BindScope.LOOPBACK,
        pid=4200,
        process_name="uvicorn",
        cmdline_redacted="uvicorn main:app",
        had_cli_secret=False,
        uid=1000,
        is_root=False,
        rss_mb=128.4,
        uptime_seconds=3661,
        cwd_display="~/app",
        git_repo="gateway",
        git_branch="main",
        stack_name="FastAPI / Uvicorn",
        stack_category=StackCategory.WEB_DEV,
        ancestry=(
            AncestorNode(1, "systemd", "/sbin/init"),
            AncestorNode(4200, "uvicorn", "uvicorn main:app"),
        ),
        is_orphan=True,
    )
    assert listener.transport == Transport.TCP6
    assert listener.endpoint_display == "[::1]:8000"
    assert listener.git_display == "gateway (main)"
    assert "[ORPHAN]" in listener.ancestry_chain_display
    as_dict = listener.to_dict()
    assert as_dict["transport"] == "tcp6"
    assert as_dict["is_exposed"] is False


def test_stack_signature_catalog_exceeds_35_entries() -> None:
    assert len(STACK_SIGNATURES) >= 45


@pytest.mark.parametrize(
    ("comm", "cmd", "port", "expected_name", "expected_cat"),
    [
        ("ollama", "ollama serve", 11434, "Ollama LLM", StackCategory.AI_LLM),
        ("python3", "python3 -m vllm.entrypoints.openai.api_server --port 8000", 8000, "vLLM OpenAI Server", StackCategory.AI_LLM),
        ("python3", "python3 -m sglang.launch_server --port 30000", 30000, "SGLang Runtime", StackCategory.AI_LLM),
        ("llama-server", "./llama-server -m model.gguf", 8080, "llama.cpp Server", StackCategory.AI_LLM),
        ("tensorboard", "tensorboard --logdir runs", 6006, "TensorBoard", StackCategory.AI_LLM),
        ("jupyter-lab", "jupyter-lab --no-browser", 8888, "JupyterLab / Notebook", StackCategory.AI_LLM),
        ("mlflow", "mlflow server --port 5000", 5000, "MLflow Tracking Server", StackCategory.AI_LLM),
        ("gcs_server", "ray::IDLE", 8265, "Ray Dashboard / Head", StackCategory.AI_LLM),
        ("streamlit", "streamlit run app.py", 8501, "Streamlit App", StackCategory.AI_LLM),
        ("python", "gradio app.py", 7860, "Gradio App", StackCategory.AI_LLM),
        ("python", "fastmcp run server.py", 8100, "MCP SSE/HTTP Server", StackCategory.AI_LLM),
        ("node", "node ~/proj/node_modules/.bin/vite --port 5173", 5173, "Vite Dev Server", StackCategory.WEB_DEV),
        ("next-server", "next-server (v15.1.0)", 3000, "Next.js Dev/Node", StackCategory.WEB_DEV),
        ("node", "node ./node_modules/.bin/astro dev", 4321, "Astro Dev Server", StackCategory.WEB_DEV),
        ("uvicorn", "uvicorn api:app --port 8000", 8000, "FastAPI / Uvicorn", StackCategory.WEB_DEV),
        ("gunicorn", "gunicorn wsgi:app", 8000, "Gunicorn WSGI/ASGI", StackCategory.WEB_DEV),
        ("python", "python manage.py runserver 8000", 8000, "Django Server", StackCategory.WEB_DEV),
        ("flask", "flask run --port 5000", 5000, "Flask Server", StackCategory.WEB_DEV),
        ("postgres", "postgres -D /var/lib/postgresql/data", 5432, "PostgreSQL", StackCategory.DATABASE),
        ("mysqld", "/usr/sbin/mysqld", 3306, "MySQL / MariaDB", StackCategory.DATABASE),
        ("redis-server", "redis-server *:6379", 6379, "Redis", StackCategory.DATABASE),
        ("mongod", "mongod --config /etc/mongod.conf", 27017, "MongoDB", StackCategory.DATABASE),
        ("clickhouse-serv", "clickhouse-server --config-file=/etc/clickhouse.xml", 8123, "ClickHouse", StackCategory.DATABASE),
        ("qdrant", "./qdrant", 6333, "Qdrant Vector DB", StackCategory.DATABASE),
        ("chroma", "chroma run --path ./db", 8000, "Chroma Vector DB", StackCategory.DATABASE),
        ("docker-proxy", "docker-proxy -proto tcp -host-port 8080", 8080, "Docker Proxy", StackCategory.INFRA_PROXY),
        ("kubectl", "kubectl port-forward svc/api 9090:80", 9090, "kubectl port-forward", StackCategory.INFRA_PROXY),
        ("ssh", "ssh -N -L 15432:db.example.org:5432 bastion", 15432, "SSH Tunnel", StackCategory.INFRA_PROXY),
        ("nginx", "nginx: master process /usr/sbin/nginx", 80, "Nginx", StackCategory.INFRA_PROXY),
        ("caddy", "caddy run --config Caddyfile", 2019, "Caddy", StackCategory.INFRA_PROXY),
        ("sshd", "sshd: /usr/sbin/sshd -D", 22, "OpenSSH Daemon", StackCategory.SYSTEM),
        ("systemd-resolve", "/lib/systemd/systemd-resolved", 53, "systemd-resolved DNS", StackCategory.SYSTEM),
        ("cupsd", "/usr/sbin/cupsd -l", 631, "CUPS Print Daemon", StackCategory.SYSTEM),
        ("dockerd", "/usr/bin/dockerd -H fd://", 2375, "Docker Engine Daemon", StackCategory.SYSTEM),
    ],
)
def test_classify_stack_matrix(
    comm: str,
    cmd: str,
    port: int,
    expected_name: str,
    expected_cat: StackCategory,
) -> None:
    name, category, _ = classify_stack(comm, cmd, port)
    assert name == expected_name
    assert category == expected_cat


def test_detect_is_orphan_distinguishes_dev_servers_from_daemons() -> None:
    ancestry = (
        AncestorNode(1, "systemd", "/sbin/init"),
        AncestorNode(9001, "node", "node vite"),
    )
    # User dev server (UID 1000) under PID 1 -> True (orphaned!)
    assert detect_is_orphan(
        pid=9001,
        ppid=1,
        uid=1000,
        stack_category=StackCategory.WEB_DEV,
        is_user_workload=True,
        ancestry=ancestry,
    )

    # Active user dev server under zsh (PPID 4400) -> False
    assert not detect_is_orphan(
        pid=9001,
        ppid=4400,
        uid=1000,
        stack_category=StackCategory.WEB_DEV,
        is_user_workload=True,
        ancestry=(
            AncestorNode(1, "systemd", "/sbin/init"),
            AncestorNode(4400, "zsh", "-zsh"),
            AncestorNode(9001, "node", "node vite"),
        ),
    )

    # System daemon or PostgreSQL system service (uid 114 < 1000) under PID 1 -> False
    assert not detect_is_orphan(
        pid=1120,
        ppid=1,
        uid=114,
        stack_category=StackCategory.DATABASE,
        is_user_workload=False,
        ancestry=ancestry,
    )
    assert not detect_is_orphan(
        pid=850,
        ppid=1,
        uid=0,
        stack_category=StackCategory.SYSTEM,
        is_user_workload=False,
        ancestry=ancestry,
    )
