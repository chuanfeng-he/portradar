"""Signature catalog classifying 50+ developer stacks, AI runtimes, databases, and system daemons."""

from __future__ import annotations

from dataclasses import dataclass

from portradar.models import AncestorNode, StackCategory


@dataclass(frozen=True)
class StackSignature:
    """Matching specification for a recognized developer runtime or infrastructure daemon."""

    name: str
    category: StackCategory
    comm_tokens: tuple[str, ...] = ()
    cmd_tokens: tuple[str, ...] = ()
    default_ports: tuple[int, ...] = ()
    is_user_workload: bool = True


STACK_SIGNATURES: tuple[StackSignature, ...] = (
    # --- AI & LLM Runtimes ---
    StackSignature(
        "Ollama LLM",
        StackCategory.AI_LLM,
        comm_tokens=("ollama",),
        cmd_tokens=("ollama serve", "ollama runner"),
        default_ports=(11434,),
    ),
    StackSignature(
        "vLLM OpenAI Server",
        StackCategory.AI_LLM,
        comm_tokens=("vllm",),
        cmd_tokens=("vllm.entrypoints", "vllm serve"),
    ),
    StackSignature(
        "SGLang Runtime",
        StackCategory.AI_LLM,
        comm_tokens=("sglang",),
        cmd_tokens=("sglang.launch_server", "sglang.srt"),
    ),
    StackSignature(
        "llama.cpp Server",
        StackCategory.AI_LLM,
        comm_tokens=("llama-server", "llama-cli"),
        cmd_tokens=("llama-server", "llama_cpp.server"),
    ),
    StackSignature(
        "HuggingFace TGI",
        StackCategory.AI_LLM,
        comm_tokens=("text-generation", "tgi-server"),
        cmd_tokens=("text-generation-launcher", "text-generation-server"),
    ),
    StackSignature(
        "LiteLLM Proxy",
        StackCategory.AI_LLM,
        comm_tokens=("litellm",),
        cmd_tokens=("litellm ", "/litellm"),
        default_ports=(4000,),
    ),
    StackSignature(
        "Open WebUI",
        StackCategory.AI_LLM,
        comm_tokens=("open-webui",),
        cmd_tokens=("open-webui", "open_webui"),
    ),
    StackSignature(
        "ComfyUI",
        StackCategory.AI_LLM,
        comm_tokens=("comfyui",),
        cmd_tokens=("comfyui", "comfy/cli_args"),
        default_ports=(8188,),
    ),
    StackSignature(
        "JupyterLab / Notebook",
        StackCategory.AI_LLM,
        comm_tokens=("jupyter", "jupyter-lab", "jupyter-noteboo", "ipykernel_launc"),
        cmd_tokens=("jupyter-lab", "jupyter-notebook", "jupyter lab", "jupyter notebook", "jupyterhub"),
        default_ports=(8888,),
    ),
    StackSignature(
        "TensorBoard",
        StackCategory.AI_LLM,
        comm_tokens=("tensorboard",),
        cmd_tokens=("tensorboard",),
        default_ports=(6006,),
    ),
    StackSignature(
        "MLflow Tracking Server",
        StackCategory.AI_LLM,
        comm_tokens=("mlflow",),
        cmd_tokens=("mlflow server", "mlflow ui", "/mlflow "),
    ),
    StackSignature(
        "Ray Dashboard / Head",
        StackCategory.AI_LLM,
        comm_tokens=("raylet", "gcs_server"),
        cmd_tokens=("ray::", "ray/dashboard", "ray start"),
        default_ports=(8265,),
    ),
    StackSignature(
        "Streamlit App",
        StackCategory.AI_LLM,
        comm_tokens=("streamlit",),
        cmd_tokens=("streamlit run", "/streamlit "),
        default_ports=(8501,),
    ),
    StackSignature(
        "Gradio App",
        StackCategory.AI_LLM,
        comm_tokens=("gradio",),
        cmd_tokens=("gradio ",),
        default_ports=(7860,),
    ),
    StackSignature(
        "LangGraph / LangServe",
        StackCategory.AI_LLM,
        comm_tokens=("langgraph",),
        cmd_tokens=("langgraph dev", "langserve"),
        default_ports=(2024,),
    ),
    StackSignature(
        "MCP SSE/HTTP Server",
        StackCategory.AI_LLM,
        comm_tokens=("mcp-server", "fastmcp"),
        cmd_tokens=("fastmcp", "modelcontextprotocol", "mcp-proxy", "mcp_server"),
    ),
    # --- Databases, Caches & Vector Stores ---
    StackSignature(
        "PostgreSQL",
        StackCategory.DATABASE,
        comm_tokens=("postgres", "postmaster"),
        cmd_tokens=("postgres ", "postgresql"),
        default_ports=(5432,),
        is_user_workload=False,
    ),
    StackSignature(
        "MySQL / MariaDB",
        StackCategory.DATABASE,
        comm_tokens=("mysqld", "mariadbd"),
        cmd_tokens=("mysqld", "mariadbd"),
        default_ports=(3306, 33060),
        is_user_workload=False,
    ),
    StackSignature(
        "Redis",
        StackCategory.DATABASE,
        comm_tokens=("redis-server", "valkey-server"),
        cmd_tokens=("redis-server", "valkey-server"),
        default_ports=(6379,),
        is_user_workload=False,
    ),
    StackSignature(
        "MongoDB",
        StackCategory.DATABASE,
        comm_tokens=("mongod", "mongos"),
        cmd_tokens=("mongod ", "mongos "),
        default_ports=(27017,),
        is_user_workload=False,
    ),
    StackSignature(
        "ClickHouse",
        StackCategory.DATABASE,
        comm_tokens=("clickhouse-serv", "clickhouse"),
        cmd_tokens=("clickhouse-server", "clickhouse server"),
        default_ports=(8123, 9000),
        is_user_workload=False,
    ),
    StackSignature(
        "Qdrant Vector DB",
        StackCategory.DATABASE,
        comm_tokens=("qdrant",),
        cmd_tokens=("qdrant",),
        default_ports=(6333, 6334),
        is_user_workload=False,
    ),
    StackSignature(
        "Chroma Vector DB",
        StackCategory.DATABASE,
        comm_tokens=("chroma",),
        cmd_tokens=("chroma run", "chromadb"),
    ),
    StackSignature(
        "Milvus / Weaviate",
        StackCategory.DATABASE,
        comm_tokens=("milvus", "weaviate"),
        cmd_tokens=("milvus", "weaviate"),
        default_ports=(19530,),
        is_user_workload=False,
    ),
    StackSignature(
        "Elasticsearch / OpenSearch",
        StackCategory.DATABASE,
        comm_tokens=("elasticsearch", "opensearch"),
        cmd_tokens=("org.elasticsearch", "org.opensearch"),
        default_ports=(9200, 9300),
        is_user_workload=False,
    ),
    StackSignature(
        "MinIO Object Store",
        StackCategory.DATABASE,
        comm_tokens=("minio",),
        cmd_tokens=("minio server",),
        default_ports=(9000, 9001),
        is_user_workload=False,
    ),
    StackSignature(
        "RabbitMQ / NATS",
        StackCategory.DATABASE,
        comm_tokens=("nats-server", "rabbitmq-server"),
        cmd_tokens=("rabbit", "nats-server"),
        default_ports=(4222, 5672, 15672),
        is_user_workload=False,
    ),
    StackSignature(
        "Kafka / Redpanda",
        StackCategory.DATABASE,
        comm_tokens=("redpanda",),
        cmd_tokens=("kafka.kafka", "redpanda"),
        default_ports=(9092,),
        is_user_workload=False,
    ),
    # --- Infrastructure, Tunnels & Reverse Proxies ---
    StackSignature(
        "kubectl port-forward",
        StackCategory.INFRA_PROXY,
        comm_tokens=("kubectl",),
        cmd_tokens=("kubectl port-forward", "port-forward "),
        is_user_workload=True,
    ),
    StackSignature(
        "SSH Tunnel",
        StackCategory.INFRA_PROXY,
        comm_tokens=("ssh",),
        cmd_tokens=("ssh -l", "ssh -n", "ssh -d", "ssh -r"),
        is_user_workload=True,
    ),
    StackSignature(
        "ngrok / Cloudflared Tunnel",
        StackCategory.INFRA_PROXY,
        comm_tokens=("ngrok", "cloudflared", "frpc", "bore"),
        cmd_tokens=("ngrok ", "cloudflared tunnel", "frpc "),
        is_user_workload=True,
    ),
    StackSignature(
        "Docker Proxy",
        StackCategory.INFRA_PROXY,
        comm_tokens=("docker-proxy", "com.docker.back", "vpnkit", "rootlesskit"),
        cmd_tokens=("docker-proxy", "com.docker.backend"),
        is_user_workload=False,
    ),
    StackSignature(
        "Nginx",
        StackCategory.INFRA_PROXY,
        comm_tokens=("nginx",),
        cmd_tokens=("nginx:", "nginx "),
        default_ports=(80, 443),
        is_user_workload=False,
    ),
    StackSignature(
        "Caddy",
        StackCategory.INFRA_PROXY,
        comm_tokens=("caddy",),
        cmd_tokens=("caddy run", "caddy "),
        default_ports=(2019,),
        is_user_workload=False,
    ),
    StackSignature(
        "Traefik",
        StackCategory.INFRA_PROXY,
        comm_tokens=("traefik",),
        cmd_tokens=("traefik",),
        is_user_workload=False,
    ),
    StackSignature(
        "Envoy / HAProxy",
        StackCategory.INFRA_PROXY,
        comm_tokens=("envoy", "haproxy"),
        cmd_tokens=("envoy ", "haproxy "),
        is_user_workload=False,
    ),
    StackSignature(
        "Prometheus / Grafana",
        StackCategory.INFRA_PROXY,
        comm_tokens=("prometheus", "grafana", "grafana-server"),
        cmd_tokens=("prometheus", "grafana-server"),
        is_user_workload=False,
    ),
    # --- Web & Application Dev Servers ---
    StackSignature(
        "Vite Dev Server",
        StackCategory.WEB_DEV,
        comm_tokens=("vite",),
        cmd_tokens=("/vite", "vite ", "vite.js"),
        default_ports=(5173, 4173),
    ),
    StackSignature(
        "Next.js Dev/Node",
        StackCategory.WEB_DEV,
        comm_tokens=("next-server", "next-router-wor"),
        cmd_tokens=("next-server", "/next ", "next dev", "next start"),
    ),
    StackSignature(
        "Astro Dev Server",
        StackCategory.WEB_DEV,
        comm_tokens=("astro",),
        cmd_tokens=("/astro", "astro dev", "astro preview"),
        default_ports=(4321,),
    ),
    StackSignature(
        "Nuxt / Nitro",
        StackCategory.WEB_DEV,
        comm_tokens=("nuxt",),
        cmd_tokens=("/nuxt", "nuxi dev", "nitropack"),
    ),
    StackSignature(
        "Webpack Dev Server",
        StackCategory.WEB_DEV,
        comm_tokens=("webpack",),
        cmd_tokens=("webpack-dev-server", "webpack serve", "react-scripts start"),
    ),
    StackSignature(
        "FastAPI / Uvicorn",
        StackCategory.WEB_DEV,
        comm_tokens=("uvicorn", "fastapi"),
        cmd_tokens=("uvicorn", "fastapi dev", "fastapi run"),
    ),
    StackSignature(
        "Gunicorn WSGI/ASGI",
        StackCategory.WEB_DEV,
        comm_tokens=("gunicorn",),
        cmd_tokens=("gunicorn",),
    ),
    StackSignature(
        "Hypercorn ASGI",
        StackCategory.WEB_DEV,
        comm_tokens=("hypercorn",),
        cmd_tokens=("hypercorn",),
    ),
    StackSignature(
        "Django Server",
        StackCategory.WEB_DEV,
        comm_tokens=("django-admin",),
        cmd_tokens=("manage.py runserver", "django-admin runserver"),
    ),
    StackSignature(
        "Flask Server",
        StackCategory.WEB_DEV,
        comm_tokens=("flask",),
        cmd_tokens=("flask run", "-m flask"),
    ),
    StackSignature(
        "Python HTTP Server",
        StackCategory.WEB_DEV,
        comm_tokens=(),
        cmd_tokens=("http.server", "simplehttpserver"),
    ),
    StackSignature(
        "PortRadar Studio",
        StackCategory.WEB_DEV,
        comm_tokens=("portradar", "prad"),
        cmd_tokens=("portradar serve", "-m portradar serve"),
        default_ports=(7780,),
    ),
    StackSignature(
        "Bun Runtime",
        StackCategory.WEB_DEV,
        comm_tokens=("bun",),
        cmd_tokens=("bun run", "bun dev", "bun "),
    ),
    StackSignature(
        "Deno Runtime",
        StackCategory.WEB_DEV,
        comm_tokens=("deno",),
        cmd_tokens=("deno run", "deno serve"),
    ),
    StackSignature(
        "Go App Server",
        StackCategory.WEB_DEV,
        comm_tokens=("air",),
        cmd_tokens=("go-build", "go run "),
    ),
    StackSignature(
        "Cargo / Rust Binary",
        StackCategory.WEB_DEV,
        comm_tokens=("cargo",),
        cmd_tokens=("target/debug/", "target/release/", "cargo run"),
    ),
    StackSignature(
        "Spring Boot / JVM",
        StackCategory.WEB_DEV,
        comm_tokens=("java",),
        cmd_tokens=("spring", ".jar"),
    ),
    StackSignature(
        "Node.js Server",
        StackCategory.WEB_DEV,
        comm_tokens=("node", "nodejs", "tsx", "ts-node"),
        cmd_tokens=("node ", "tsx ", "ts-node "),
    ),
    # --- OS & System Daemons ---
    StackSignature(
        "OpenSSH Daemon",
        StackCategory.SYSTEM,
        comm_tokens=("sshd",),
        cmd_tokens=("sshd:", "/usr/sbin/sshd"),
        default_ports=(22,),
        is_user_workload=False,
    ),
    StackSignature(
        "systemd-resolved DNS",
        StackCategory.SYSTEM,
        comm_tokens=("systemd-resolve", "systemd-resolved"),
        cmd_tokens=("systemd-resolved",),
        default_ports=(53, 5355),
        is_user_workload=False,
    ),
    StackSignature(
        "CUPS Print Daemon",
        StackCategory.SYSTEM,
        comm_tokens=("cupsd", "cups-browsed"),
        cmd_tokens=("cupsd",),
        default_ports=(631,),
        is_user_workload=False,
    ),
    StackSignature(
        "Docker Engine Daemon",
        StackCategory.SYSTEM,
        comm_tokens=("dockerd", "containerd"),
        cmd_tokens=("dockerd", "containerd"),
        is_user_workload=False,
    ),
    StackSignature(
        "Tailscale Daemon",
        StackCategory.SYSTEM,
        comm_tokens=("tailscaled",),
        cmd_tokens=("tailscaled",),
        is_user_workload=False,
    ),
    StackSignature(
        "mDNS / Avahi Daemon",
        StackCategory.SYSTEM,
        comm_tokens=("avahi-daemon", "mdnsresponder"),
        cmd_tokens=("avahi-daemon", "mdnsresponder"),
        default_ports=(5353,),
        is_user_workload=False,
    ),
    StackSignature(
        "DNS / DHCP Service",
        StackCategory.SYSTEM,
        comm_tokens=("dnsmasq", "named", "unbound", "dhclient"),
        cmd_tokens=("dnsmasq", "unbound"),
        is_user_workload=False,
    ),
    StackSignature(
        "Time Sync Daemon",
        StackCategory.SYSTEM,
        comm_tokens=("chronyd", "ntpd", "systemd-timesyn"),
        cmd_tokens=("chronyd", "ntpd"),
        default_ports=(123,),
        is_user_workload=False,
    ),
    StackSignature(
        "OS System Service",
        StackCategory.SYSTEM,
        comm_tokens=(
            "systemd",
            "init",
            "launchd",
            "rpcbind",
            "NetworkManager",
            "wpa_supplicant",
            "svchost",
            "svchost.exe",
            "system",
            "lsass.exe",
            "services.exe",
            "wininit.exe",
            "spoolsv.exe",
        ),
        cmd_tokens=("/sbin/init", "svchost.exe"),
        is_user_workload=False,
    ),
)

_SYSTEM_DAEMON_COMMS: frozenset[str] = frozenset(
    token.lower()
    for sig in STACK_SIGNATURES
    if not sig.is_user_workload
    for token in sig.comm_tokens
)


def classify_stack(
    process_name: str,
    cmdline: str,
    port: int,
) -> tuple[str, StackCategory, bool]:
    """Identify `(stack_name, stack_category, is_user_workload)` for a listening process.

    Checks specific `cmd_tokens` before generic runtime binaries (`node`, `python`, `java`)
    so e.g. `node .../vite` classifies as `Vite Dev Server` rather than generic `Node.js Server`.
    """
    comm_low = process_name.strip().lower()
    if comm_low.endswith(".exe"):
        comm_low = comm_low[:-4]
    cmd_low = cmdline.strip().lower()

    # Special precise match for OpenSSH daemon vs user SSH tunnel client
    if comm_low == "sshd" or "sshd:" in cmd_low or "/sshd" in cmd_low:
        return ("OpenSSH Daemon", StackCategory.SYSTEM, False)
    if comm_low == "ssh" or cmd_low.startswith("ssh ") or "/ssh " in cmd_low:
        return ("SSH Tunnel", StackCategory.INFRA_PROXY, True)

    # Pass 1: Match specific framework/tool command tokens first (excluding generic fallback runtimes)
    generic_runtimes = {"Node.js Server", "Spring Boot / JVM", "Bun Runtime", "Deno Runtime"}
    for sig in STACK_SIGNATURES:
        if sig.name in generic_runtimes:
            continue
        if any(tok in cmd_low for tok in sig.cmd_tokens if tok):
            return (sig.name, sig.category, sig.is_user_workload)
        if any(comm_low == tok.lower() or comm_low.startswith(tok.lower()) for tok in sig.comm_tokens):
            return (sig.name, sig.category, sig.is_user_workload)

    # Pass 2: Generic language runtimes (Node.js, JVM, Bun, Deno, Python)
    for sig in STACK_SIGNATURES:
        if sig.name not in generic_runtimes:
            continue
        if any(comm_low == tok.lower() for tok in sig.comm_tokens) or any(
            tok in cmd_low for tok in sig.cmd_tokens
        ):
            return (sig.name, sig.category, sig.is_user_workload)

    if comm_low in {"python", "python3"} or comm_low.startswith("python3."):
        for sig in STACK_SIGNATURES:
            if sig.category == StackCategory.AI_LLM and port in sig.default_ports:
                return (sig.name, sig.category, sig.is_user_workload)
        return ("Python App Server", StackCategory.WEB_DEV, True)

    # Pass 3: Well-known port fallback when process info was unreadable (non-root /proc restriction)
    if not comm_low or comm_low in {"unknown", "-"}:
        for sig in STACK_SIGNATURES:
            if port in sig.default_ports:
                return (f"{sig.name} (port {port})", sig.category, sig.is_user_workload)
        if port < 1024:
            return ("Privileged System Service", StackCategory.SYSTEM, False)
        return ("Unidentified Listener", StackCategory.CUSTOM, False)

    if port < 1024 and comm_low in _SYSTEM_DAEMON_COMMS:
        return (process_name, StackCategory.SYSTEM, False)

    return (f"{process_name} Service", StackCategory.CUSTOM, True)


def detect_is_orphan(
    pid: int | None,
    ppid: int | None,
    uid: int | None,
    stack_category: StackCategory,
    is_user_workload: bool,
    ancestry: tuple[AncestorNode, ...],
) -> bool:
    """Return True when a user/dev server has been reparented to PID 1 (`init`/`systemd`/`launchd`).

    Excludes system daemons, root/system-UID (`uid < 1000`) service accounts managed by `systemd`,
    and non-user infrastructure daemons.
    """
    if pid is None or pid <= 1:
        return False
    if stack_category == StackCategory.SYSTEM or not is_user_workload:
        return False

    effective_ppid = ppid
    if effective_ppid is None and len(ancestry) >= 2:
        effective_ppid = ancestry[-2].pid

    if effective_ppid != 1:
        return False

    # System service accounts (UID < 500 on Linux/macOS; macOS user UIDs start at 501, Linux at 1000)
    return uid is None or uid >= 500
