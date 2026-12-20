<div align="center">

# PortRadar (`portradar`)

**本地端口、监听套接字、进程祖先链与网络暴露面雷达**  
*零依赖 Python CLI · 暗色毛玻璃实时 Web 工作台 · 只读安全 MCP 服务器*

[![卫生评分](assets/badge.svg)](assets/demo.svg)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![运行时依赖: 0](https://img.shields.io/badge/dependencies-zero-10b981)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-chuanfeng-he-portradar-45fcfe07/badge.svg)](https://www.tensorblock.co/mcp/servers/github-chuanfeng-he-portradar-45fcfe07)


[English](README.md) | **简体中文**

</div>

![PortRadar 暴露边界与进程祖先拓扑雷达](assets/demo.svg)

---

## 为什么需要 `portradar`？

在现代 AI 与全栈开发工作站上，后台往往悄然运行着十几个监听端口：在公共 Wi-Fi 下意外绑定到 `0.0.0.0:11434` 的 `Ollama` / `vLLM` 推理服务、暴露在局域网上的 `Redis`、由于端口冲突自动递增残留的三个 `Vite` 实例（`:5173`、`:5174`、`:5175`）、父终端崩溃后被挂载到 `PID 1` 的孤儿进程，或者通过命令行明文传入 `--api-key=...`（任何本地进程均可通过 `ps` 读取）的开发服务。

传统系统命令只能列出底层套接字，无法直接回答 **“为什么这个端口在运行？来自哪个 Git 仓库与分支？是否存在局域网暴露风险？”**

| 能力对比 | `lsof -i -P -n` | `ss -tulnp` | `netstat -ano` | **`portradar`** |
| :--- | :---: | :---: | :---: | :---: |
| 跨平台统一体验（Linux `/proc`、macOS/BSD、Windows） | 仅 POSIX | 仅 Linux | 各系统输出迥异 | **统一 CLI + JSON + SARIF 2.1.0** |
| 完整 `PID 1 -> tmux -> shell -> 启动器 -> 服务` 祖先链 | 需手动查 `ps` | 不支持 | 不支持 | **自动回溯 (`portradar why 8000`)** |
| 自动定位所属 Git 仓库与当前分支 | 不支持 | 不支持 | 不支持 | **自动向上解析 `.git/HEAD`** |
| 50+ AI/LLM、前端、后端、数据库与隧道技术栈识别 | 仅进程短名 | 仅进程短名 | 仅 PID | **自动识别 Ollama、vLLM、Vite、Redis 等** |
| `0.0.0.0` 全网暴露 vs `127.0.0.1` 回环安全审计 | 不支持 | 不支持 | 不支持 | **`PRAD001`–`PRAD008` + 0–100 评分卡** |
| 明文 CLI 密钥检测与零泄露自动脱敏 | 原样打印密钥 | 不支持 | 不支持 | **自动抹除为 `[REDACTED]` 并告警 `CWE-214`** |
| 暗色毛玻璃交互式 Web 工作台 & 只读 MCP 服务器 | 不支持 | 不支持 | 不支持 | **`portradar serve` + `portradar mcp`** |

---

## 快速上手

零运行时依赖，支持通过 `uvx` 免安装即刻运行（或 `pip install portradar`）：

```bash
# 扫描本机所有活跃监听端口、技术栈归属、Git 分支与暴露范围
uvx portradar

# 在任意机器上体验内置的 11 端口合成开发者工作站演示快照
uvx portradar --demo

# 追问“为什么 8000 端口被占用？”——输出完整进程树、Git 仓库与安全修复建议
uvx portradar why 8000

# 执行 PRAD001-PRAD008 暴露面与进程卫生审计（支持 terminal / json / markdown / sarif）
uvx portradar audit --fail-on high
uvx portradar audit --format sarif -o portradar.sarif

# 在 127.0.0.1:7780 启动只读安全的暗色毛玻璃 Flight-Deck Web 工作台
uvx portradar serve --port 7780

# 导出纯 CSS 动画暗色毛玻璃端口雷达 SVG 与评分徽章
uvx portradar svg --demo -o radar.svg --badge badge.svg
```

---

## 为 AI 编程智能体提供只读安全的 MCP 服务 (`portradar mcp`)

为 **OpenAI Codex**、**Claude Code**、**Cursor** 提供零副作用的本地端口态势感知能力（严格只读，绝不包含任何杀进程工具，兼容 JSONL 与 `Content-Length` 双帧协议 `2024-11-05`）。

### Claude Code / Cursor (`.mcp.json` 或 `~/.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "portradar": {
      "command": "uvx",
      "args": ["portradar", "mcp"]
    }
  }
}
```

### OpenAI Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.portradar]
command = "uvx"
args = ["portradar", "mcp"]
```

| MCP 工具名称 | 功能说明 |
| :--- | :--- |
| `port_list_listeners` | 按暴露范围（`all`、`exposed`、`loopback`、`wildcard_public`）、技术栈类别或端口号列出活跃监听端口。 |
| `port_explain_owner` | 输入 `port` 或 `pid`，返回完整进程祖先树、Git 仓库/分支、内存占用、安全告警及安全重绑建议。 |
| `port_audit_exposure` | 执行 `PRAD001`–`PRAD008` 审计并返回 0–100 网络卫生评分卡。 |
| `port_check_availability` | 批量检查候选端口是否空闲，并自动推荐下一个连续可用端口。 |

---

## 安全与进程卫生审计规则 (`PRAD001`–`PRAD008`)

| 规则编号 | 严重级别 | CWE | 检测内容 |
| :--- | :---: | :---: | :--- |
| `PRAD001` | `CRITICAL` | `CWE-284` | 数据库、缓存或向量库绑定在通配符 `0.0.0.0` / `::` 上暴露至局域网 |
| `PRAD002` | `CRITICAL` | `CWE-668` | 本地 AI / LLM 推理服务或 Notebook 绑定在 `0.0.0.0` / `::` 上无鉴权暴露 |
| `PRAD003` | `HIGH` | `CWE-250` | 普通应用/开发服务器在非特权端口（`>= 1024`）以 `root` (UID 0) 身份运行 |
| `PRAD004` | `HIGH` | `CWE-214` | 命令行参数中明文传入 API Key、Token、密码或带凭据数据库 URI |
| `PRAD005` | `MEDIUM` | `CWE-404` | 父终端退出后被 `PID 1` 收养、持续占用端口与内存的孤儿开发服务器 |
| `PRAD006` | `MEDIUM` | `CWE-668` | 热重载 Web 开发服务器（Vite、Next.js、Uvicorn 等）绑定在 `0.0.0.0` / `::` |
| `PRAD007` | `LOW` | `CWE-400` | 同一技术栈连续占用 3 个及以上递增端口（如 `:5173`、`:5174`、`:5175`）导致端口漂移 |
| `PRAD008` | `LOW` | `CWE-400` | 高内存网络监听进程（默认阈值 `>= 1536 MB` RSS，可通过 `pyproject.toml` 配置） |

---

## 许可证

基于 [MIT License](LICENSE) 开源发布。Copyright (c) 2026 chuanfeng-he。
