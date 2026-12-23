# windbg-mcp v2

[![Platform: Windows](https://img.shields.io/badge/platform-Windows-0078D6)](#环境要求与安装)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB)](#环境要求与安装)
[![Transport: Streamable HTTP](https://img.shields.io/badge/MCP-Streamable%20HTTP-2EA043)](#快速开始)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](#许可证与致谢)

面向多 Agent 持久化调试场景重构的 WinDbg / CDB / KD **Streamable HTTP** MCP Server，支持 Windows 内核态实时调试（`kd.exe -k`）、内核转储分析（`kd.exe -z`）、用户态远程调试（`cdb.exe -remote`）与用户态崩溃转储分析（`cdb.exe -z`）。

---

## 上游项目来源

本项目基于开源项目 **[svnscha/mcp-windbg](https://github.com/svnscha/mcp-windbg)**（`v1.6.0`，作者 `svnscha` / Sven Scharmentke，MIT License）重构与演进。

在上游 `cdb.exe` / `kd.exe` 子进程驱动与 UTF-16 `.ulog` 通道设计的基础上，本版本针对**多 Agent 并发协作、会话崩溃恢复、符号治理、长会话回溯与上下文 Token 效率**进行了全面架构重写：

- 仅保留 **Streamable HTTP** 传输层（移除 `stdio` 与旧版工具兼容层），统一使用 `run_command` / `close_session` 等简洁工具集。
- 引入 `SessionManager` 统一管理目标索引、空闲超时抢占、并发 `open_*` 防竞态占位与空闲自动放行看门狗。
- 引入按 `session_id` 隔离的结构化日志（`<log_dir>/<session_id>.log`）与单会话 **10 MiB 内存环形历史缓冲区**。
- 服务端锁定 `--sympath`（自动拼接 `srv*` 与微软符号服务器，禁止 Agent 修改符号路径），同时支持单会话级 `local_symbol=True` 纯本地符号模式。
- 增强实时状态观测（`get_session_status`）、`reset_session` 软/硬恢复、现代 `kd.exe` 的 `!process` Data Model 加速、零额外命令 `open_kd_session` 启动以及 Bugcheck 无中断放行机制。

---

## 核心特性

### 1. 紧凑的 4 字符会话 ID 与低 Token 输出
- **类型前缀 4 字符 `session_id`**：内核会话以 `k` 开头、用户态会话以 `c` 开头，后接 3 位 base36 小写字符（如 `ka0a`、`c3m9`，每类 46,656 种组合）。生成时在锁内同时避让活跃会话、正在打开的会话以及磁盘已有 `<session_id>.log`，杜绝会话与历史日志冲突。
- **零额外命令 `open_kd_session`**：连接实时内核目标时，直接从 `kd.exe` 启动横幅提取系统版本、Build、内核基址与运行时间，默认不额外执行 `vertarget` / `r`（可按需传入 `include_registers=True` 等参数，或在打开后按需执行 `run_command`）。
- **紧凑响应格式**：`run_command` 仅返回 `[seq=#N Xms] <command>` 与命令输出；`get_session_status` 返回紧凑 JSON（省略空字段）；`read_session_log` 默认隐藏重复的日期与 `[session_id]` 前缀，并基于精简后的正文执行 `grep`，避免短 ID 或标签误匹配。

### 2. 多 Agent 空闲抢占与防竞争机制
- 按目标端口 / Dump 路径建立归一化索引，并在 `open_*` 启动窗口内通过 `_pending_targets` 原子占位，拦截并发打开同一目标的竞态请求。
- 记录每个会话的 `last_request_at` 与所属客户端 ID：
  - **活跃期内**（`idle < --session-idle-timeout`，默认 `300s`）：其他 Agent 无法干预、执行命令或强行关闭。
  - **超过空闲超时后**（`idle >= --session-idle-timeout`）：允许接管，但**强制要求先 `close_session(old_session_id)` 再重新 `open_*`**，生成全新 `session_id`。即使旧 Agent 后续恢复活跃，也只会收到会话不存在提示，避免与新 Agent 竞争同一调试通道。

### 3. 按 `session_id` 隔离的持久化日志与 10 MiB 内存历史
- **磁盘日志**（`--log-dir`，默认 `./logs`）：每个会话独立写入 `<session_id>.log`（支持轮转），每条记录带时间戳、`[session_id]` 与阶段标签；会话关闭后仍可通过 `read_session_log` 检索。
- **内存历史环形缓冲**（`--history-mb`，默认 `10` MiB/会话）：按时间顺序保存结构化命令与输出（`triage` / `command` / `async_break` / `control`），超出预算按 FIFO 淘汰旧记录，序号 `#seq` 保持单调递增；可通过 `get_session_history` 汇总浏览、按 `#seq` 分页回看或全文 `grep`。调用 `close_session` 后立即释放全部内存。

### 4. 服务端锁定符号路径与单会话本地模式
- 通过 `--sympath` 统一配置符号路径，子进程启用 `-sins` + `-y` + `_NT_SYMBOL_PATH` 覆盖；命令守卫严格拦截 Agent 执行 `.sympath <arg>`、`.sympath+`、`.symfix`（仅允许无参 `.sympath` 查询与 `.reload`）。
- **自动 `srv*` 扩展**：传入纯本地目录（如 `C:\sym` 或 `C:\sym;D:\extra`）时自动包装为 `srv*C:\sym*https://msdl.microsoft.com/download/symbols`（多目录时优先保留所有本地目录并附加 `srv*<首目录>*<server>`）；显式 `srv*` / `cache*` / URL 原样透传。可通过 `--symbol-server` 替换上游地址，或通过 `--no-symbol-server` 保持纯本地。
- 未传 `--sympath` 时不加 `-sins`，打开 Crash Dump 时自动在 dump 所在目录后保留宿主 `_NT_SYMBOL_PATH`。
- **单会话 `local_symbol=True`**：在任意 `open_*` 工具中传入 `local_symbol=True`，可仅对当前会话剥离全部网络 `srv*` / `http(s)://` 符号项并强制 `-sins`，避免 `!analyze` / `.reload` 因外网下载阻塞，且无需重启 MCP Server（硬重启 `reset_session(mode="hard")` 时自动保持）。

### 5. 实时执行观测、超时恢复与可靠放行
- **细粒度状态观测（`get_session_status`）**：实时区分 `idle_at_prompt`、`busy_command`、`target_running`、`waiting_for_break`、`resetting`、`unresponsive`、`exited` 等阶段，支持 `probe_prompt=True` 实时探活。
- **可控超时与 `reset_session`**：命令超时后中断等待上限收敛为 `2.0s`；若未能恢复提示符则标记 `phase="unresponsive"`。调用 `reset_session` 支持 `soft`（双通道 `CTRL_BREAK_EVENT` + KD 管道 `Ctrl-F` 中断重同步，保留断点与符号）、`hard`（原地重建子进程并保留同一 `session_id` 与 10 MiB 历史缓冲）以及 `auto`（先软后硬）。
- **现代 KD `!process` 加速（Scheme 1B）**：在 `kd.exe >= 10.0.14393` 且存在 `dbgmodel.dll` 时，自动将 `!process 0 0`、`!process 0 0 <img>`、`!process <pid> 0` 透明改写为基于 `nt!PsActiveProcessHead` 非分页链表的 Data Model `dx` 查询（约 ~200ms），旧版 `kd.exe` 或 Data Model 绑定异常时自动回退原生命令。
- **可选空闲安全自动恢复（`--auto-resume-on-idle`）**：默认关闭。开启后，仅当实时目标停在提示符且满足 **零断点（`bl` 为空）+ 无目标内存/寄存器修改记录（豁免 `$t0..$t19`）+ 无 Bugcheck / 失步 / 硬重启** 时，才在空闲超时后自动发送 `g` 恢复目标机运行；该操作不刷新 `last_request_at`，不影响正常抢占。
- **Bugcheck 无中断放行**：检测到蓝屏（`*** Fatal System Error:` 或附加停机态时的 `.bugcheck` 探测）后，关闭会话时仅发送 `g` 而不发送 `Ctrl-B`（`\x02`），给予 6 秒无干扰窗口供目标机写出 Crash Dump 或自动重启。

---

## 环境要求与安装

- **操作系统**：Windows 10 / 11 / Windows Server
- **Python**：`>= 3.10`
- **调试工具**：Windows SDK / Debugging Tools for Windows（提供 `cdb.exe` 与 `kd.exe`）

### 安装依赖

```powershell
# 方式一：可编辑安装（推荐，安装后可直接使用 windbg-mcp 命令）
pip install -e .

# 方式二：仅安装运行依赖，直接通过 python main.py 启动
pip install "mcp>=2.1.1,<3.0.0" "pydantic>=2.10.0,<3.0.0" "starlette>=0.40.0,<2.0.0" "uvicorn>=0.30.0,<1.0.0" "anyio>=4.0.0,<5.0.0"
```

---

## 快速开始

### 启动服务端

```powershell
python main.py `
  --host 127.0.0.1 `
  --port 8000 `
  --cdb-path "C:\test\x64\cdb.exe" `
  --kd-path "C:\test\x64\kd.exe" `
  --sympath "C:\test\x64\sym" `
  --session-idle-timeout 300 `
  --auto-resume-on-idle `
  --verbose
```

安装为包后也可使用入口命令启动：

```powershell
windbg-mcp --host 127.0.0.1 --port 8000 --sympath "C:\test\x64\sym"
```

### HTTP 端点

| 路径 | 说明 |
| --- | --- |
| `http://<host>:<port>/mcp` | MCP Streamable HTTP 主端点（同时兼容 `/mcp/`） |
| `http://<host>:<port>/health` | 健康检查接口，返回活跃会话数、超时配置、生效 `sympath` 与 `auto_resume_on_idle` 状态 |

### MCP 客户端配置示例

```json
{
  "mcpServers": {
    "windbg-mcp": {
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

---

## 命令行参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--host` | `127.0.0.1` | HTTP 服务监听地址 |
| `--port` | `8000` | HTTP 服务监听端口 |
| `--cdb-path` | 自动探测 | 自定义 `cdb.exe` 路径 |
| `--kd-path` | 自动探测 | 自定义 `kd.exe` 路径 |
| `--sympath` | `None` | 服务端锁定的符号路径；纯本地目录自动包装为 `srv*<dir>*<symbol-server>`，不传则继承宿主 `_NT_SYMBOL_PATH` |
| `--symbol-server` | `https://msdl.microsoft.com/download/symbols` | 自动包装纯本地 `--sympath` 时使用的符号服务器地址 |
| `--no-symbol-server` | `False` | 禁用自动 `srv*` 包装，保持 `--sympath` 为纯本地目录 |
| `--no-dump-dir-symbols` | `False` | 禁用打开 Crash Dump 时自动将 dump 所在目录加入符号路径 |
| `--session-idle-timeout` | `300` | 允许抢占的空闲阈值（秒） |
| `--auto-resume-on-idle` | `False` | 开启空闲安全自动恢复看门狗（仅对无断点、无内存/寄存器写操作的停机实时目标发送 `g`） |
| `--history-mb` | `10` | 单会话内存 FIFO 历史缓冲上限（MiB） |
| `--log-dir` | `logs` | 每会话 `<session_id>.log` 的输出目录 |
| `--no-log-dir` | `False` | 禁用每会话磁盘日志写入 |
| `--timeout` | `60` | 命令与连接的基准超时下限（秒） |
| `--verbose` | `False` | 将带 `[session_id]` 标签的逐行调试流输出到 `stderr` |

---

## MCP 工具列表

| 分类 | 工具名 | 说明 |
| --- | --- | --- |
| **打开目标** | `open_kd_session` | 连接实时内核目标（`kd.exe -k`），零额外命令启动并返回内核摘要；支持 `local_symbol` 与可选 `include_registers` / `include_stack_trace` / `include_modules` / `include_threads` |
| | `open_kd_dump` | 打开内核态转储文件（`kd.exe -z`），自动执行 `vertarget` 与 `!analyze -v`；支持 `local_symbol` |
| | `open_cdb_dump` | 打开用户态转储文件（`cdb.exe -z`），自动执行 `.lastevent` 与 `!analyze -v`；支持 `local_symbol` |
| | `open_cdb_remote` | 连接用户态远程调试服务器（`cdb.exe -remote`），默认保持运行态不中断（可传 `break_in=True`）；支持 `local_symbol` |
| **执行与控制** | `run_command` | 在指定 `session_id` 上执行调试器命令（禁止 `.sympath <arg>` / `.sympath+` / `.symfix`） |
| | `send_ctrl_break` | 向运行中的实时目标发送中断信号（`CTRL_BREAK_EVENT` + KD 管道 `Ctrl-F` 回退） |
| | `wait_for_break` | 阻塞等待已放行的实时目标命中断点、Bugcheck 或中断停机，并返回停机输出 |
| **会话与恢复** | `list_sessions` | 列出所有活跃/已退出会话的 ID、目标、PID、阶段、空闲时长、抢占状态与内存缓冲占用 |
| | `get_session_status` | 查询单会话细粒度执行状态（busy/idle/unresponsive、已流式行数、是否修改过内存等），支持 `probe_prompt=True` |
| | `reset_session` | 恢复卡死或失步会话（`auto` / `soft` / `hard`），硬重启保留 `session_id` 与 10 MiB 历史缓冲 |
| | `close_session` | 关闭会话、按配置安全恢复实时目标（内核默认 `resume=True`）并立即释放 10 MiB 内存历史缓冲 |
| **历史与日志** | `get_session_history` | 查看活跃会话的 10 MiB 内存环形历史（汇总、`#seq` 分页回看、关键字 `grep`） |
| | `read_session_log` | 读取 `<session_id>.log` 磁盘日志（会话关闭后仍可读），支持紧凑模式、`include_ts=True`、`raw=True` 与 `grep` |
| **辅助工具** | `list_dumps` | 扫描指定目录（默认读取 Windows `WER\LocalDumps` 注册表并展开环境变量）下的 `*.*dmp` 转储文件 |

### 常见多 Agent 协作建议

- **长流程复用同一会话**：连续调试内核目标时，优先保持会话打开并通过 `run_command("g")` + `wait_for_break` / `send_ctrl_break` 循环交互，避免反复关闭重连产生 3–6s 的 KDNET 握手开销。
- **安全接管过期会话**：当 `open_*` 提示目标已被超时会话占用时，按提示先调用 `close_session(old_session_id)` 清理旧会话，再重新调用 `open_*` 获取全新 `session_id`。
- **外部 `cdb -server` 建议**：在无交互环境下启动外部用户态调试服务器时，建议携带 `-noio`（例如 `cdb -server tcp:port=5005 -noio -p <PID>`）。

---

## 项目结构

```text
.
├── main.py                              # 免安装直接启动入口
├── pyproject.toml                       # 项目元数据与依赖定义
├── windbg_mcp/
│   ├── __init__.py                      # CLI 参数解析与入口函数
│   ├── __main__.py                      # python -m windbg_mcp 入口
│   ├── server.py                        # MCP 工具分发与 Starlette Streamable HTTP ASGI 应用
│   ├── server_api.py                    # Pydantic 参数模型与 MCP Tool Schema 定义
│   ├── session_manager.py               # 多会话生命周期、空闲抢占、防竞态占位与自动恢复看门狗
│   ├── debug_session.py                 # 调试器子进程基类、marker 同步、.ulog 通道与软恢复
│   ├── kd_session.py                    # 内核态 KD 会话、启动横幅解析、Bugcheck 探测与 1B 路由
│   ├── cdb_session.py                   # 用户态 CDB 会话（Dump / Remote）
│   ├── kd_fast_commands.py              # 现代 kd.exe `!process` 1B Data Model `dx` 加速实现
│   ├── command_guard.py                 # Agent 符号修改命令拦截守卫
│   ├── symbol_path.py                   # `--sympath` 自动 `srv*` 扩展与 `local_symbol` 剥离
│   ├── history_buffer.py                # 10 MiB 线程安全 FIFO 内存历史环形缓冲区
│   └── session_logger.py                # 按 session_id 隔离的控制台/文件日志与紧凑读取器
└── tests/                               # 单元测试套件
```

---

## 开发与测试

```powershell
python -m unittest discover -s tests -v
```

---

## 许可证与致谢

- 本项目采用 **MIT License**。
- 致谢上游开源项目 **[svnscha/mcp-windbg](https://github.com/svnscha/mcp-windbg)**（MIT License），本项目在其 `v1.6.0` 架构与 WinDbg 子进程交互设计基础上完成重构与扩展。
