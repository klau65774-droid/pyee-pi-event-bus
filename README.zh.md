# pyee-pi-event-bus（树莓派 4B 边缘 AI  hardened 事件总线）

[English (README.md)](./README.md) · [使用指南](./docs/USAGE_GUIDE.md) · [API 契约](./docs/API_CONTRACT.md) · [选题报告](./docs/01_TOPIC_PROPOSAL.md) · [数据集说明](./datasets/README.md)

**基于未修改的独立开源库 [`jfhbrook/pyee`](https://github.com/jfhbrook/pyee) 构建的树莓派 4B（4 GB RAM，Cortex-A72 ARM64）内存受限、温控降级、掉电可恢复、准入防火墙级边缘 AI 事件总线与 Apple HIG 取证控制台。**

> 100% 本地 CPU 运行（零 GPU、零 Docker、零 Redis、零付费大模型 API），**10/10** 密封外部盲测 CI 门禁全部通过，**7/7** 生产构建实时浏览器视觉审计通过。

---

## 系统架构图

```mermaid
flowchart LR
  In["传感器 / 边缘 AI 事件突发流"] --> Gate["1. 准入防火墙<br/>(反 Pickle 与严格 RFC-8259)"]
  Gate --> Redact["2. 15 类 OOD 凭据脱敏<br/>(100% 召回 / 0% 误报)"]
  Redact --> Lanes["3. 三级优先级通道调度<br/>(critical > inference > telemetry)"]
  Lanes --> Guard["4. 4 GB 内存与 75C/80C 温控保护<br/>(2,560 MB AI 上限与降级丢弃)"]
  Guard --> WAL["5. SQLite WAL 持久日志<br/>(synchronous=FULL + 幂等去重)"]
  WAL --> Iso["6. 订阅者超时与熔断隔离"]
  Base["锁定未修改上游 jfhbrook/pyee<br/>(20 文件, 89,036 B, 0 .pyc)"] -. "并排对比基线" .-> Iso
```

## 控制台界面预览（Apple macOS Sequoia / iOS 18 HIG）

| 桌面浅色模式（Inspect 主视图） | 桌面深色模式（82°C 温控通道降级） |
| :---: | :---: |
| ![Inspect Desktop Light](./docs/screenshots/01-inspect-desktop-light.png) | ![Inspect Desktop Dark](./docs/screenshots/02-inspect-desktop-dark.png) |

| 双轴温控与 SQLite WAL 实验室 | 准入防火墙与 15 类 OOD 脱敏 |
| :---: | :---: |
| ![Lab Desktop Light](./docs/screenshots/03-lab-desktop-light.png) | ![Security Desktop Light](./docs/screenshots/04-security-desktop-light.png) |

| 三层密封盲测与 10/10 CI 门禁 | 平板 768px 与移动端 375px 响应式 |
| :---: | :---: |
| ![Benchmarks Desktop Light](./docs/screenshots/05-benchmarks-desktop-light.png) | ![Tablet 768px](./docs/screenshots/06-tablet-768-light.png) |

![Mobile 375px Dark](./docs/screenshots/07-mobile-375-dark.png)

---

## 核心增强能力对比（未修改上游 `jfhbrook/pyee` vs 加固总线）

| 树莓派 4B 故障场景 | 未修改 `jfhbrook/pyee` | 加固版 `pyee-pi-event-bus` |
| :--- | :--- | :--- |
| **4 GB 内存突发风暴** | 无界派发；峰值达 **2,624.0 MB**（突破 2,560 MB AI 内存上限） | 自动丢弃低优先级遥测，峰值控制在 **2,477.8 MB**（**0** 次 OOM 越界） |
| **75°C / 80°C 温控降级** | 无优先级通道，遥测洪峰可阻塞急停信号 | 75°C 舍弃 `telemetry`、80°C 限流 `inference`，`critical` 通道 **100%** 送达 |
| **掉电 / 棕电中断** | 纯内存队列丢失 **62.5%** 未处理事件（仅 `37.5%` 存活） | SQLite WAL `synchronous=FULL` 恢复 **100.0%**（`20/20`），拦截 `6` 次重复重放 |
| **异常 / 慢速订阅者** | 未捕获异常直接中断 `emit()`（**5** 次崩溃，`0%` 关键事件送达） | 单订阅者超时 + 3 次故障熔断隔离（**0** 次崩溃，健康订阅者 **100%** 送达） |
| **恶意载荷与密钥泄露** | 直接透传 Pickle 操作码、`NaN`、重复键与明文密钥 | 反 Pickle + 严格 RFC-8259 准入 + **15 类 OOD 脱敏**（`100%` 召回，`0%` 误报） |

---

## 三层密封外部盲测结果（347 个外部文件 / 968,098 字节）

全部基准测试严格在仓库外部的独立许可数据集上运行（`docs/test_metrics.json`，全链路 Fail-Closed 溯源哈希校验）：

| 测试层级与公开数据集 | 未修改 `jfhbrook/pyee` | 加固版 `pyee-pi-event-bus` | CI 门禁 |
| :--- | :--- | :--- | :--- |
| **Tier 1: AsyncAPI v2/v3 规范 (`asyncapi/spec`)** | `0/19` 支持 | **`19/19`** 通过编译（拦截 `!!python/` 标签） | `PASS` |
| **Tier 1: `nst/JSONTestSuite` (`318` 用例)** | 无准入校验 | **`188/188`** 非法 `n_*` 全部拦截（`0` 误放行） | `PASS` |
| **Tier 1: 真实传感器 CSV 回放 (`240` 条)** | `0.022 ms` P95（总耗时 `21.68 ms`） | **`0.074 ms` P95（总耗时 `17.764 ms`）** | `PASS` |
| **Tier 2: Pi 4B 8 预设故障矩阵** | `60.0%` 关键送达（`9/15`）、`1` 次 OOM、`5` 次崩溃 | **`100.0%` 关键送达（`15/15`）、`0` 次 OOM、`0` 次崩溃** | `PASS` |
| **Tier 3: SQLite WAL `synchronous=FULL` 崩溃恢复** | `37.5%` 存活 | **`100.0%` 恢复（`20/20`），`100%` 净运行一致性** | `PASS` |
| **Tier 3: 15 类 OOD 凭据脱敏 + `18` 正常诱饵** | `0%` 脱敏（直接泄露） | **`100.0%` 召回（`15/15`），`0.0%` 正常误报（`0/18`）** | `PASS` |
| **Tier 3: 10 项 DoS 与异常编码拦截** | 无预算限制 | **`10/10` 全部拦截**（`0.06 ms` P95） | `PASS` |

---

## 锁定 REST API 路由（8 个接口）

| 方法 | 路径 | 功能说明 |
| :--- | :--- | :--- |
| `GET` | `/health` | 健康探针（`{"status": "ok"}`） |
| `GET` | `/api/v1/meta` | 服务元数据、20 文件 `jfhbrook/pyee` 基线溯源摘要与 `PI_BUS_*` 默认阈值 |
| `GET` | `/api/v1/presets` | 获取 8 个确定性树莓派 4B 故障与一致性预设场景 |
| `POST` | `/api/v1/inspect/preset` | 并排运行未修改 `pyee` 与加固总线对比审计 |
| `POST` | `/api/v1/inspect/custom` | 运行自定义事件突发流、优先级通道与故障参数审计 |
| `POST` | `/api/v1/lab/simulate` | 双轴温控/内存斜坡仿真 + SQLite WAL 掉电恢复实验室 |
| `POST` | `/api/v1/security/audit` | 反 Pickle / RFC-8259 准入、`audit_sandbox` 幂等重放围栏与 15 类脱敏 |
| `GET` | `/api/v1/benchmarks` | Fail-Closed 溯源校验的三层外部盲测报告与 10 项 CI 门禁 |

---

## 三步本地启动与验证

1. **创建 Python 3.12 虚拟环境并启动后端**：
   ```powershell
   uv venv .venv --python 3.12
   uv pip install --python .venv\Scripts\python.exe fastapi "uvicorn[standard]" pydantic pydantic-settings PyYAML typing-extensions types-PyYAML pytest pytest-asyncio httpx ruff mypy hatchling build
   $env:PYTHONPATH = "backend"
   .venv\Scripts\python.exe -B -m uvicorn pi_event_bus.api:app --host 127.0.0.1 --port 8000
   ```
2. **构建并启动 React 19 控制台**：
   ```powershell
   cd frontend
   npm install
   npm run build
   npm run preview
   ```
   打开 `http://127.0.0.1:4173/` 即可实时操作所有面板。
3. **运行静态检查与后端测试**：
   ```powershell
   .venv\Scripts\python.exe -m ruff check backend benchmarks tests\backend
   .venv\Scripts\python.exe -m mypy --config-file backend\pyproject.toml backend\pi_event_bus benchmarks\run_sealed_benchmarks.py
   .venv\Scripts\python.exe -B -m pytest tests\backend -v
   ```

---

## 上游版权声明与开源协议

- **上游锁定基线**：`backend/upstream_baseline/` 完整保留来自 [`jfhbrook/pyee`](https://github.com/jfhbrook/pyee)（提交 `3ce201ace9dd09955e77b7c8d3267428a25395fe`）的 20 个未修改标准 LF 文件（`89,036` 字节）。
- **开源协议**：MIT License — 在 [`LICENSE`](./LICENSE) 中完整保留上游原作者版权声明 `Copyright (c) 2021 Josh Holbrook`。
