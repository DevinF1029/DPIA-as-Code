# DPIA-as-Code 技术与工程架构设计（Engineering & Technical Architecture）

本文档面向研发工程师、安全架构师与平台工程团队，详细说明 **DPIA-as-Code** 的系统分层、核心计算流水线、双加密安全架构、SQLite 持久化模型、配置与运行时机制，以及工程权衡与演进路径。

> 合规方法论、法规映射矩阵与治理流程请另见 [governance/README.md](../governance/README.md) 与 [项目设计与实现论文](项目设计与实现论文.md)。

---

## 1. 工程架构总览：无状态核心引擎 + 有状态治理工作台

在工程演进过程中，本项目刻意避免把“静态规则评估”与“账号/数据库/Web 交互”耦合在一起，而是采用了 **核心无状态（Stateless Core）与外围有状态（Stateful Shell）分离** 的模块化单体架构（Modular Monolith）：

* **无状态核心内核（CLI / CI/CD / 沙盒试算通用）**：给定 `DataFlowModel` 与 `RulePackBundle`，`assess_dataflow()` 是一次纯内存、确定性的管道计算，**不依赖数据库、不读写用户会话、无外部网络 I/O**。这保证 GitHub Actions 门禁与本地 `dpia assess` 具备毫秒级冷启动与完全可复现性。
* **有状态治理外壳（Web 工作台持久化闭环）**：当法务、业务与 DPO 通过 Web 工作台登录并执行正式归档、整改追踪与看板监管时，FastAPI 工厂注入配置（`AppConfig`）与仓储实例（`SqliteRepository`），在应用层完成密钥管理、字段加密、HMAC 会话签发与哈希链审计写盘。

```mermaid
flowchart TB
    subgraph Clients["接入与交付层 (Delivery Surfaces)"]
        CLI["dpia CLI / GitHub Actions Gate"]
        SPA["Web Workbench & Governance Dashboard (Zero-build SPA)"]
    end

    subgraph Runtime["配置与资源解析层 (Runtime & Config)"]
        PATHS["paths.py: 仓库根目录 / Env 覆盖 / PyInstaller _MEIPASS"]
        CONF["config.py: AppConfig + DPIA_* Env + data/.local_secrets.json"]
    end

    subgraph WebAPI["FastAPI 应用工厂层 (web/api.py)"]
        AUTH_MW["_current_user / _require_user (Cookie / Bearer Token)"]
        STATELESS_EP["无状态评估接口 (/api/assess, /api/meta, /api/parse-yaml, /api/export-yaml)"]
        STATEFUL_EP["有状态治理接口 (/api/auth/*, /api/assessments*, /api/remediations/*, /api/dashboard)"]
    end

    subgraph Core["纯确定性核心层 (Stateless Core)"]
        MODELS["models/: Pydantic v2 Strict契约 + JSON Schema Draft 2020-12"]
        RULES["rules_loader.py: YAML规则包加载 + 跨文件引用完整性校验"]
        PIPE["engines/pipeline.py: assess_dataflow() 编排器"]
        ENG["dfd_parser -> threshold_engine -> linddun_scorer -> gate"]
        REND["reporter.py: Jinja2 中文审计报告 / PR Summary / JSON"]
    end

    subgraph SecurityStorage["安全与持久化平面 (Security & Persistence Plane)"]
        AUTH_MOD["security/auth.py: scrypt口令 + HMAC会话Token + SHA-256审计链"]
        CRYPTO_MOD["security/crypto.py: Fernet字段级加密 + Canonical SHA-256摘要"]
        REPO["storage/sqlite_repo.py: SqliteRepository (users, assessments, remediations, audit_logs)"]
        DB[("SQLite DB (data/dpia.db)")]
    end

    CLI --> CONF
    CLI --> MODELS
    CLI --> RULES
    CLI --> PIPE
    CLI --> REND

    SPA --> STATELESS_EP
    SPA --> AUTH_MW --> STATEFUL_EP

    PATHS --> CONF
    CONF --> WebAPI
    STATELESS_EP --> MODELS
    STATELESS_EP --> PIPE
    STATELESS_EP --> REND

    STATEFUL_EP --> PIPE
    STATEFUL_EP --> REND
    STATEFUL_EP --> AUTH_MOD
    STATEFUL_EP --> CRYPTO_MOD
    STATEFUL_EP --> REPO

    PIPE --> ENG
    RULES --> PIPE
    REPO --> CRYPTO_MOD
    REPO --> AUTH_MOD
    REPO --> DB
```

---

## 2. 模块职责与代码边界

整个 Python 包位于 `src/dpia_as_code/`，模块间遵循单向依赖约束，避免循环引用：

| 模块 / 包 | 核心职责 | 关键导出符号 | 设计要点 |
| :--- | :--- | :--- | :--- |
| `paths.py` | 统一文件系统资源定位 | `get_repo_root()`, `get_rules_dir()`, `get_examples_dir()`, `get_data_dir()`, `get_web_static_dir()` | 同时兼容源码运行、`DPIA_*` 环境变量覆盖与 `sys._MEIPASS` 打包路径 |
| `config.py` | 集中式运行配置与本地密钥引导 | `AppConfig`, `load_config()`, `_load_or_create_local_secrets()` | 只读不可变模型（`frozen=True`）；端口、DB 路径、TTL、密钥统一收敛 |
| `models/` | 领域输入输出强契约 | `DataFlowModel`, `AssessmentReport`, `DiffReport`, `DriftReport`, `HumanReviewSheet`, `RiskWaiver` | 全面启用 `extra="forbid"`；跨节点 ID 引用与循环边在声明期 fail-fast |
| `loader.py` / `schema_export.py` | YAML 解析与 Schema 导出 | `load_dataflow()`, `parse_dataflow_yaml()`, `export_json_schema()` | 从 Pydantic 模型单向派生 Draft 2020-12 JSON Schema，杜绝 Schema 漂移 |
| `rules_loader.py` | Policy-as-Code 规则包加载与核验 | `RulePackBundle`, `load_rule_bundle()` | 加载核心 4 份规则、行业包（`cn_financial_nfra.yaml`）与漂移词典（`drift_signatures.yaml`） |
| `engines/` | 多阶段分析、Diff 与漂移引擎 | `assess_dataflow()`, `diff_dataflows()`, `detect_drift()`, `evaluate_red_lines()`, `evaluate_thresholds()`, `map_threats_and_score()`, `evaluate_gate()` | 无副作用纯函数设计，规则参数与业务逻辑分离 |
| `reporter.py` | 审计报告、Diff/Drift 与整改构建 | `render_markdown_report()`, `render_pr_comment()`, `render_diff_*()`, `render_drift_*()` | 自动融合引擎输出与人工 `HumanReviewSheet`，编译无占位符交付文本 |
| `security/` | 应用层加密与认证鉴权原语 | `FieldCipher`, `sha256_json()`, `hash_password()`, `verify_password()`, `issue_token()`, `verify_token()`, `compute_audit_hash()` | “本地轻量加密存证（Fernet）”与“认证/篡改可检测（scrypt + HMAC + SHA-256 链）”职责正交 |
| `storage/` | SQLite 关系 + 密文混合仓储 | `SqliteRepository`, `DashboardSummary`, `AuditChainResult` | 短生命周期连接上下文、外键级联、索引查询字段明文化与大载荷密文隔离 |
| `web/api.py` | FastAPI 应用工厂与 REST 接口 | `create_app()`, `app` | 依赖注入 `AppConfig` 便于测试隔离；无状态试算与有状态存档分离 |
| `web/static/` | 零构建单页交互式前端 | `index.html`, `app.js` | Tailwind + Alpine.js + Mermaid + Marked；无 Webpack/Vite 构建链 |
| `cli.py` | 命令行与 CI/CD 入口 | `dpia validate`, `dpia assess`, `dpia diff`, `dpia drift`, `dpia serve`, `dpia create-user` | 明确退出码契约（`0=PASS/WARN`, `1=BLOCK/Regression/Drift`, `2=校验/环境错误`） |

---

## 3. 配置中心与路径解析机制（`paths.py` & `config.py`）

### 3.1 多环境路径解析优先级

在迁移至可配置架构前，规则路径与静态资源直接通过硬编码相对路径或 `Path(__file__).parents[N]` 推算。重构后统一由 [paths.py](file:///d:/claude_workplace/DPIA-as-Code/src/dpia_as_code/paths.py) 接管，按以下优先级解析：

1. **显式函数入参覆盖**（如 CLI `--rules-dir` 或单元测试注入临时目录）
2. **环境变量覆盖**（`DPIA_RULES_DIR`、`DPIA_EXAMPLES_DIR`、`DPIA_DATA_DIR`）
3. **打包态兜底**（若检测到 `sys._MEIPASS` 则作为根目录）
4. **源码态自动探测**（沿包父目录向上定位包含 `rules/` 或 `pyproject.toml` 的仓库根目录）

### 3.2 运行时环境变量矩阵

所有环境变量由 [config.py](file:///d:/claude_workplace/DPIA-as-Code/src/dpia_as_code/config.py) 中的 `load_config()` 统一读取并实例化为不可变的 Pydantic 对象 `AppConfig`：

| 环境变量 | 默认值 | 说明 | 作用域 |
| :--- | :--- | :--- | :--- |
| `DPIA_HOST` | `127.0.0.1` | FastAPI / Uvicorn 监听地址（CLI `--host` 优先级高于此项） | Web 服务 |
| `DPIA_PORT` | `8000` | FastAPI / Uvicorn 监听端口（校验 `1..65535`，CLI `--port` 优先） | Web 服务 |
| `DPIA_RULES_DIR` | `<repo_root>/rules` | Policy-as-Code YAML 规则包目录 | 核心引擎 / Web |
| `DPIA_EXAMPLES_DIR` | `<repo_root>/examples` | 内置示例架构声明目录 | Web 工作台 |
| `DPIA_DATA_DIR` | `<repo_root>/data` | 本地持久化数据目录（Git 忽略） | 安全 / 存储 |
| `DPIA_DB_PATH` | `<DPIA_DATA_DIR>/dpia.db` | SQLite 数据库文件路径 | 存储层 |
| `DPIA_ENCRYPTION_KEY` | 自动生成并持久化于 `<db_parent>/.local_secrets.json` | URL-safe base64 编码的 32 字节 Fernet 对称密钥 | 存储字段加密 |
| `DPIA_AUTH_SECRET` | 自动生成并持久化于 `<db_parent>/.local_secrets.json` | 用于 HMAC-SHA256 会话签名的密钥 | 身份认证 |
| `DPIA_TOKEN_TTL_HOURS` | `24` | 会话 Token 与 Cookie 有效期（小时，最小 `1`） | 身份认证 |

### 3.3 本地开箱即用与密钥稳定性设计

若开发者直接执行 `dpia serve` 而未预先注入 `DPIA_ENCRYPTION_KEY` 与 `DPIA_AUTH_SECRET`，`load_config()` 不会每次重启生成一次性随机密钥（否则上次重启前存入 SQLite 的密文将无法解密），而是调用 `_load_or_create_local_secrets()`：
- 仅在首次启动且密钥缺失时生成强随机密钥；
- 写入 `data/.local_secrets.json`（已被 [`.gitignore`](file:///d:/claude_workplace/DPIA-as-Code/.gitignore) 忽略）；
- 在生产/容器化部署中，只需通过 Env / Secret Manager 显式注入上述两个环境变量，即可完全绕过 `.local_secrets.json` 文件引导。

---

## 4. 核心评估流水线架构（Stateless Core Pipeline）

核心评估入口为 [pipeline.py](file:///d:/claude_workplace/DPIA-as-Code/src/dpia_as_code/engines/pipeline.py) 中的 `assess_dataflow(model, rule_bundle=None, as_of=None)`，执行顺序如下：

```mermaid
flowchart LR
    IN["YAML / Dict"] --> VAL["DataFlowModel (Pydantic v2 + Topology Checks)"]
    VAL --> DFD["dfd_parser: Mermaid DFD + RoPA"]
    VAL --> RL["threshold_engine: Red Lines (RL-01..05)"]
    VAL --> TH["threshold_engine: Multi-Jurisdiction + Sector Auto-Activation + Conflicts"]
    VAL --> LIND["linddun_scorer: DFD x LINDDUN + Pruning + Maturity Discounting"]
    RL --> GATE["gate: Priority Gate Evaluation (pass / warn / block)"]
    TH --> GATE
    LIND --> GATE
    DFD --> OUT["AssessmentReport"]
    GATE --> OUT
```

关键工程设计点：
1. **契约层快速失败（Fail-Fast Contract）**：`StrictBaseModel` 禁用未知字段（`extra="forbid"`），在模型验证器中直接校验节点 ID 唯一性、跨元素引用存在性、非自环边、`verified` 控制必填 `evidence`、`RiskWaiver` 最长天数与红线排除约束。
2. **规则与计算逻辑解耦**：所有法条引用、评估门槛、4×4 风险阈值、控制折减系数（`planned=0` / `implemented` 上限约束 / `verified` 全量折减）均声明在 `rules/*.yaml`；`RulePackBundle._validate_cross_references()` 在启动加载期确保规则文件间引用零断链。
3. **时间参数化设计（`as_of`）**：门禁判定与看板豁免预警均支持显式传入基准日期 `as_of: date | None`，避免系统时钟硬编码，确保 CI 测试与历史时点审计可精确复现。
4. **插件式行业扩展机制**：`evaluate_thresholds()` 根据 `metadata.industry_sector` 与 `home_region` 自动激活可插拔规则包（当前为 `cn_financial_nfra.yaml`），未修改通用核心模型结构即可叠加金融行业门槛与警示逻辑。

---

## 5. 双加密与篡改可检测审计安全架构（`security/`）

围绕 **PC-ENC-02（静态存储加密）** 与 **PC-ACC-01/02（访问认证与审计日志完整性）**，系统在 `src/dpia_as_code/security/` 中引入两类正交密码学模块：

### 5.1 应用层静态加密与溯源摘要（`security/crypto.py`）

* **对称认证加密（本地工作台演示/轻量级实现）**：`FieldCipher` 封装 `cryptography.fernet.Fernet`（底层为 **AES-128-CBC + PKCS7 填充 + HMAC-SHA256 认证标签 + 64-bit 时间戳 + 128-bit 随机 IV**）。
  * **为什么选择应用层字段加密而非仅依赖磁盘加密**：磁盘级加密只能防物理介质丢失，一旦数据库文件 `dpia.db` 被拷贝或 SQLite 只读访问被获取，明文业务架构声明、人员填报意见和风险弱点报告仍会裸奔。应用层加密确保只有持有 `DPIA_ENCRYPTION_KEY` 的应用进程能解开敏感载荷；若密文在 DB 中被任意字节改写或使用错误密钥读取，Fernet HMAC 校验会立即失败并抛出 `CipherError`。
  * **密码算法与生产替代边界（合规自省声明）**：`rules/red_lines.yaml` 与控制库 `PC-ENC-02` 对金融/CIIO 生产库建议采用 **AES-256 或国密 SM4**；当前工作台采用 Fernet（AES-128-CBC）是出于 Python 单机零原生编译依赖的工程折衷（**适用于本地演示与轻量团队使用**）。面向金融、CIIO 或等保三级以上生产部署时，应将 `FieldCipher` 替换为 **国密 SM4 / AES-256-GCM 配合硬件 HSM / 企业 KMS**。
* **确定性完整性摘要（Provenance Digest）**：
  * `sha256_json()` 对输入对象执行键名排序与无空格序列化（`sort_keys=True, separators=(",", ":")`）后计算 SHA-256。
  * 每次评估存档都会同步计算并落库 `spec_sha256`（架构声明指纹）与 `rules_sha256`（当前规则包指纹），支持审计阶段验证“当时的评估报告确实基于特定版本的架构与规则”。

### 5.2 身份认证、无状态会话与防篡改哈希链（`security/auth.py`）

* **口令抗暴力破解存储**：使用 Python 标准库 `hashlib.scrypt`（参数 `N=16384`, `r=8`, `p=1`, `dklen=32`），为每个用户生成独立 16 字节加密学安全随机盐，按 `scrypt$<salt_hex>$<dk_hex>` 格式存储；校验时使用 `hmac.compare_digest` 防止时序侧信道攻击。
* **无状态签名会话令牌（Stateless Signed Token）**：
  * 登录校验通过后，服务端调用 `issue_token()` 生成紧凑令牌 `<payload_b64>.<sig_b64>`：
    * Payload 包含 `username`、`role`、`display_name` 与过期时间戳 `exp`（Base64URL 无填充编码）。
    * 签名段使用 `HMAC-SHA256(DPIA_AUTH_SECRET, payload_b64)`。
  * 服务端不维护服务器内存 Session 表（保持 Web 进程无状态可横向拓展），通过 `HttpOnly; SameSite=Strict` Cookie（`dpia_session`）下发给浏览器，同时兼容 `Authorization: Bearer <token>` 供自动化客户端调用。
* **篡改可检测审计日志哈希链（Tamper-Evident Audit Chain）**：
  * 每条审计记录写入时，在同一个数据库事务内读取上一条记录的 `entry_hash`（首条记录锚定至创世哈希 `GENESIS_AUDIT_HASH = "0" * 64`）。
  * 通过 `compute_audit_hash()` 对 `(prev_hash, actor, action, target_id, details_json, created_at)` 进行规范 JSON 序列化并计算 SHA-256，产出当前行 `entry_hash`。
  * 任何在数据库层面对历史审计记录的静默 `UPDATE`、`DELETE` 或中间插入都会破坏后续链环；`verify_audit_chain()` 从首行顺序重算全表，精确定位破坏点 `broken_at_id` 并在治理看板实时公示结果。
  * **安全边界说明**：本地无外部锚定（WORM/独立日志服务器）的 SHA-256 链属于**“篡改可检测（Tamper-Evident）”**而非物理意义上的“绝对防篡改（Tamper-Proof）”——同时持有数据库写权限的攻击者理论上可从篡改行起向后重算整条链。生产合规归档须同步将周期根哈希（Checkpoint）外发至只读 WORM 存储或独立 SIEM。

---

## 6. SQLite 持久化层与仓储设计（`storage/sqlite_repo.py`）

### 6.1 “关系索引 + 加密载荷”混合表结构（Relational Metadata + Encrypted Payload）

为同时兼顾 **SQL 快速筛选聚合** 与 **静态内容保密性**，`assessments` 表拆分了检索列与加密载荷列：

```mermaid
erDiagram
    users ||--o{ assessments : "submitted_by (username)"
    assessments ||--o{ remediations : "has (CASCADE DELETE)"
    assessments ||--o{ audit_logs : "records target_id"

    users {
        INTEGER id PK
        TEXT username UK
        TEXT display_name
        TEXT role
        TEXT password_hash "scrypt$salt$dk"
        TEXT created_at
    }

    assessments {
        TEXT id PK "ASSESS-YYYYMMDDHHMMSS-HEX"
        TEXT assessment_code
        TEXT system_id "Indexed with created_at DESC"
        TEXT system_name
        TEXT industry_sector
        TEXT gate_status "pass | warn | block"
        TEXT inherent_level
        INTEGER inherent_score
        TEXT residual_level
        INTEGER residual_score
        INTEGER total_findings
        INTEGER dpia_required
        INTEGER fria_required
        INTEGER important_data_required
        INTEGER financial_required
        TEXT spec_sha256 "Canonical SHA-256"
        TEXT rules_sha256 "RuleBundle SHA-256"
        TEXT waivers_summary_json "Summary for expiry alerts"
        TEXT encrypted_spec "Fernet ciphertext"
        TEXT encrypted_review "Fernet ciphertext"
        TEXT encrypted_report "Fernet ciphertext"
        TEXT encrypted_markdown "Fernet ciphertext"
        TEXT submitted_by
        TEXT created_at
    }

    remediations {
        INTEGER id PK
        TEXT assessment_id FK
        TEXT system_id
        TEXT system_name
        TEXT rem_id
        TEXT finding_id
        TEXT control_id
        TEXT action
        TEXT owner
        TEXT due_date "Indexed with status"
        TEXT evidence
        TEXT status "Open | In Progress | Closed"
        TEXT updated_by
        TEXT updated_at
    }

    audit_logs {
        INTEGER id PK
        TEXT actor
        TEXT action "CREATE_USER | SUBMIT_ASSESSMENT | UPDATE_REMEDIATION"
        TEXT target_id
        TEXT details_json
        TEXT prev_hash "Linked to prior entry_hash"
        TEXT entry_hash "SHA-256 digest"
        TEXT created_at
    }
```

### 6.2 事务与并发安全设计

* **短生命周期连接上下文**：`_connect()` 每次操作打开独立连接（`timeout=10.0`），显式执行 `PRAGMA foreign_keys = ON`，成功提交、异常回滚并立即在 `finally` 中 `close()`。该模式天然兼容 FastAPI 异步/线程池工作线程，避免跨线程复用同一 `sqlite3.Connection` 对象或长期持有连接导致 Windows 文件句柄锁定。
* **同事务原子落库**：`save_assessment()` 与 `update_remediation_status()` 均在**单个 SQLite 事务块**内同时完成业务记录写入与 `_append_audit_in_tx()` 哈希链审计追加，确保业务状态与审计轨迹严格一致，不会出现“业务成功但审计漏记”。
* **零硬编码口令初始化（Zero Hardcoded Credentials & 防抢注护栏）**：`SqliteRepository` 建表时不预置任何硬编码弱口令账号。首次启动当 `users` 表为空时，`dpia serve` 禁止绑定非回环地址（如 `0.0.0.0`），且 Web 首次初始化端点（`POST /api/auth/setup`）硬性限制仅接受直接来自 `127.0.0.1 / ::1` 回环地址的请求（一旦存在用户即永久返回 `403` 锁定），亦可由运维通过 `dpia create-user` 建号；强制校验口令复杂度（≥ 10 位、至少两类字符、拦截常见弱口令模式），以 `scrypt` 加盐散列落盘，并在登录接口启用连续 5 次失败的滑动窗口防爆破限流（HTTP `429`）。

---

## 7. Web 后端与零构建前端交互链路（`web/`）

### 7.1 请求鉴权与状态流转

```mermaid
sequenceDiagram
    actor User as 业务/研发/DPO 用户
    participant UI as SPA (index.html + app.js)
    participant API as FastAPI (web/api.py)
    participant Core as assess_dataflow + FieldCipher
    participant Repo as SqliteRepository

    User->>UI: 填报架构向导并实时调整控制措施
    UI->>API: POST /api/assess (无需登录，无状态试算)
    API->>Core: Pydantic校验 + 引擎评估 + Markdown渲染
    API-->>UI: 返回 Gate / DFD / Findings / 默认整改清单

    User->>UI: 点击「保存评估存档」或进入「治理总览看板」
    UI->>API: POST /api/assessments 或 GET /api/dashboard
    alt 未携带有效 dpia_session Cookie
        API-->>UI: HTTP 401 Unauthorized
        UI->>UI: 记录 _pendingAction 并弹出登录框
        User->>UI: 输入账号口令并提交
        UI->>API: POST /api/auth/login
        API->>Repo: verify_password(scrypt)
        API-->>UI: Set-Cookie: dpia_session (HttpOnly, SameSite=Strict)
        UI->>UI: 自动重放 _pendingAction
    end

    UI->>API: POST /api/assessments (携带 Cookie)
    API->>Core: 重算评估与规则指纹 rules_sha256 + 加密载荷
    API->>Repo: 单事务落库 assessments + remediations + audit_logs
    API-->>UI: 201 Created (assessment record_id)
```

### 7.2 API 端点契约汇总

| 分组 | 方法与路径 | 鉴权要求 | 核心作用 |
| :--- | :--- | :---: | :--- |
| **静态入口** | `GET /`、`GET /static/{filename}` | 公开 | 托管 SPA HTML/JS（含路径穿越防护） |
| **元数据与示例** | `GET /api/meta`、`GET /api/examples/{id}` | 公开 | 返回中文枚举标签、25 项控制、5 项红线及内置示例 |
| **无状态试算** | `POST /api/parse-yaml`、`POST /api/assess`、`POST /api/export-yaml` | 公开 | YAML 导入校验、实时评估与 What-if 模拟、YAML 导出 |
| **身份认证** | `POST /api/auth/setup`、`POST /api/auth/login`、`POST /api/auth/logout`、`GET /api/auth/me` | 公开（`setup` 仅限本机回环且首用户前可用） | 首次初始化 DPO、校验 `scrypt` 凭证（含 5 次失败限流）并签发/清除 `HttpOnly; SameSite=Strict` Cookie |
| **加密存档** | `POST /api/assessments`、`GET /api/assessments`、`GET /api/assessments/{id}` | 需登录 | 加密保存快照并抽取整改项；列表检索摘要；解密回溯完整评估与审查表 |
| **整改追踪** | `PATCH /api/remediations/{remediation_id}` | 需登录 | 更新整改状态（`Open` / `In Progress` / `Closed`）及证据并写入审计链 |
| **治理看板** | `GET /api/dashboard` | 需登录 | 聚合归档统计、门禁分布、15 天内豁免到期预警、待整改台账与全量审计链验真结果 |

### 7.3 零构建前端状态设计（Zero-Build SPA）

* **零前端构建工具链**：前端基于 Alpine.js 响应式状态组件 `workbench()` + Tailwind CSS + Mermaid.js + Marked.js，直接由 FastAPI 原生托管，内网离线或普通 Python 环境无需安装 Node.js / npm。
* **可切换双工作视图**：通过 `viewMode` 在 `workbench`（左 5 步建模向导 + 右实时报告/DFD/DPIA 评估表）与 `dashboard`（全系统指标卡、豁免预警、已归档回溯列表、跨系统整改表、审计日志链状态）间无缝切换；支持从历史加密档案一键解密还原完整表单与人工审核单到工作台继续演进。

---

## 8. 测试策略与验证体系（`tests/`）

项目使用 Python 标准库 `unittest` 与 `pytest` 双兼容体系（共 54 项自动化测试），分层覆盖全栈：

| 测试模块 | 覆盖层 | 验证重点 |
| :--- | :--- | :--- |
| `test_models.py` | 契约层 | `extra="forbid"`、拓扑警告、Waiver 最长天数与红线禁止规则、JSON Schema 与示例一致性 |
| `test_rules.py` | 规则桥梁层 | `load_rule_bundle()` 结构校验及规则包跨引用完整性 |
| `test_engines.py` | 核心引擎层 | 四行业端到端场景（PASS / BLOCK / 银行 WARN / 保险 WARN）、跨法域冲突、Waiver 到期失效与成熟度防洗绿 |
| `test_cli.py` | CLI 交付层 | `validate` / `assess` 输出格式与退出码（`0`/`1`） |
| `test_config.py` | 配置与路径层 | 环境变量覆盖、端口范围校验、`.local_secrets.json` 跨重启一致性 |
| `test_security.py` | 安全原语层 | `FieldCipher` 加解密与错误密钥/密文篡改拦截、Canonical `sha256_json`、`scrypt` 验证、HMAC Token 篡改与过期、审计链篡改检测 |
| `test_storage.py` | SQLite 仓储层 | 演示用户散列存储、加密字段无明文落盘校验、回溯解密还原、跨表整改统计、模拟直接篡改 SQL 后 `verify_audit_chain()` 精确报警 |
| `test_web.py` | FastAPI 接口层 | 无状态 API、422 校验错误格式、未登录 `401` 拦截、登录后存档→看板聚合→整改更新全链路闭环 |

---

## 9. 工程权衡与生产级演进路径

当前架构以**最小基础设施依赖、单节点快速落地与内网易部署**为首要工程目标，未来向高并发多租户企业环境演进时，关键替换边界已经清晰隔离：

1. **存储后端替换（SQLite -> PostgreSQL）**：所有数据库访问均收敛在 `SqliteRepository` 对外方法与 Pydantic DTO（`AssessmentSummary`、`AssessmentDetail`、`RemediationRecord`、`DashboardSummary`）后，未向 API 层泄漏 SQL 语句；接入多副本部署时，只需实现同等签名的 `PostgresRepository` 并以连接池替代短连接即可。
2. **密钥托管与轮换（Local Secrets / Env -> KMS）**：当前静态加密依赖单一配置密钥 `DPIA_ENCRYPTION_KEY`。后续升级为生产多租户架构时，应在数据库密文列增加 `key_id / key_version` 标识，采用 **信封加密（Envelope Encryption：DEK 加密业务载荷，企业 KMS 主密钥 KEK 包装 DEK）**，支持平滑密钥轮换。
3. **身份认证与细粒度授权（Built-in Accounts -> Enterprise SSO / RBAC）**：当前接口层区分“匿名试算（`/api/assess`）”与“已登录治理操作（`_require_user`）”，`TokenPayload` 已携带 `role` 字段（`reporter` / `dpo`）；后续可直接在 `web/api.py` 挂载 OIDC/SAML SSO 中间件，并对 DPO 签批、高风险豁免审批与整改关闭施加基于 `role` 的写权限守卫。
4. **并发架构声明反漂移（Manual YAML -> IaC / OpenAPI Collector）**：通过接入 CI/CD 代码扫描器提取真实 API Schema 与云资源拓扑，对比 `dataflow.yaml` 中登记的字段与流向，可进一步从工程侧消除源头人工申报遗漏。
