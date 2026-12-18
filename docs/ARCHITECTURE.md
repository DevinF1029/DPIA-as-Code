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
| `security/` | 应用层认证加密与三道防线 RBAC | `AES256GCMProvider`, `FieldCipher`, `build_field_aad()`, `Role`, `Permission`, `validate_remediation_transition()`, `issue_token()`, `compute_audit_hash()` | **HKDF-SHA256 + AES-256-GCM + 上下文 AAD**（兼容旧 `v1` Fernet 轮换）、`scrypt` + `token_version` 即时吊销、3LoD 职责分离 |
| `storage/` | SQLite 关系 + 密文混合仓储 | `SqliteRepository`, `DashboardSummary`, `KeyRotationResult`, `AuditChainResult` | 短生命周期连接、AAD 绑定的字段密文（含 `rotate_encryption_keys()`）、`AUTHZ_DENIED` 审计与 BOLA 作用域隔离 |
| `web/api.py` | FastAPI 应用工厂与 REST 接口 | `create_app()`, `app` | 依赖注入 `AppConfig`；角色权限守卫、整改闭环 SoD、DPO 账号管理（`/api/admin/users`）与改密吊销 |
| `web/static/` | 零构建单页交互式前端 | `index.html`, `app.js` | Tailwind + Alpine.js + Mermaid + Marked；角色感知 UI（3LoD 只读态 / SoD 提示 / DPO 账号面板与改密弹窗） |
| `cli.py` | 命令行与 CI/CD 入口 | `dpia validate`, `dpia assess`, `dpia diff`, `dpia drift`, `dpia serve`, `dpia create-user`, `dpia rotate-keys` | 明确退出码契约（`0=PASS/WARN`, `1=BLOCK/Regression/Drift`, `2=校验/环境错误`） |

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
| `DPIA_ENCRYPTION_KEY` | 自动生成并持久化于 `<db_parent>/.local_secrets.json` | 主加密密钥（32 字节 URL-safe Base64 或 64 位 Hex），经 HKDF-SHA256 派生 AES-256-GCM 数据密钥 | 存储字段加密 |
| `DPIA_PREVIOUS_ENCRYPTION_KEYS` | 空（可选，逗号分隔） | 已退役旧密钥列表，支持无缝读取历史 `v1` Fernet 与旧 `kid` 密文并执行 `dpia rotate-keys` 平滑重加密 | 密钥轮换与兼容 |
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

## 5. 现代认证加密（AEAD+AAD）、RBAC 与篡改可检测审计安全架构（`security/`）

围绕 **PC-ENC-02（静态存储加密）** 与 **PC-ACC-01/02（最小权限、职责分离与审计日志完整性）**，系统在 `src/dpia_as_code/security/` 中设计了三个正交密码学与访问控制模块（`crypto.py`、`auth.py`、`rbac.py`），并建立明确的威胁假设矩阵：

| 威胁对手模型 | 假设能力边界 | 防御原语与工程落地 | 对抗性测试验证 |
| :--- | :--- | :--- | :--- |
| **A1：SQLite 静态副本窃取/只读泄漏者** | 读取 `dpia.db` 全表，但不持有 `DPIA_ENCRYPTION_KEY` | **HKDF-SHA256 + AES-256-GCM** 应用层密文隔离敏感载荷 | `test_storage.py` |
| **A2：数据库行/列/上下文篡改者** | 直接修改 SQLite 明文索引列或在行/列间挪移合法密文（Cut-and-Paste） | **上下文绑定 AAD**（`table \| record_id \| column \| system_id`），任何篡改触发 GCM 标签校验失败 `CipherError` | `ATK-01` / `ATK-02` / `ATK-03` |
| **A3：内部越权访问与自审自批者** | 业务方试图窥探他人档案（OWASP API1 BOLA）或绕过 DPO 直接闭环整改（SoD 违背）；审计员试图写入 | **IIA 三道防线 RBAC**（`reporter`/`dpo`/`auditor`）+ 属主范围校验 + `AUTHZ_DENIED` 审计 | `ATK-04` / `ATK-05` |
| **A4：已离职/改密凭据复用者** | 持有未过期的旧版 HMAC 会话令牌继续请求敏感接口 | **服务端 `token_version` 与 `is_active` 实时校验**，改密或停用立即吊销历史令牌 | `ATK-06` |

### 5.1 应用层 HKDF + AES-256-GCM + 上下文 AAD 与平滑密钥轮换（`security/crypto.py`）

* **AEAD 算法与密钥派生协议**：`AES256GCMProvider`（实现 `AEADProvider` 协议）基于 RFC 5869 **HKDF-SHA256**（`info=b"dpia-as-code-field-aead-v2"`）从 256-bit 主密钥派生独立 AES-256-GCM 数据加密密钥（DEK），每次加密使用 96-bit CSPRNG 随机 Nonce，并附带 8 位 HEX Key Identifier（`kid = SHA-256(key_material)[:8]`）。
* **密文自描述封套格式**：
  ```text
  v2$<kid>$<nonce_b64u>$<ciphertext_and_128bit_gcm_tag_b64u>
  ```
* **上下文绑定附加认证数据（AAD）防移花接木**：`SqliteRepository` 在写入与解密 `assessments` 表的 `encrypted_spec`、`encrypted_review`、`encrypted_report`、`encrypted_markdown` 时，均通过 `build_field_aad("assessments", record_id, column, system_id)` 构造不可伪造的规范上下文向量作为 GCM 的 AAD。即使攻击者在具备 SQLite 写权限时将行 B 的合法密文粘贴到行 A（`ATK-01`）、同一行内把报告密文换入 spec 列（`ATK-02`）或改写明文 `system_id`（`ATK-03`），AES-256-GCM 标签验证均会立即抛出 `CipherError`。
* **平滑密钥轮换与向后兼容**：`FieldCipher(encryption_key, previous_keys=...)` 支持读取历史 `v1` Fernet 密文及由退役 `kid` 加密的 `v2` 密文；运维可通过 `dpia rotate-keys [--dry-run]`（或 `repo.rotate_encryption_keys()`）在线扫描并将旧密文全部重加密升级为最新活跃 `kid` 与 AAD 封套，且写入 `ROTATE_ENCRYPTION_KEYS` 审计事件。
* **微基准测试实测对比（`scripts/benchmark_crypto.py`，Python 3.13）**：

| 载荷规模 | `v1` Fernet 加密/解密中位耗时 (μs) | `v2` AES-256-GCM+AAD 加密 (中位 / P95 μs) | `v2` AES-256-GCM+AAD 解密 (中位 / P95 μs) | 密文长度对比 (`v1` vs `v2` 字节) |
| ---: | ---: | ---: | ---: | ---: |
| **1 KB** | 7.7 / 5.9 | 11.2 / 21.2 | 14.6 / 28.5 | 1,464 vs **1,416** |
| **10 KB** | 36.6 / 36.1 | 53.6 / 79.3 | 71.6 / 125.5 | 13,752 vs **13,704** |
| **100 KB** | 322.1 / 336.3 | 478.7 / 685.7 | 662.4 / 1163.3 | 136,632 vs **136,584** |

> 即使对于 100 KB 的大载荷文档，升级为 **AES-256-GCM + HKDF-SHA256 + AAD** 后单次加解密仍保持 **亚毫秒级（< 0.7 ms）** 吞吐且密文体积更小；生产金融/CIIO 等保三级环境可实现 `AEADProvider` 协议直接对接国密 **SM4-GCM / 企业 KMS + HSM**（支持密钥硬件托管与外部根信任）。

* **确定性完整性摘要（Provenance Digest）**：
  * `sha256_json()` 对输入对象执行键名排序与无空格序列化（`sort_keys=True, separators=(",", ":")`）后计算 SHA-256。
  * 每次评估存档都会同步计算并落库 `spec_sha256`（架构声明指纹）与 `rules_sha256`（当前规则包指纹），支持审计阶段验证“当时的评估报告确实基于特定版本的架构与规则”。

### 5.2 三道防线 RBAC、职责分离（SoD）与即时会话吊销（`rbac.py` & `auth.py`）

* **IIA 三道防线（Three Lines of Defense）最小权限矩阵（`security/rbac.py`）**：
  * `reporter`（**第一道防线 · 业务/研发填报人**）：可新建评估，仅可读取**本人提交**的评估档案与整改进度（严防 OWASP API1 BOLA 越权窥探），可将整改推进至 `In Progress`，但**禁止关闭（`Closed`）整改项**、禁止查看组织级审计日志及管理用户。
  * `dpo`（**第二道防线 · DPO / 数据保护官**）：可查看组织级全量档案与审计日志、执行账号生命周期管理（`/api/admin/users`）；在整改流转至 `Closed` 时强制执行 **证据门槛校验**（非空 `evidence` 否则返回 `422`）。
  * `auditor`（**第三道防线 · 内外审只读审计员**）：可全局只读核验全部评估档案、整改台账与审计日志哈希链，但对任何写接口（提交评估、推进/关闭整改、管理用户）均返回 `403`。
  * 所有权限拒绝（`403`）均实时向审计表追加 `AUTHZ_DENIED` 记录，留下完整越权尝试取证链路。
* **口令抗暴力破解存储与版本化令牌即时吊销**：使用 `hashlib.scrypt`（`N=16384`, `r=8`, `p=1`, `dklen=32`）配合 16 字节随机盐存储；签名会话 `TokenPayload` 携带 `ver`（`token_version`），每次请求在 `_current_user()` 核对数据库实时 `is_active` 与 `token_version == payload.ver`，实现改密与停用账号后的**零延迟令牌吊销**。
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
        TEXT role "reporter | dpo | auditor"
        TEXT password_hash "scrypt$salt$dk"
        INTEGER is_active "1 | 0"
        INTEGER token_version "Revocation counter"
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
        TEXT encrypted_spec "v2$kid$nonce$ct (AES-256-GCM+AAD)"
        TEXT encrypted_review "v2$kid$nonce$ct (AES-256-GCM+AAD)"
        TEXT encrypted_report "v2$kid$nonce$ct (AES-256-GCM+AAD)"
        TEXT encrypted_markdown "v2$kid$nonce$ct (AES-256-GCM+AAD)"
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
| **身份认证与改密** | `POST /api/auth/setup`、`POST /api/auth/login`、`POST /api/auth/logout`、`GET /api/auth/me`、`POST /api/auth/change-password` | 公开 / 需登录（`setup` 仅限本机回环且首用户前可用） | 首次初始化 DPO、`scrypt` 校验与限流、返回权限清单、改密时递增 `token_version` 吊销旧会话 |
| **账号权限管理** | `GET /api/admin/users`、`POST /api/admin/users`、`PATCH /api/admin/users/{username}` | 需登录（仅限 `dpo`） | 查询三道防线账号清单、新增 `reporter`/`dpo`/`auditor`、停用/启用账号并即时吊销既有令牌 |
| **加密存档** | `POST /api/assessments`、`GET /api/assessments`、`GET /api/assessments/{id}` | 需登录（按角色+BOLA隔离） | `reporter` 仅读写本人档案；`auditor` 仅全局只读（写入 `403`）；`dpo` 全权读写 |
| **整改追踪（SoD）** | `PATCH /api/remediations/{remediation_id}` | 需登录（三道防线 SoD） | `reporter` 仅可流转至 `In Progress`；仅 `dpo` 且提供非空 `evidence` 时可关闭 `Closed`；`auditor` 拒绝修改 |
| **治理看板** | `GET /api/dashboard` | 需登录（作用域按角色裁剪） | 汇总指标、密钥算法/`kid` 徽标与审计链验真；`reporter` 不返回全局审计日志明细 |

### 7.3 零构建前端状态设计（Zero-Build SPA）

* **零前端构建工具链**：前端基于 Alpine.js 响应式状态组件 `workbench()` + Tailwind CSS + Mermaid.js + Marked.js，直接由 FastAPI 原生托管，内网离线或普通 Python 环境无需安装 Node.js / npm。
* **可切换双工作视图**：通过 `viewMode` 在 `workbench`（左 5 步建模向导 + 右实时报告/DFD/DPIA 评估表）与 `dashboard`（全系统指标卡、豁免预警、已归档回溯列表、跨系统整改表、审计日志链状态）间无缝切换；支持从历史加密档案一键解密还原完整表单与人工审核单到工作台继续演进。

---

## 8. 测试策略与验证体系（`tests/`）

项目使用 Python 标准库 `unittest` 与 `pytest` 双兼容体系（共 **76 项自动化测试**），分层覆盖全栈：

| 测试模块 | 覆盖层 | 验证重点 |
| :--- | :--- | :--- |
| `test_models.py` | 契约层 | `extra="forbid"`、拓扑警告、Waiver 最长天数与红线禁止规则、JSON Schema 与示例一致性 |
| `test_rules.py` | 规则桥梁层 | `load_rule_bundle()` 结构校验及规则包跨引用完整性 |
| `test_engines.py` | 核心引擎层 | 四行业端到端场景（PASS / BLOCK / 银行 WARN / 保险 WARN）、跨法域冲突、Waiver 到期失效与成熟度防洗绿 |
| `test_diff.py` & `test_drift.py` | Diff & 反漂移层 | 架构语义增量对比、OpenAPI / Python AST 敏感字段漂移检测 |
| `test_cli.py` | CLI 交付层 | `validate` / `assess` / `diff` / `drift` / `serve` 绑定保护 / `create-user`（含 `auditor`）/ `rotate-keys` |
| `test_config.py` | 配置与路径层 | 环境变量覆盖、端口范围校验、`.local_secrets.json` 跨重启一致性 |
| `test_security.py` | 安全原语层 | `AES256GCMProvider`、`v2` AAD 绑定、Canonical `sha256_json`、`scrypt`、HMAC 令牌 `ver` 声明与审计链 |
| `test_security_adversarial.py` | 对抗安全回归（`ATK-01`..`06b`） | 跨行剪贴、跨列互换、明文篡改、OWASP API1 BOLA、SoD 自闭环、`auditor` 只读、改密/停用吊销与 `v1`/`v2` 密钥轮换 |
| `test_storage.py` | SQLite 仓储层 | 零预置账号、加密落盘、旧表平滑 `ALTER TABLE` 迁移、审计链篡改精确报警 |
| `test_web.py` | FastAPI 接口层 | 无状态 API、422 校验错误格式、未登录 `401` 拦截、登录后存档→看板聚合→整改更新全链路闭环 |

---

## 9. 工程权衡与生产级演进路径

当前架构已完成从本地轻量原型向 **AEAD+AAD 现代密码学保护、平滑密钥轮换、三道防线 RBAC+SoD 与语义 Diff/反漂移 CI** 的跃迁；未来面向大型集团多副本、跨部门高并发企业级环境演进时，剩余替换边界已清晰隔离：

1. **存储后端替换（SQLite -> PostgreSQL）**：所有数据库访问均收敛在 `SqliteRepository` 对外方法与 Pydantic DTO（`AssessmentSummary`、`AssessmentDetail`、`RemediationRecord`、`DashboardSummary`）后，未向 API 层泄漏 SQL 语句；接入多副本部署时，只需实现同等签名的 `PostgresRepository` 并以连接池替代短连接即可。
2. **外部 KMS / 国密 HSM 硬件托管（AEADProvider 插件化）**：工作台现已内置基于 `v2$<kid>$...` 的 HKDF-SHA256 + AES-256-GCM + 上下文 AAD 与 `dpia rotate-keys` 轮换工具；接入金融/CIIO 等保三级基础设施时，只需实现 `AEADProvider` 协议对接国密 SM4-GCM/企业 KMS 并引入外部 WORM 审计锚定即可。
3. **企业身份联邦（Local RBAC -> OIDC / SAML SSO）**：三道防线 RBAC 矩阵、BOLA 作用域隔离、SoD 证据校验与 `token_version` 吊销已在应用内核全面生效；后续可直接在 `web/api.py` 挂载 OIDC/SAML SSO 中间件并将 IdP 群组映射至 `reporter` / `dpo` / `auditor` 角色。
4. **单文件离线分发**：结合 `paths.py` 已内置的 `sys._MEIPASS` 打包路径探测，通过 PyInstaller 输出免安装可执行交付件，方便离线审查环境即时运行。
