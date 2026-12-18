# DPIA-as-Code

[![DPIA Gate](https://github.com/DevinF1029/DPIA-as-Code/actions/workflows/dpia-gate.yml/badge.svg)](https://github.com/DevinF1029/DPIA-as-Code/actions/workflows/dpia-gate.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-green.svg)](LICENSE)
[![Release v0.2.0](https://img.shields.io/badge/release-v0.2.0-orange.svg)](https://github.com/DevinF1029/DPIA-as-Code/releases/tag/v0.2.0)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

[English README](README.en.md) | [技术与工程架构 (ARCHITECTURE)](docs/ARCHITECTURE.md) | [项目设计与实现论文](docs/项目设计与实现论文.md) | [更新日志 (CHANGELOG)](CHANGELOG.md)

> **Governance First, Automated by Code（治理体系为本，工程代码为用）**
>
> 基于架构声明文件（`dataflow.yaml`）的自动化 **DPIA / PIPL PIA / EU AI Act FRIA / 中国重要数据风险评估** 与 **LINDDUN 隐私威胁建模** 引擎，提供 **CI/CD 合并门禁** 与面向非技术人员的 **交互式 Web 合规评估工作台**。

![DPIA-as-Code Cover](docs/images/social_preview.jpg)

---

## 一、 核心痛点与架构理念

在企业隐私与数据安全治理实践中，法务与合规团队在文档库中维护制度，而研发团队在代码库中高频迭代接口，极易形成**“政策与架构双轨漂移（Policy-Architecture Drift）”**与**“纸面合规”**。

**DPIA-as-Code** 将架构声明 `dataflow.yaml` 确立为业务、合规与研发共享的**单一事实来源（Single Source of Truth, SSOT）**，通过四层 GRC-as-Code 架构实现“架构一改，影响评估自动重算”：

```mermaid
flowchart TB
    L1["第 1 层：治理体系与标准层 (governance/)<br/>政策总纲 / 多法域 RTM / 评估方法论 / 25 项控制库 / SOP / 审计模板"]
    L2["第 2 层：Policy-as-Code 规则桥梁层 (rules/*.yaml)<br/>法定红线 RL-01..05 / 多法域阈值 / LINDDUN 矩阵 / 控制库"]
    L3["第 3 层：架构声明契约层 (schemas/ & dataflow.yaml)<br/>Pydantic v2 强校验 + JSON Schema Draft 2020-12"]
    L4["第 4 层：执行引擎、Web 工作台与 CI/CD 门禁 (src/ & .github/workflows/)<br/>DFD/RoPA + 红线与阈值 + LINDDUN 透明折减 + 审计报告 + PR 门禁"]

    L1 --> L2 --> L4
    L3 --> L4
```

### 核心能力

* **一次建图，多法域映射（Assess Once, Comply Many）**：原生覆盖 **GDPR**（WP29 9 项标准 + Art. 30 RoPA）、**EU AI Act**（Art. 5 禁止类红线 + Art. 27(1) 限定主体/场景 FRIA）、**中国“三法两条例”**（CSL / DSL / PIPL 第 55 条 / CIIO / 《网络数据安全管理条例》第 28–33 条），内置**跨法域冲突校验**（如在中国 PIPL 下误用 GDPR `legitimate_interests` 直接阻断）。
* **法定红线零容忍 + 限时风险豁免（Risk Waiver）**：命中 `RL-01`..`RL-05` 强制 `BLOCK` 且严禁豁免；非红线高风险可走带**硬性到期日**的 `RiskWaiver`（High ≤ 90 天 / Critical ≤ 30 天），到期后自动恢复阻断。
* **防“纸面洗绿”的透明成熟度折减**：`planned` 控制折减系数为 `0`（不降分），仅 `implemented`（降 1 档）与附带审计证据的 `verified` 控制可实质降低残余风险；固有风险达到 `CRITICAL` 时强制要求 `dpo_signoff.approved: true`。
* **通用数据安全 GRC 为本 + 金融银保可插拔规则包**：内置独立行业规则包 [rules/cn_financial_nfra.yaml](rules/cn_financial_nfra.yaml)（对标《银行保险机构数据安全管理办法》金规〔2024〕24号与 JR/T 0197 `L1`–`L5` 五级分类，并参考保险业偿二代 SARMRA 外包风险管理实践），支持中国境内 `banking / insurance / fintech` 系统自动挂载、漏定级 `WARN` 提示与 `L5` 极敏数据 CCO/DPO 签批联动。
* **面向非程序员的交互式 Web 工作台、AES-256-GCM+AAD 加密归档与治理总览看板**：法务、DPO 与业务负责人可在浏览器中通过分步表单填报、切换控制成熟度做 What-if 模拟、在**动态 DPIA 评估表**中在线补全实质审查/整改排期/三方签批，导出审计报告（Markdown / PDF）、整改台账（CSV）与 `dataflow.yaml`；登录后还可将评估快照以 **HKDF-SHA256 + AES-256-GCM + 上下文 AAD**（绑定表/记录/列/`system_id`，支持 `DPIA_PREVIOUS_ENCRYPTION_KEYS` 与 `dpia rotate-keys` 轮换及 `v1` Fernet 兼容解密）加密存入本地 SQLite（`data/dpia.db`），并在 **IIA 三道防线最小权限 RBAC（`reporter` / `dpo` / `auditor`）+ 职责分离（SoD）** 护栏下于**治理总览看板**跟踪跨系统整改闭环、15 天内风险豁免到期预警及 **SHA-256 篡改可检测审计日志哈希链**（支持面向金融/CIIO 等保三级通过 `AEADProvider` 插件接口替换为 SM4/HSM/KMS 与外部 WORM 锚定）。

### 工程与技术架构概览

本项目在工程实现上采用 **“无状态核心引擎 + 有状态治理工作台”** 的模块化单体架构，详见完整技术文档 [技术与工程架构设计 (ARCHITECTURE.md)](docs/ARCHITECTURE.md)：

```mermaid
flowchart LR
    CLI["dpia CLI / CI Gate"] --> CORE["无状态核心引擎 (models -> rules_loader -> engines -> reporter)"]
    SPA["零构建 Web 前端 (Alpine.js + Mermaid)"] --> API["FastAPI 应用工厂 (web/api.py)"]
    API --> CORE
    API --> AUTH["三道防线 RBAC/SoD 与会话吊销 (rbac.py + scrypt + token_version)"]
    API --> STORE["SQLite 混合仓储 (sqlite_repo.py + AES-256-GCM + HKDF + AAD)"]
    CONF["配置与路径中心 (paths.py + config.py / DPIA_*)"] --> CLI
    CONF --> API
```

* **无状态与有状态解耦**：`assess_dataflow()` 纯内存确定性执行，CI/CD 门禁零外部依赖；只有使用登录、归档、整改追踪与治理看板时才读写本地数据库与加密原语。
* **纵深防御密码学与最小权限门禁（企业级单节点闭环）**：`security/crypto.py`（**HKDF-SHA256 + AES-256-GCM + 上下文 AAD** 静态加密、`kid` 密钥轮换与规范 SHA-256 摘要）+ `security/rbac.py`（IIA 三道防线 `reporter`/`dpo`/`auditor`、OWASP API1 BOLA 隔离与 SoD 闭环证据校验）+ `security/auth.py`（`scrypt` 口令散列、`token_version` 即时吊销、`AUTHZ_DENIED` 审计与 SHA-256 **篡改可检测**哈希链）。

### 界面预览与门禁效果

| Web 工作台总览（银行信贷 AI：`WARN` 警示放行 + 4×4 风险矩阵） | 红线阻断状态（跨境人脸识别 KYC：`BLOCK` 命中 `RL-03` / `RL-05`） |
| :---: | :---: |
| ![Web Workbench Overview](docs/images/workbench_overview.png) | ![Web Workbench BLOCK State](docs/images/workbench_block.png) |

<details>
<summary>展开查看：What-if 控制成熟度模拟与自动生成的信任边界 DFD 数据流图</summary>

![What-if Simulation & Mermaid DFD](docs/images/workbench_dfd.png)

</details>

---

## 二、 如何手动启动 Web 合规评估工作台

### 环境要求

* Python `>= 3.11`

### 方式一：标准安装并启动（推荐）

```bash
# 1. 克隆仓库并进入项目根目录
git clone https://github.com/DevinF1029/DPIA-as-Code.git
cd DPIA-as-Code

# 2. 安装项目及 Web 依赖（FastAPI + Uvicorn）
pip install -e ".[web]"

# 3. 启动本地 Web 工作台（默认监听 127.0.0.1:8000）
dpia serve --port 8000
```

### 方式二：免安装直接启动（适合快速试用或未安装 setuptools 的环境）

```bash
# 1. 安装基础与 Web 依赖
pip install pydantic PyYAML jsonschema Jinja2 click fastapi uvicorn cryptography

# 2. 直接通过 Uvicorn 启动（Windows PowerShell / macOS / Linux 通用）
python -m uvicorn --app-dir src dpia_as_code.web.api:app --host 127.0.0.1 --port 8000
```

启动成功后，在浏览器访问：**`http://127.0.0.1:8000`**。按 `Ctrl + C` 即可停止服务。

> **局域网共享安全提示**：禁止在未初始化账号前对外暴露服务（`dpia serve` 在用户表为空时会自动拒绝绑定非回环地址）。如需同网段协作，请**先在本机完成管理员初始化**（`dpia create-user` 或在本机 `127.0.0.1` 完成首次引导），再绑定 `--host 0.0.0.0` 并**置于 HTTPS/TLS 反向代理之后**。

### 登录存档与治理总览看板

* 无需登录即可在 **评估工作台** 试算风险、模拟控制变化、导入/导出 `dataflow.yaml` 及打印 PDF。
* 若需**保存加密评估存档**、更新跨系统**待闭环整改台账**或切换至 **治理总览看板**，点击右上角 **登录存档**：
  * **零默认弱口令与防抢注初始化设计**：系统不在代码或前端预置任何明文/默认口令。首次启动且数据库无用户时，`dpia serve` 仅允许绑定本机回环地址，`POST /api/auth/setup` 亦硬性校验仅接受 `127.0.0.1 / ::1` 来源请求（初始化后永久返回 `403` 锁定），防止同网段未授权抢注；
  * 也可通过命令行安全创建更多账号（口令强制校验 ≥ 10 位且包含至少两类字符，以 `scrypt` 加盐散列存储，连续失败 5 次触发 5 分钟防爆破限流）：
    ```bash
    dpia create-user --username reporter --role reporter
    dpia create-user --username auditor1 --role auditor
    ```
* 所有存档均采用 **AES-256-GCM + 上下文 AAD** 加密保存在本地 `data/dpia.db` 中（已被 `.gitignore` 忽略），首次未配置环境变量密钥时会自动生成并持久化至 `data/.local_secrets.json`。可通过 `DPIA_PREVIOUS_ENCRYPTION_KEYS` 配置退役旧密钥并运行 `dpia rotate-keys` 一键升级历史 `v1` Fernet / 旧 `kid` 密文。

### 环境变量与端口配置

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `DPIA_HOST` | `127.0.0.1` | Web 服务监听地址（CLI `--host` 优先） |
| `DPIA_PORT` | `8000` | Web 服务监听端口（CLI `--port` 优先） |
| `DPIA_DATA_DIR` | `data/` | 本地 SQLite 数据库与本地密钥文件目录 |
| `DPIA_DB_PATH` | `data/dpia.db` | SQLite 数据库文件完整路径 |
| `DPIA_RULES_DIR` | `rules/` | Policy-as-Code YAML 规则包目录 |
| `DPIA_EXAMPLES_DIR` | `examples/` | 示例架构声明文件目录 |
| `DPIA_ENCRYPTION_KEY` | 自动生成并存至 `.local_secrets.json` | 256-bit 主密钥（URL-safe Base64 或 64 位 Hex），经 HKDF-SHA256 派生 AES-256-GCM 密钥 |
| `DPIA_PREVIOUS_ENCRYPTION_KEYS` | 空 | 可选逗号分隔历史旧密钥列表，支持 `v1` Fernet 及旧 `kid` 平滑轮换解密 |
| `DPIA_AUTH_SECRET` | 自动生成并存至 `.local_secrets.json` | HMAC-SHA256 会话签名密钥 |
| `DPIA_TOKEN_TTL_HOURS` | `24` | 登录会话令牌与 Cookie 有效时长（小时） |

---

## 三、 CLI 命令行与单元测试用法

### CLI 命令（适合研发与 CI/CD 流水线）

```bash
# 校验架构声明文件合法性
dpia validate examples/facial_recognition_kyc.yaml

# 生成完整中文审计级 DPIA / PIA / FRIA 报告
dpia assess examples/banking_retail_credit_ai.yaml --format md --output report.md

# 生成 GitHub Actions PR 评论精简摘要（--no-fail 仅输出不返回非零退出码）
dpia assess examples/facial_recognition_kyc.yaml --format pr-comment --no-fail

# 输出结构化 JSON 供下游 GRC 平台消费
dpia assess examples/static_marketing_site.yaml --format json

# 语义风险 Diff（对比两版架构的红线/跨境/LINDDUN 分值增量，--fail-on-regression 在回退时返回 Exit 1）
dpia diff examples/static_marketing_site.yaml examples/facial_recognition_kyc.yaml --format md

# 代码与 OpenAPI 架构漂移检测（抓取未在 dataflow.yaml 声明的敏感字段）
dpia drift examples/static_marketing_site.yaml --scan-path examples/drift_demo --format md

# 密钥轮换（将历史 v1 Fernet 或旧 kid 密文平滑重加密升级为最新 AES-256-GCM + AAD）
dpia rotate-keys --dry-run
```

> 若未执行 `pip install -e .`，在 Windows PowerShell 中可通过 `$env:PYTHONPATH="src"; python -m dpia_as_code.cli ...`（macOS/Linux 为 `PYTHONPATH=src python -m dpia_as_code.cli ...`）直接调用。

### 运行全套单元测试与静态检查

```bash
# 安装开发依赖（pytest / ruff / httpx）
pip install -e ".[web,dev]"

# 运行全套单元测试（pytest 或 unittest 均可）
pytest -v
python -m unittest discover -s tests -v

# 代码风格与静态检查
ruff check src tests
```

### 重新导出 JSON Schema（修改 Pydantic 模型后执行）

```bash
python -m dpia_as_code.schema_export
```

### 在 GitHub 仓库中启用 PR 强制合并门禁（Branch Protection）

仓库已内置 [dpia-gate.yml](.github/workflows/dpia-gate.yml)，会在 PR 时**自动发现变更的 `*dataflow*.yaml` / `examples/*.yaml`**，联动执行 `validate + assess + dpia diff（相对 base 分支）+ dpia drift（代码/OpenAPI 漂移检测）`，并在 PR 评论区贴出聚合风险摘要。若需在合并前**硬性阻断**高风险 PR，请在仓库网页端进行一次配置：

1. 进入 `Settings -> Branches -> Add branch protection rule`（或 Rulesets），填写目标分支 `main`；
2. 勾选 **Require status checks to pass before merging**；
3. 搜索并添加以下两个必选检查：
   - `Unit Tests & Schema Integrity`
   - `DPIA / PIA / FRIA Gate & PR Comment`

---

## 四、 内置示例架构与产出报告对照（`examples/`）

| 输入架构声明（YAML） | 业务场景说明 | 预期门禁结果 | 对应生成的中文审计报告 |
| :--- | :--- | :---: | :--- |
| [static_marketing_site.yaml](examples/static_marketing_site.yaml) | 欧盟境内低风险 B2B 官网联系表单 | `PASS` (Exit `0`) | [static_marketing_site_report.md](examples/sample_reports/static_marketing_site_report.md) |
| [facial_recognition_kyc.yaml](examples/facial_recognition_kyc.yaml) | 跨境人脸识别 KYC + 自动化信用评分（缺失跨境机制与人工复核） | `BLOCK` (Exit `1`，命中 `RL-03` / `RL-05`) | [facial_recognition_kyc_report.md](examples/sample_reports/facial_recognition_kyc_report.md) |
| [banking_retail_credit_ai.yaml](examples/banking_retail_credit_ai.yaml) | 商业银行零售智能信贷审批（CIIO + 重要数据 L4 + 高风险 AI + `verified` 控制与 DPO 签批） | `WARN` (Exit `0`，触发 PIPL / DSL / FRIA / 银保新规) | [banking_retail_credit_report.md](examples/sample_reports/banking_retail_credit_report.md) |
| [insurance_health_underwriting.yaml](examples/insurance_health_underwriting.yaml) | 人寿与健康险智能核保与医院直赔（病历 L5 极敏 + 老年人/患者保护 + 医院/代理人脱敏协同 + CCO 签批） | `WARN` (Exit `0`，触发 PIPL / DSL / FRIA / 银保新规) | [insurance_health_underwriting_report.md](examples/sample_reports/insurance_health_underwriting_report.md) |

---

## 五、 项目完整文件树

```text
DPIA-as-Code/
├── .github/
│   ├── ISSUE_TEMPLATE/                     # Bug / 新法域规则 / 功能建议 Issue 模板
│   ├── pull_request_template.md            # PR 检查清单（测试 / Ruff / Schema 导出）
│   └── workflows/
│       └── dpia-gate.yml                   # GitHub Actions CI/CD 门禁、报告归档与自动 PR 评论
├── .gitignore                              # Git 忽略规则（artifacts/、缓存等）
├── CHANGELOG.md                            # 版本变更记录
├── CODE_OF_CONDUCT.md                      # 社区行为准则
├── CONTRIBUTING.md                         # 贡献指南与规则提交规范
├── LICENSE                                 # Apache License 2.0 全文
├── SECURITY.md                             # 安全漏洞与门禁绕过私密报告指南
├── pyproject.toml                          # 项目元数据、依赖与 `dpia` CLI 入口配置
├── README.md                               # 中文项目总览与使用手册
├── README.en.md                            # English README
├── docs/
│   ├── images/                             # Social Preview 封面与 Web 工作台截图
│   ├── ARCHITECTURE.md                     # 技术与工程架构设计说明书（分层/加密/存储/API）
│   └── 项目设计与实现论文.md                 # 完整的项目设计、方法论与实现说明论文（白皮书）
├── governance/                             # 第 1 层：人可读治理体系与审计模板
│   ├── README.md                           # 治理体系总览与四层架构说明
│   ├── 01_governance_policy.md             # 治理总纲、三道防线 RACI、法定红线与豁免政策
│   ├── 02_regulatory_matrix.md             # 多法域法规追溯矩阵（GDPR / EU AI Act / 三法两条例）
│   ├── 03_assessment_methodology.md        # 整合式评估方法论（LINDDUN × CNIL × GB/T 39335）
│   ├── 04_control_catalog.md               # 6 大控制域 25 项标准控制库（PC-xxx-xx）与审计证据
│   ├── 05_dpia_lifecycle_sop.md            # 全生命周期作业流程（SOP）与 3 年归档规范
│   ├── 06_financial_sector_addendum.md     # 金融行业（银行与保险）数据安全治理附则（金规24号/JR/T 0197）
│   └── templates/
│       ├── dpia_report_template.md         # 审计级综合影响评估报告模板（TPL-DPIA-001）
│       ├── risk_waiver_template.md         # 高风险限时豁免申请单模板
│       └── ropa_template.md                # 处理活动记录（RoPA）台账模板
├── rules/                                  # 第 2 层：Policy-as-Code 机器可读规则包
│   ├── red_lines.yaml                      # 法定零容忍红线规则（RL-01 .. RL-05）
│   ├── thresholds.yaml                     # 多法域强制评估触发条件与跨法域冲突规则
│   ├── linddun_matrix.yaml                 # DFD × LINDDUN 映射矩阵、打分锚点与折减参数
│   ├── control_catalog.yaml                # 25 项 PC-xxx-xx 控制结构化目录
│   ├── drift_signatures.yaml               # OpenAPI / AST 代码反漂移敏感字段特征库
│   └── cn_financial_nfra.yaml              # 可插拔金融银保规则包（NFRA 金规24号 + JR/T 0197）
├── schemas/                                # 第 3 层：架构声明契约 Schema
│   └── dataflow.schema.json                # 自动导出的 JSON Schema (Draft 2020-12)
├── examples/                               # 多行业参考 dataflow.yaml 示例、漂移样例与产出报告
│   ├── static_marketing_site.yaml          # 低风险官网表单示例（PASS）
│   ├── facial_recognition_kyc.yaml         # 跨境人脸识别 KYC 示例（BLOCK）
│   ├── banking_retail_credit_ai.yaml       # 商业银行零售智能信贷示例（WARN）
│   ├── insurance_health_underwriting.yaml  # 人寿与健康险智能核保与医院直赔示例（WARN）
│   ├── drift_demo/                         # OpenAPI 反漂移演示架构（含未申报敏感字段）
│   └── sample_reports/                     # 与上述输入一一对应的中文审计报告样例 (*.md)
├── scripts/
│   └── benchmark_crypto.py                 # v1 Fernet vs v2 AES-256-GCM+AAD 微基准评测脚本
├── src/
│   └── dpia_as_code/                       # 第 4 层：Python 核心引擎、CLI 与 Web 工作台
│       ├── __init__.py
│       ├── paths.py                        # 统一资源路径解析（源码/Env覆盖/PyInstaller打包）
│       ├── config.py                       # `AppConfig` 环境配置中心与本地密钥引导
│       ├── loader.py                       # YAML 加载、Pydantic 校验与 JSON Schema 导出
│       ├── rules_loader.py                 # rules/*.yaml 强类型加载与跨文件完整性校验
│       ├── schema_export.py                # Schema 导出脚本
│       ├── reporter.py                     # 中文审计 Markdown、PR 评论、Diff 与 Drift 渲染器
│       ├── cli.py                          # `dpia` CLI（validate / assess / diff / drift / serve / create-user / rotate-keys）
│       ├── models/
│       │   ├── __init__.py
│       │   ├── enums.py                    # 法域、数据类别、分类分级、AI 风险与金融预留枚举
│       │   ├── dataflow.py                 # dataflow.yaml 输入模型（含 AISystem / RiskWaiver）
│       │   ├── assessment.py               # 评估输出契约模型（RoPA / Finding / Gate / Report）
│       │   ├── diff.py                     # 语义风险 Diff 增量模型
│       │   └── drift.py                    # 架构反漂移扫描结果模型
│       ├── engines/
│       │   ├── __init__.py
│       │   ├── dfd_parser.py               # Mermaid DFD 生成器与 RoPA 提取器
│       │   ├── threshold_engine.py         # 红线校验、多法域触发与跨法域冲突引擎
│       │   ├── linddun_scorer.py           # LINDDUN 威胁映射与 CNIL × GB/T 39335 透明折减打分
│       │   ├── gate.py                     # CI/CD 门禁决策与 Waiver 到期核验引擎
│       │   ├── diff_engine.py              # 双版本架构语义风险对比引擎
│       │   ├── drift_detector.py           # OpenAPI Schema 与 Python AST 敏感字段反漂移引擎
│       │   └── pipeline.py                 # 端到端评估编排入口 `assess_dataflow()`
│       ├── security/
│       │   ├── __init__.py
│       │   ├── crypto.py                   # HKDF+AES-256-GCM+AAD 静态加密、kid 轮换与 Canonical SHA-256
│       │   ├── rbac.py                     # 三道防线 RBAC 权限矩阵、BOLA 隔离与 SoD 闭环校验
│       │   └── auth.py                     # scrypt 口令散列、token_version 吊销与篡改可检测审计链
│       ├── storage/
│       │   ├── __init__.py
│       │   └── sqlite_repo.py              # SQLite 混合仓储、AAD 绑定落库、密钥轮换与看板聚合
│       └── web/
│           ├── __init__.py
│           ├── api.py                      # FastAPI 应用工厂、REST API、RBAC 守卫与账号管理接口
│           └── static/
│               ├── index.html              # 零构建工作台、治理看板、角色管理与改密弹窗
│               └── app.js                  # Alpine.js 状态管理、角色权限控制与看板逻辑
├── tests/                                  # 全链路单元测试与对抗安全回归（76 项用例）
│   ├── test_models.py                      # 数据模型、Waiver 策略与 JSON Schema 校验测试
│   ├── test_rules.py                       # Policy-as-Code 规则包加载与跨引用完整性测试
│   ├── test_engines.py                     # 引擎端到端与边界场景测试
│   ├── test_diff.py                        # 语义级风险增量对比（dpia diff）测试
│   ├── test_drift.py                       # OpenAPI / AST 代码反漂移（dpia drift）测试
│   ├── test_cli.py                         # CLI 命令、服务绑定防护与密钥轮换测试
│   ├── test_config.py                      # 配置中心、环境变量覆盖与本地密钥测试
│   ├── test_security.py                    # AES-256-GCM+AAD、scrypt、HMAC 令牌与审计链测试
│   ├── test_security_adversarial.py        # ATK-01..06b 对抗安全测试（剪贴篡改/BOLA/SoD/吊销）
│   ├── test_storage.py                     # SQLite 加密落盘、平滑迁移与审计篡改检测测试
│   └── test_web.py                         # FastAPI 评估、鉴权、存档与看板端到端测试
└── topic/                                  # 项目立项背景与阶段工作日志
    ├── 主题.txt                            # 初始项目立项构想
    └── 工作日志.md                         # 各阶段研发进展与架构决策记录
```

---

## 六、 免责声明与许可证

### 免责声明

本项目输出的是自动化评估草稿与工程门禁信号，**不构成法律意见**，也不替代 DPO / 法务的实质审查与监管事前咨询。规则包与控制项请结合组织实际适用法域与监管要求复核后使用。

### 许可证

本项目采用 **Apache License 2.0** 开源协议发布 — 详见 [LICENSE](LICENSE)。
