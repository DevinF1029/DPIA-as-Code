# 综合隐私、数据安全与 AI 影响评估报告（Unified DPIA / PIA / FRIA Report）

> **模板对标**：`TPL-DPIA-001` ｜ **评估编号**：`DPIA-20261208-INSURANCE-HEALTH` ｜ **生成时间**：`2026-12-08 01:54:22 UTC`
> **法定归档提示**：本报告及支撑证据须保存至少 **3 年**（重要数据及涉监管报送项目不少于 5 年）。

---

## 一、 评估基本档案（Executive Summary）

| 评估属性 | 评估内容 |
| :--- | :--- |
| **系统 / 功能名称** | 人寿与健康险智能核保与医院直赔系统 (Insurance AI Health Underwriting & Claims) (`insurance-health-underwriting`) |
| **数据控制者 / 处理者** | 示例人寿保险股份有限公司（总公司核保理赔部） |
| **业务负责人 (BO)** | 待填写 |
| **行业板块 / CIIO 标识** | `insurance` ｜ CIIO：`是` |
| **适用法域** | PIPL, CN_DSL_NDSR, CN_FIN_NFRA, EU_AI_ACT |
| **触发评估类型** | DPIA/PIA：`强制触发` ｜ FRIA：`强制触发` ｜ 重要数据风险评估：`强制触发` ｜ 银保金融评估：`强制触发` |
| **DPO / 合规联络人** | `cco-office@example-insure.cn` |
| **固有最高风险 → 残余最高风险** | `HIGH (12)` → `MEDIUM (6)` |
| **CI/CD 门禁结论** | **WARN（警示放行）** (Exit Code: `0`) |
| **建议下次复评日期** | `2027-06-06` |

### 门禁决策说明
* 残余最高风险为 MEDIUM，允许警示放行，请在 14 个工作日内闭环缓解计划。

---

## 二、 架构数据流图与处理活动记录（DFD & RoPA）

### 2.1 数据流向图（Mermaid DFD）

```mermaid
flowchart LR
    subgraph tb_hospital_dedicated_network["Trust Boundary: hospital_dedicated_network"]
        partner_hospital_platform["定点三甲医院直赔医疗协同平台 [CN]"]
    end
    subgraph tb_insure_core_zone["Trust Boundary: insure_core_zone"]
        ai_underwriting_claims_engine(("智能核保分级与直赔反欺诈理算引擎 [CN]"))
    end
    subgraph tb_insure_data_tier["Trust Boundary: insure_data_tier"]
        health_policy_vault[("核心承保理赔与健康档案加密库（国密 SM4 + WORM） [CN]")]
    end
    subgraph tb_insure_dmz["Trust Boundary: insure_dmz"]
        policy_intake_gateway(("投保健康告知与单独授权网关 [CN]"))
    end
    subgraph tb_partner_broker_dmz["Trust Boundary: partner_broker_dmz"]
        broker_agent_terminal["合作保险经纪与个险代理人展业端 [CN]"]
    end
    subgraph tb_public_internet["Trust Boundary: public_internet"]
        policyholder["投保人 / 被保险人（掌上保险 App） [CN]"]
    end
    policyholder -->|"提交投保申请与医疗调阅单独授权: insured_medical_records, policy_claim_account"| policy_intake_gateway
    partner_hospital_platform -->|"医疗专线拉取授权直赔病历摘要: insured_medical_records"| ai_underwriting_claims_engine
    policy_intake_gateway -->|"触发智能核保与理算评估: insured_medical_records, policy_claim_account"| ai_underwriting_claims_engine
    policy_intake_gateway -->|"同步脱敏保单进度至代理人展业端（不含病历明细）: policy_claim_account"| broker_agent_terminal
    ai_underwriting_claims_engine -->|"归档核保结论与理赔合规凭证（满期后保存10年）: insured_medical_records, policy_claim_account"| health_policy_vault
```

### 2.2 数据分类分级与敏感资产清单

| 资产 ID | 资产名称 | 数据类别 | 分类分级 (GB/T 43697) | 金融分级 (JR/T 0197) | 可识别度 | GDPR 特殊 | PIPL 敏感 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `insured_medical_records` | 被保险人既往病历、体检报告与诊断摘要 | health_medical | `important` | L5 | `pseudonymized` | 是 | 是 |
| `policy_claim_account` | 保单合同与理赔结算账户信息 | basic_identity, government_id, financial_account | `important` | L4 | `directly_identifiable` | 否 | 是 |

### 2.3 处理活动记录草案（RoPA 摘要）

| 处理节点 | 处理目的 | 合法性基础 | 涉及主体 | 第三方接收方 / 跨境路径 | 留存期限 | 已生效控制 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 投保健康告知与单独授权网关 (`policy_intake_gateway`) | 采集投保健康告知、实名核验及医疗直赔查询单独授权存证 | `separate_consent` | customers, elderly, patients | 合作保险经纪与个险代理人展业端 (processor, CN) | 未关联存储 | [PC-DAT-04] data_masking (verified) |
| 智能核保分级与直赔反欺诈理算引擎 (`ai_underwriting_claims_engine`) | 健康险风险加费/除外责任智能核保测算与住院直赔自动理算 | `separate_consent` | customers, elderly, patients | 无 | 核心承保理赔与健康档案加密库（国密 SM4 + WORM）: 3650 days | [PC-ENC-03] pseudonymization (verified); [PC-DAT-01] data_minimization (verified); [PC-AI-01] human_in_the_loop (verified) |

---

## 三、 法定红线校验与多法域强制评估触发判定

### 3.1 法定红线（Zero-Tolerance）校验结果
* [x] 未命中任何法定红线（`RL-01` 至 `RL-05`）

### 3.2 法定触发阈值判定明细

| 法域 | 是否强制触发 | 判定摘要 | 命中的规则 ID 与涉及元素 |
| :--- | :---: | :--- | :--- |
| **PIPL** | 是 | 命中 4 项标准（阈值 ≥ 1），强制触发合规影响评估。 | `PIPL-ART55-01` (insured_medical_records, policy_claim_account); `PIPL-ART55-02` (ai_underwriting_claims_engine); `PIPL-ART55-03` (flow_intake_to_broker); `PIPL-ART55-05` (ai_underwriting_claims_engine) |
| **CN_DSL_NDSR** | 是 | 命中 2 项标准（阈值 ≥ 1），强制触发合规影响评估。 | `DSL-ART30-IMP` (insured_medical_records, policy_claim_account); `CSL-ART37-CIIO` (metadata.is_ciio) |
| **CN_FIN_NFRA** | 是 | 命中 3 项标准（阈值 ≥ 1），强制触发合规影响评估。 | `NFRA-2024-CLS-L4L5` (insured_medical_records, policy_claim_account); `NFRA-2024-OUTSOURCE` (flow_hospital_to_engine, flow_intake_to_broker); `NFRA-2024-AI-MODEL` (ai_underwriting_claims_engine) |
| **EU_AI_ACT** | 是 | 命中 2 项标准（阈值 ≥ 1），强制触发合规影响评估。 | `AIA-ART06-HRAI` (metadata.ai_system); `AIA-ART27-FRIA` (metadata.ai_system, metadata.ai_system.annex_iii_point) |

---

## 四、 合法性、必要性与比例性实质审查（DPO 人工审查章节）

> **说明**：自动化引擎已完成客观事实核验与阈值判定，以下实质裁量由业务负责人起草并经 DPO 复核确认。

1. **合法性基础适格性论证**：<请确认所选合法性基础覆盖所有适用法域，且未在中国业务中误用 GDPR 合法利益>
2. **最小必要与比例性论证**：<请论证采集敏感字段/生物识别/金融数据的不可替代性及已评估的低侵入替代方案>
3. **数据主体权利保障机制**：<请说明告知、撤回同意、查询删除、关闭个性化与人工申诉的 SLA 与操作路径>
---

## 五、 专项影响评估（按适用法域与场景按需展开）

### 5.1 EU AI Act 基本权利影响评估（FRIA — Art. 27(1)，仅适用主体/场景展开）
* **AI 风险定级与部署场景**：`high_risk` / 部署主体：`private_general` / Annex III：`5c_life_health_insurance` / 模型卡片：`docs/model_cards/health_underwriting_v2.md`
* **受影响群体与部署频次**：<请说明受影响的自然人群体范围、弱势群体排查与调用频次>
* **平等权与非歧视风险评估**：<请补充训练数据代表性、群体误拒率偏差测试结论>
* **人工监督落地措施（Art. 14）**：<请补充操作员复核 SOP 与一键中止 Kill-Switch 演练记录>

### 5.2 重要数据与 CIIO 风险评估（DSL Art. 30 / 网数条例 Art. 31、33）
* **国家安全与公共利益影响评估**：<请补充重要/核心数据共享与出境影响分析>
* **年度主管部门报送/出境评估回执编号**：<请填写备案或申报编号>

### 5.3 银保机构数据安全专项评估（金规〔2024〕24号 & JR/T 0197）
* **数据安全归口部门与首席合规官（CCO）审查意见**：<请确认 JR/T 0197 L1-L5 分级台账准确性、国密/等保合规状态及 CCO 审查结论>
* **外部合作方/外包机构安全尽调与渠道脱敏核验**：<请补充外部征信、合作医院、保险中介或科技外包商的事前安全评估、委托协议与代理人/合作端脱敏措施>

---

## 六、 LINDDUN 隐私威胁建模与量化风险矩阵

### 6.1 威胁评估与控制折减明细

* **发现总数**：`1`（Critical: `0` ｜ High: `0` ｜ Medium: `1` ｜ Low: `0`）

| 发现 ID | 节点 / 流 | LINDDUN 类别 | 固有风险 (L×S) | 已生效控制 | 残余风险 (L×S) | 计划项 / 推荐 PETs |
| :--- | :--- | :--- | :---: | :--- | :---: | :--- |
| `LIND-L-ai_underwriting_claims_engine` | 智能核保分级与直赔反欺诈理算引擎 (`ai_underwriting_claims_engine`) | `linkability` | `HIGH` (3×4=12) | mit_medical_pseudonym, mit_medical_minimization | **`MEDIUM`** (2×3=6) | 计划: 无；推荐: data_minimization, retention_enforcement, pseudonymization, anonymization |

### 6.2 整改追踪与行动计划（Remediation Plan）

| 整改编号 | 关联发现 ID | 对应控制编号 | 具体整改动作 | 责任人 | 目标完成日 | 验证证据链接 | 状态 |
| :--- | :--- | :---: | :--- | :--- | :---: | :--- | :---: |
| `REM-01` | `LIND-L-ai_underwriting_claims_engine` | `PC-DAT-01` | 针对 智能核保分级与直赔反欺诈理算引擎（跨数据集关联画像导致高可链接性风险）落实缓解控制并补充审计证据 | 待指派 | `2027-01-07` | - | `Open` |

---

## 七、 最终合规意见与签批页（Sign-Off）

| 角色 | 姓名 / 部门 | 审批结论 | 意见与附带条件 | 日期 |
| :--- | :--- | :--- | :--- | :---: |
| **业务负责人 (BO)** |  | 待确认 |  |  |
| **隐私工程 / 安全 (2LoD)** |  | 待技术验证 |  |  |
| **数据保护官 (DPO)** | 总公司法律合规部 / 首席合规官办公室 | 已签批 | INS-CCO-2026-112 | 2026-11-25 |
