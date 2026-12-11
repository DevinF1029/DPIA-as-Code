"""API tests for the FastAPI Governance Workbench (`src/dpia_as_code/web/api.py`)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

import httpx
from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dpia_as_code.config import load_config
from dpia_as_code.web.api import app, create_app


class TestWebWorkbenchAPI(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        transport = httpx.ASGITransport(app=app)
        self.client = httpx.AsyncClient(transport=transport, base_url="http://test")

    async def asyncTearDown(self) -> None:
        await self.client.aclose()

    async def test_index_and_static_assets(self) -> None:
        res = await self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn("DPIA-as-Code", res.text)

        js_res = await self.client.get("/static/app.js")
        self.assertEqual(js_res.status_code, 200)
        self.assertIn("function workbench()", js_res.text)

    async def test_meta_endpoint(self) -> None:
        res = await self.client.get("/api/meta")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(len(data["controls"]), 25)
        self.assertEqual(len(data["red_lines"]), 5)
        example_ids = {e["id"] for e in data["examples"]}
        self.assertIn("banking_retail_credit_ai", example_ids)
        self.assertIn("insurance_health_underwriting", example_ids)
        self.assertIn("facial_recognition_kyc", example_ids)
        self.assertIn("static_marketing_site", example_ids)

    async def test_load_example_assess_and_export_yaml_roundtrip(self) -> None:
        ex_res = await self.client.get("/api/examples/banking_retail_credit_ai")
        self.assertEqual(ex_res.status_code, 200)
        spec = ex_res.json()["spec"]

        assess_res = await self.client.post("/api/assess", json={"spec": spec})
        self.assertEqual(assess_res.status_code, 200)
        payload = assess_res.json()
        self.assertEqual(payload["report"]["gate"]["status"], "warn")
        self.assertTrue(payload["report"]["threshold"]["fria_required"])
        self.assertTrue(payload["report"]["threshold"]["important_data_assessment_required"])
        self.assertIn("flowchart LR", payload["report"]["mermaid_dfd"])
        self.assertIn("综合隐私、数据安全与 AI 影响评估报告", payload["markdown"])
        self.assertGreaterEqual(len(payload["default_remediations"]), 1)
        self.assertEqual(len(payload["default_signoffs"]), 3)

        # Verify human review sheet supplements compile directly into final Markdown
        review_payload = {
            "assessment_id": "DPIA-20261122-BANK01",
            "business_owner": "零售金融总部 / 张明",
            "lawful_basis_rationale": "已全部核验单独同意与合同必需。",
            "necessity_proportionality": "仅保留必要风控衍生指标。",
            "data_subject_rights_sla": "15 个工作日内闭环响应。",
            "fria_affected_groups": "成年个人信贷客户。",
            "fria_fairness_bias": "跨群体偏差小于 2%。",
            "fria_human_oversight": "具备 7x24 人工复核与一键中止。",
            "important_data_impact": "重要数据境内专网闭环存储。",
            "important_data_filing_ref": "IMP-2026-009",
            "fin_cco_review": "已完成 JR/T 0197 L4 定级与 CCO 审查。",
            "fin_outsourcing_due_diligence": "已完成征信专线尽调与脱敏核验。",
            "remediations": payload["default_remediations"],
            "signoffs": payload["default_signoffs"],
        }
        enriched_res = await self.client.post(
            "/api/assess", json={"spec": spec, "review": review_payload}
        )
        self.assertEqual(enriched_res.status_code, 200)
        enriched_md = enriched_res.json()["markdown"]
        self.assertIn("DPIA-20261122-BANK01", enriched_md)
        self.assertIn("零售金融总部 / 张明", enriched_md)
        self.assertIn("跨群体偏差小于 2%", enriched_md)
        self.assertIn("IMP-2026-009", enriched_md)
        self.assertIn("6.2 整改追踪与行动计划", enriched_md)
        self.assertNotIn("<请", enriched_md)

        export_res = await self.client.post("/api/export-yaml", json={"spec": spec})
        self.assertEqual(export_res.status_code, 200)
        yaml_text = export_res.json()["yaml_text"]
        self.assertIn("bank-retail-ai-credit", yaml_text)

        parse_res = await self.client.post("/api/parse-yaml", json={"yaml_text": yaml_text})
        self.assertEqual(parse_res.status_code, 200)
        self.assertEqual(parse_res.json()["spec"]["metadata"]["system_id"], "bank-retail-ai-credit")

    async def test_kyc_example_blocks_via_api(self) -> None:
        spec = (await self.client.get("/api/examples/facial_recognition_kyc")).json()["spec"]
        res = await self.client.post("/api/assess", json={"spec": spec})
        self.assertEqual(res.status_code, 200)
        gate = res.json()["report"]["gate"]
        self.assertEqual(gate["status"], "block")
        self.assertEqual(gate["exit_code"], 1)
        rl_ids = {v["red_line_id"] for v in gate["red_line_violations"]}
        self.assertIn("RL-03", rl_ids)
        self.assertIn("RL-05", rl_ids)

    async def test_invalid_spec_returns_422_with_errors(self) -> None:
        res = await self.client.post("/api/assess", json={"spec": {"metadata": {}}})
        self.assertEqual(res.status_code, 422)
        body = res.json()
        self.assertIn("errors", body)
        self.assertTrue(len(body["errors"]) > 0)


class TestWebAuthAndPersistenceAPI(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        cfg = load_config(
            env={
                "DPIA_DATA_DIR": self.tmp_dir.name,
                "DPIA_ENCRYPTION_KEY": Fernet.generate_key().decode("ascii"),
                "DPIA_AUTH_SECRET": "test-web-session-secret",
            }
        )
        test_app = create_app(cfg)
        transport = httpx.ASGITransport(app=test_app)
        self.client = httpx.AsyncClient(transport=transport, base_url="http://test")

    async def asyncTearDown(self) -> None:
        await self.client.aclose()
        self.tmp_dir.cleanup()

    async def test_auth_required_then_login_archive_remediate_and_dashboard(self) -> None:
        # 1. Unauthenticated checks (fresh DB requires first-run setup, zero default passwords)
        me_anon = await self.client.get("/api/auth/me")
        self.assertEqual(me_anon.status_code, 200)
        self.assertFalse(me_anon.json()["authenticated"])
        self.assertTrue(me_anon.json()["needs_setup"])

        unauth_dash = await self.client.get("/api/dashboard")
        self.assertEqual(unauth_dash.status_code, 401)

        # 1b. Non-loopback client cannot hijack first-run setup
        lan_transport = httpx.ASGITransport(
            app=self.client._transport.app,  # type: ignore[union-attr]
            client=("192.168.1.50", 54321),
        )
        async with httpx.AsyncClient(transport=lan_transport, base_url="http://test") as lan_client:
            lan_setup = await lan_client.post(
                "/api/auth/setup",
                json={"username": "attacker", "display_name": "LAN", "password": "StrongDpoPass!2026"},
            )
            self.assertEqual(lan_setup.status_code, 403)

        # 2. Weak password rejected during first-run setup; strong password succeeds and locks setup
        weak_setup = await self.client.post(
            "/api/auth/setup",
            json={"username": "dpo", "display_name": "DPO", "password": "dpo123"},
        )
        self.assertEqual(weak_setup.status_code, 422)

        strong_pw = "StrongDpoPass!2026"
        setup_res = await self.client.post(
            "/api/auth/setup",
            json={"username": "dpo", "display_name": "DPO", "password": strong_pw},
        )
        self.assertEqual(setup_res.status_code, 200)
        self.assertIn("samesite=strict", setup_res.headers.get("set-cookie", "").lower())
        self.assertEqual(setup_res.json()["user"]["role"], "dpo")
        self.assertFalse(setup_res.json()["needs_setup"])

        # Subsequent setup attempt must be forbidden
        second_setup = await self.client.post(
            "/api/auth/setup",
            json={"username": "attacker", "display_name": "Attacker", "password": strong_pw},
        )
        self.assertEqual(second_setup.status_code, 403)

        # Logout and test failed login + rate limiting + valid login
        await self.client.post("/api/auth/logout")
        for _ in range(5):
            bad_login = await self.client.post(
                "/api/auth/login", json={"username": "dpo", "password": "wrong"}
            )
            self.assertEqual(bad_login.status_code, 401)
        rate_limited = await self.client.post(
            "/api/auth/login", json={"username": "dpo", "password": strong_pw}
        )
        self.assertEqual(rate_limited.status_code, 429)

        # Login with another freshly provisioned user succeeds cleanly
        await self.client.aclose()
        fresh_app = create_app(
            load_config(
                env={
                    "DPIA_DATA_DIR": self.tmp_dir.name,
                    "DPIA_ENCRYPTION_KEY": self.client._transport.app.state.config.encryption_key,  # type: ignore[union-attr]
                    "DPIA_AUTH_SECRET": "test-web-session-secret",
                }
            )
        )
        fresh_client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=fresh_app), base_url="http://test"
        )
        try:
            login_res = await fresh_client.post(
                "/api/auth/login", json={"username": "dpo", "password": strong_pw}
            )
            self.assertEqual(login_res.status_code, 200)
            self.assertEqual(login_res.json()["user"]["role"], "dpo")
            self.client = fresh_client

            me_auth = await self.client.get("/api/auth/me")
            self.assertTrue(me_auth.json()["authenticated"])
            self.assertEqual(me_auth.json()["user"]["username"], "dpo")
            self.assertFalse(me_auth.json()["needs_setup"])
        except Exception:
            await fresh_client.aclose()
            raise

        # 4. Save an assessment snapshot
        spec = (await self.client.get("/api/examples/banking_retail_credit_ai")).json()["spec"]
        save_res = await self.client.post("/api/assessments", json={"spec": spec})
        self.assertEqual(save_res.status_code, 201)
        record_id = save_res.json()["id"]
        self.assertEqual(save_res.json()["gate_status"], "warn")

        # 5. List & fetch decrypted assessment detail
        list_res = await self.client.get("/api/assessments")
        self.assertEqual(list_res.status_code, 200)
        self.assertEqual(len(list_res.json()["items"]), 1)

        detail_res = await self.client.get(f"/api/assessments/{record_id}")
        self.assertEqual(detail_res.status_code, 200)
        detail = detail_res.json()["assessment"]
        self.assertEqual(detail["spec"]["metadata"]["system_id"], "bank-retail-ai-credit")

        # 6. Dashboard shows saved record & open remediations, then update remediation status
        dash1 = (await self.client.get("/api/dashboard")).json()
        self.assertEqual(dash1["total_assessments"], 1)
        self.assertTrue(dash1["audit_chain"]["valid"])
        self.assertGreaterEqual(len(dash1["open_remediations"]), 1)

        rem_id = dash1["open_remediations"][0]["id"]
        patch_res = await self.client.patch(
            f"/api/remediations/{rem_id}",
            json={"status": "Closed", "evidence": "PR#999"},
        )
        self.assertEqual(patch_res.status_code, 200)
        self.assertEqual(patch_res.json()["remediation"]["status"], "Closed")

        dash2 = (await self.client.get("/api/dashboard")).json()
        self.assertEqual(dash2["remediation_counts"]["Closed"], 1)
        self.assertTrue(dash2["audit_chain"]["valid"])

        # 7. Logout clears cookie
        logout_res = await self.client.post("/api/auth/logout")
        self.assertEqual(logout_res.status_code, 200)
        self.assertFalse((await self.client.get("/api/auth/me")).json()["authenticated"])


if __name__ == "__main__":
    unittest.main()
