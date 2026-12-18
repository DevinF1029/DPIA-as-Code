"""Unit tests for the semantic architecture & risk diff engine (`dpia diff`)."""

from __future__ import annotations

import copy
import sys
import unittest
from datetime import date
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dpia_as_code.engines import diff_dataflows
from dpia_as_code.loader import load_dataflow, parse_dataflow_yaml
from dpia_as_code.models import RedLineId


class TestSemanticDiffEngine(unittest.TestCase):
    def setUp(self) -> None:
        raw = (ROOT / "examples" / "static_marketing_site.yaml").read_text(encoding="utf-8")
        self.base_payload = yaml.safe_load(raw)
        self.base_model = parse_dataflow_yaml(yaml.safe_dump(self.base_payload))

    def test_identical_specs_have_no_regression_and_zero_delta(self) -> None:
        diff = diff_dataflows(self.base_model, self.base_model, as_of=date(2026, 12, 1))
        self.assertFalse(diff.has_regression)
        self.assertEqual(diff.regression_reasons, [])
        self.assertEqual(diff.max_residual_delta, 0)
        self.assertEqual(diff.base_gate_status, "pass")
        self.assertEqual(diff.head_gate_status, "pass")
        self.assertTrue(all(f.change_type == "unchanged" for f in diff.finding_deltas))

    def test_adding_unlawful_cross_border_flow_triggers_regression_and_red_line(self) -> None:
        head_payload = copy.deepcopy(self.base_payload)
        head_payload["entities"].append(
            {
                "id": "sg_ai_vendor",
                "name": "Overseas AI Analytics Vendor",
                "role": "processor",
                "region": "SG",
                "trust_boundary": "external_cloud",
                "dpa_signed": False,
            }
        )
        head_payload["flows"].append(
            {
                "id": "flow_to_sg",
                "name": "Send inquiry leads overseas",
                "source": "contact_api",
                "target": "sg_ai_vendor",
                "data": ["inquiry_contact"],
                "protocol": "HTTPS",
                "encrypted_in_transit": True,
                "transfer_mechanism": "none",
            }
        )
        head_model = parse_dataflow_yaml(yaml.safe_dump(head_payload))
        diff = diff_dataflows(self.base_model, head_model, as_of=date(2026, 12, 1))

        self.assertTrue(diff.has_regression)
        self.assertEqual(diff.base_gate_status, "pass")
        self.assertEqual(diff.head_gate_status, "block")
        self.assertGreater(diff.max_residual_delta, 0)
        self.assertIn("flow_to_sg", diff.architecture_delta.new_cross_border_flows)
        self.assertIn("sg_ai_vendor [第三方]", diff.architecture_delta.added_entities)
        self.assertIn(RedLineId.RL_03, {r.red_line_id for r in diff.new_red_lines})
        self.assertTrue(any(f.change_type == "added" for f in diff.finding_deltas))

    def test_mitigation_downgrade_and_store_weakening_detected(self) -> None:
        credit_base = load_dataflow(ROOT / "examples" / "banking_retail_credit_ai.yaml")
        raw = (ROOT / "examples" / "banking_retail_credit_ai.yaml").read_text(encoding="utf-8")
        head_payload = yaml.safe_load(raw)
        # Downgrade a verified control to planned & remove store retention cap
        head_payload["mitigations"][1]["status"] = "planned"
        head_payload["mitigations"][1].pop("evidence", None)
        head_payload["stores"][0]["retention_days"] = None
        head_model = parse_dataflow_yaml(yaml.safe_dump(head_payload))

        diff = diff_dataflows(credit_base, head_model, as_of=date(2026, 12, 1))
        self.assertTrue(diff.has_regression)
        self.assertEqual(diff.head_gate_status, "block")
        self.assertTrue(any("mit_pseudo_bio: verified->planned" in c for c in diff.architecture_delta.mitigation_changes))
        self.assertTrue(any("credit_core_db" in s for s in diff.architecture_delta.weakened_stores))

    def test_resolving_red_lines_is_not_a_regression(self) -> None:
        kyc_model = load_dataflow(ROOT / "examples" / "facial_recognition_kyc.yaml")
        raw = (ROOT / "examples" / "facial_recognition_kyc.yaml").read_text(encoding="utf-8")
        fixed_payload = yaml.safe_load(raw)
        # Fix RL-03 & RL-05
        for flow in fixed_payload["flows"]:
            if flow["id"] == "flow_kyc_to_sg_ai":
                flow["transfer_mechanism"] = "pipl_security_assessment"
        for proc in fixed_payload["processes"]:
            if proc["id"] == "risk_scoring_engine":
                proc["human_review_available"] = True
        fixed_model = parse_dataflow_yaml(yaml.safe_dump(fixed_payload))

        diff = diff_dataflows(kyc_model, fixed_model, as_of=date(2026, 12, 1))
        self.assertFalse(diff.has_regression)
        resolved_ids = {r.red_line_id for r in diff.resolved_red_lines}
        self.assertIn(RedLineId.RL_03, resolved_ids)
        self.assertIn(RedLineId.RL_05, resolved_ids)
        self.assertLess(diff.max_residual_delta, 0)


if __name__ == "__main__":
    unittest.main()
