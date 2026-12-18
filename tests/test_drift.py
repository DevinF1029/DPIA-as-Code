"""Unit tests for Policy-Architecture Drift Detection (`dpia drift`)."""

from __future__ import annotations

import copy
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dpia_as_code.engines import detect_drift
from dpia_as_code.loader import load_dataflow, parse_dataflow_yaml
from dpia_as_code.models import DataCategory


class TestDriftDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.site_model = load_dataflow(ROOT / "examples" / "static_marketing_site.yaml")

    def test_openapi_demo_detects_undeclared_biometric_and_government_id(self) -> None:
        report = detect_drift(
            model=self.site_model,
            scan_paths=[ROOT / "examples" / "drift_demo"],
        )
        self.assertTrue(report.has_drift)
        self.assertEqual(report.scanned_files_count, 1)
        self.assertIn(DataCategory.BIOMETRIC, report.undeclared_categories)
        self.assertIn(DataCategory.GOVERNMENT_ID, report.undeclared_categories)

    def test_python_ast_detects_structured_fields_and_ignores_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            api_dir = tmp_dir / "api"
            api_dir.mkdir(parents=True)
            (api_dir / "schemas.py").write_text(
                '''
from pydantic import BaseModel

class SafeDto(BaseModel):
    # Comment mentioning face_embedding and id_card should be ignored
    """Docstring mentioning bank_card and medical_record should be ignored."""
    user_id: str
    order_id: str

    def helper(self) -> str:
        local_face_embedding_note = "ignored local variable"
        return local_face_embedding_note

class RiskyUserProfile(BaseModel):
    user_id: str
    bank_card_no: str
    gps_lat: float
''',
                encoding="utf-8",
            )
            report = detect_drift(
                model=self.site_model,
                scan_paths=[api_dir],
                changed_files=["api/schemas.py"],
            )
            self.assertTrue(report.has_drift)
            self.assertEqual(
                set(report.undeclared_categories),
                {DataCategory.FINANCIAL_ACCOUNT, DataCategory.PRECISE_LOCATION},
            )
            self.assertEqual(len(report.path_drift_warnings), 1)

    def test_declared_categories_produce_no_false_positive_drift(self) -> None:
        raw = (ROOT / "examples" / "static_marketing_site.yaml").read_text(encoding="utf-8")
        payload = copy.deepcopy(yaml.safe_load(raw))
        payload["data_assets"][0]["categories"].extend(["biometric", "government_id"])
        updated_model = parse_dataflow_yaml(yaml.safe_dump(payload))

        report = detect_drift(
            model=updated_model,
            scan_paths=[ROOT / "examples" / "drift_demo"],
            changed_files=["examples/drift_demo/openapi_kyc_v2.yaml", "dataflow.yaml"],
        )
        self.assertFalse(report.has_drift)
        self.assertEqual(report.undeclared_categories, [])
        self.assertEqual(report.path_drift_warnings, [])


if __name__ == "__main__":
    unittest.main()
