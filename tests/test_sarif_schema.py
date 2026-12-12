"""SARIF output validated against the official SARIF 2.1.0 JSON schema.

The schema is vendored at tests/fixtures/sarif-schema-2.1.0.json (OASIS
sarif-spec, via json.schemastore.org) so validation needs no network.
"""
import json
from pathlib import Path

import jsonschema
import pytest

from core.report_generator import build_sarif_report
from tests.test_output_formats import _template_data

SCHEMA = json.loads(
    (Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json")
    .read_text(encoding="utf-8")
)


@pytest.mark.parametrize("findings", [None, []])
def test_sarif_validates_against_official_schema(findings):
    sarif = build_sarif_report(_template_data(findings=findings),
                               tool_version="2.6.0")
    jsonschema.validate(sarif, SCHEMA)
