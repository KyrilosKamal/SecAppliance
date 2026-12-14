"""Rows 29/37/6 decisions (v3.4.1). Offline, Windows-safe."""
import re

from typer.testing import CliRunner

import main
from core.online_cve import MAX_RESULTS, lookup_online_cves, truncation_limitation
from tests.helpers import cve_record, run
from utils.scope import is_internal_target


def test_row29_cgnat_not_internal():
    assert not is_internal_target("100.64.0.1")
    assert not is_internal_target("100.64.0.0/10")
    assert not is_internal_target("::ffff:100.64.0.1")
    assert is_internal_target("192.168.1.1")


def test_row37_concurrency_flag_in_help_and_validation():
    runner = CliRunner()
    # Wide + no-color so Rich doesn't wrap/split option names (CI varies);
    # strip ANSI/box chars too, so the assertion holds either way.
    result = runner.invoke(
        main.app, ["scan", "--help"],
        env={"COLUMNS": "200", "NO_COLOR": "1", "TERM": "dumb"},
    )
    assert result.exit_code == 0
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    plain = re.sub(r"[\s│╭╮╰╯─]+", "", plain)
    assert "--concurrency" in plain
    assert "--rate" in plain
    bad = runner.invoke(main.app, ["scan", "-t", "127.0.0.1", "--concurrency", "0"])
    assert bad.exit_code != 0


class PagedSession:
    """Fake CIRCL session honouring page/per_page."""

    def __init__(self, total):
        self.records = [cve_record(f"CVE-{i}", ("2.4.52",), 5.0)
                        for i in range(total)]
        self.requests = []

    def get(self, url, params=None):
        self.requests.append(dict(params or {}))
        page = (params or {}).get("page", 1)
        per = (params or {}).get("per_page", 25)
        chunk = self.records[(page - 1) * per:page * per]

        class Resp:
            status = 200

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def json(self, content_type=None):
                return chunk

        return Resp()


def test_row6_paginates_beyond_25():
    session = PagedSession(60)
    stats = {}
    findings = run(lookup_online_cves(session, "Apache/2.4.52", stats=stats))
    assert len(findings) == 60
    assert [r["page"] for r in session.requests] == [1, 2, 3]
    assert truncation_limitation(stats) is None


def test_row6_caps_at_200_with_limitation():
    session = PagedSession(500)
    stats = {}
    findings = run(lookup_online_cves(session, "Apache/2.4.52", stats=stats))
    assert MAX_RESULTS == 200
    assert len(findings) == 200
    assert len(session.requests) == 8
    note = truncation_limitation(stats)
    assert note and "200" in note and "not complete" in note


def test_row6_short_page_stops():
    session = PagedSession(10)
    findings = run(lookup_online_cves(session, "Apache/2.4.52"))
    assert len(findings) == 10
    assert len(session.requests) == 1
