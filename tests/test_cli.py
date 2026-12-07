"""CLI surface tests: port parsing, the version flag, and argument validation."""
import re

import pytest
import typer
from typer.testing import CliRunner

from main import __version__, app, parse_ports

runner = CliRunner()


def test_version_flag_exits_without_target():
    """--version must win over the required --target option."""
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_version_is_semver():
    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__)


def test_missing_target_is_an_error():
    result = runner.invoke(app, [])
    assert result.exit_code != 0


def test_offline_flag_is_registered_and_opt_in():
    """Assert the option on the command itself, not on rendered help text.

    Help output is laid out by rich, so its exact string form depends on the
    terminal width and colour settings (it collapses on a narrow, non-tty CI
    runner). The command signature is the stable contract.
    """
    import inspect

    from main import scan

    option = inspect.signature(scan).parameters["offline"].default
    assert option.param_decls == ("--offline",)
    assert option.default is False


@pytest.mark.parametrize(
    "spec,expected",
    [
        ("80", [80]),
        ("80,443,8080", [80, 443, 8080]),
        (" 8080 , 8443 ", [8080, 8443]),
        ("1-4", [1, 2, 3, 4]),
        ("1022-1024,80", [1022, 1023, 1024, 80]),
        ("65535", [65535]),
    ],
)
def test_parse_ports_valid(spec, expected):
    assert parse_ports(spec) == expected


@pytest.mark.parametrize("spec", ["0", "65536", "abc", "5-1", "", "80,", "-1"])
def test_parse_ports_invalid(spec):
    with pytest.raises(typer.Exit):
        parse_ports(spec)