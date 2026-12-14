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


# --------------------------------------------------------------------------
# exactly one error message per bad input (fix 3)
#
# typer.Exit is a RuntimeError subclass, so a generic `except Exception` around
# parse_ports swallowed it and printed a second, empty "Error parsing ports: ".
#
# main.py prints through its own module-level rich Console, which is bound to
# the real stdout at import time and therefore bypasses CliRunner's capture. The
# console is redirected to a buffer so the user-visible messages can be counted.
# --------------------------------------------------------------------------
def _invoke(args, monkeypatch):
    import main as main_module
    from io import StringIO

    from rich.console import Console

    buffer = StringIO()
    # pytest's monkeypatch fixture restores the module-level console when the
    # test ends, so redirecting it here cannot leak between tests.
    monkeypatch.setattr(
        main_module,
        "console",
        Console(file=buffer, width=200, no_color=True, force_terminal=False),
    )
    result = runner.invoke(app, args)
    return result, buffer.getvalue()


def _plain(output):
    """Drop ANSI escape sequences so line counting is deterministic."""
    return re.sub(r"\x1b\[[0-9;]*m", "", output)


def _error_lines(output):
    return [line for line in _plain(output).splitlines() if "Error" in line]


def test_invalid_single_port_reports_exactly_one_error(monkeypatch):
    result, captured = _invoke(["-t", "127.0.0.1", "-p", "99999"], monkeypatch)

    assert result.exit_code == 1
    errors = _error_lines(captured)
    assert len(errors) == 1, errors
    assert "Error parsing ports:" not in captured


def test_invalid_web_port_reports_exactly_one_error(monkeypatch):
    result, captured = _invoke(["-t", "127.0.0.1", "-w", "abc"], monkeypatch)

    assert result.exit_code == 1
    errors = _error_lines(captured)
    assert len(errors) == 1, errors


def test_reversed_port_range_reports_exactly_one_error(monkeypatch):
    result, captured = _invoke(["-t", "127.0.0.1", "-p", "5-1"], monkeypatch)

    assert result.exit_code == 1
    errors = _error_lines(captured)
    assert len(errors) == 1, errors


def test_version_still_exits_zero_after_port_validation(monkeypatch):
    result, captured = _invoke(["--version"], monkeypatch)

    assert result.exit_code == 0
    assert _error_lines(captured) == []


def test_discovery_timeout_must_be_positive(monkeypatch, workdir):
    """Validated with the other arguments, before any filesystem access."""
    _make_platform_dir_unwritable(monkeypatch, workdir)

    result, captured = _invoke(
        ["-t", "127.0.0.1", "--discovery-timeout", "0"], monkeypatch
    )

    assert result.exit_code == 1
    errors = _error_lines(captured)
    assert len(errors) == 1, errors
    assert "discovery-timeout" in errors[0]


def test_discovery_flags_reach_the_scanner(monkeypatch, workdir):
    import main as main_module

    _writable_data_dir(monkeypatch, workdir)
    captured = {}

    class _Stop(RuntimeError):
        pass

    class _FakeScanner:
        def __init__(self, *args, **kwargs):
            captured.update(kwargs)
            raise _Stop("stop here")

    monkeypatch.setattr(main_module, "NetworkScanner", _FakeScanner)

    _invoke(
        ["-t", "127.0.0.1", "-p", "80", "--no-discovery",
         "--discovery-timeout", "1.5", "-o", str(workdir / "out")],
        monkeypatch,
    )

    assert captured.get("discovery") is False
    assert captured.get("discovery_timeout") == 1.5


# --------------------------------------------------------------------------
# data-directory failures must not abort the scan (fix 3b)
#
# get_app_data_dir() used to raise PermissionError while being evaluated as an
# argument to attach_file_handler, so the process died before any message and
# before port validation ran.
# --------------------------------------------------------------------------
def _make_platform_dir_unwritable(monkeypatch, workdir):
    """Point platformdirs at a path that cannot be created, and contain ~."""
    import platformdirs
    from pathlib import Path

    blocker = workdir / "blocked"
    blocker.write_text("not a directory", encoding="utf-8")
    monkeypatch.setattr(
        platformdirs, "user_data_dir", lambda name, **kwargs: str(blocker / "SecAppliance")
    )
    monkeypatch.setattr(Path, "home", staticmethod(lambda: workdir / "home"))


def test_get_app_data_dir_falls_back_instead_of_raising(monkeypatch, workdir, caplog):
    import logging

    import main as main_module

    _make_platform_dir_unwritable(monkeypatch, workdir)

    with caplog.at_level(logging.WARNING, logger="secappliance"):
        resolved = main_module.get_app_data_dir()

    assert resolved == workdir / "home" / ".secappliance"
    assert resolved.is_dir()
    warnings = " ".join(r.getMessage() for r in caplog.records if r.levelno == logging.WARNING)
    assert ".secappliance" in warnings, warnings


def test_invalid_port_reports_one_error_when_data_dir_unwritable(monkeypatch, workdir):
    """Argument validation must run before any filesystem access."""
    _make_platform_dir_unwritable(monkeypatch, workdir)

    result, captured = _invoke(["-t", "127.0.0.1", "-p", "99999"], monkeypatch)

    assert result.exit_code == 1
    errors = _error_lines(captured)
    assert len(errors) == 1, errors
    # The failure came from port validation, not from the data directory.
    assert "Invalid port '99999'" in errors[0]


def _writable_data_dir(monkeypatch, workdir):
    """Point the platform data dir at a writable directory in the test workspace."""
    import platformdirs

    monkeypatch.setattr(platformdirs, "user_data_dir", lambda name, **kwargs: str(workdir / "data"))


def _clear_file_handlers(log):
    import logging

    for handler in list(log.handlers):
        if isinstance(handler, logging.FileHandler):
            log.removeHandler(handler)
            handler.close()


@pytest.mark.parametrize(
    "extra_args,expected_level_name",
    [([], "INFO"), (["-v"], "DEBUG")],
)
def test_file_handler_level_follows_verbose(monkeypatch, workdir, extra_args, expected_level_name):
    """-v must set the log file handler to DEBUG; without it, INFO."""
    import logging

    import main as main_module

    _writable_data_dir(monkeypatch, workdir)

    class _BoomDB:
        """Fails fast so the test never scans; attach_file_handler already ran."""

        def __init__(self, *args, **kwargs):
            pass

        async def connect(self):
            raise RuntimeError("boom")

        async def initialize_tables(self):
            pass

        async def close(self):
            pass

    monkeypatch.setattr(main_module, "DatabaseManager", _BoomDB)

    args = ["-t", "127.0.0.1", "-p", "80", "-o", str(workdir / "out")] + extra_args
    try:
        _invoke(args, monkeypatch)
        handlers = [h for h in main_module.logger.handlers if isinstance(h, logging.FileHandler)]
        assert handlers, "no file handler was attached"
        assert handlers[-1].level == getattr(logging, expected_level_name)
    finally:
        _clear_file_handlers(main_module.logger)


def test_writability_probe_leaves_no_junk_file(monkeypatch, workdir):
    import main as main_module

    _writable_data_dir(monkeypatch, workdir)

    resolved = main_module.get_app_data_dir()

    assert resolved == workdir / "data"
    assert list(resolved.iterdir()) == [], "the write probe must clean up after itself"


@pytest.mark.skipif(__import__("os").name == "nt", reason="POSIX permission bits only")
def test_fallback_dir_is_created_with_mode_0700(monkeypatch, workdir, caplog):
    """The last-resort temp directory is owner-only on POSIX."""
    import logging
    import stat
    from pathlib import Path

    import platformdirs

    import main as main_module

    blocker = workdir / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    # Both normal candidates fail, forcing the temp-directory fallback.
    monkeypatch.setattr(platformdirs, "user_data_dir", lambda name, **kwargs: str(blocker / "d"))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: blocker / "home"))
    monkeypatch.setattr(main_module.tempfile, "gettempdir", lambda: str(workdir / "temp"))

    with caplog.at_level(logging.WARNING, logger="secappliance"):
        resolved = main_module.get_app_data_dir()

    # Row 7: unique mkdtemp fallback, never the predictable name.
    assert resolved.parent == workdir / "temp"
    assert resolved.name.startswith("SecAppliance-")
    assert stat.S_IMODE(resolved.stat().st_mode) & 0o777 == 0o700
    warnings = " ".join(r.getMessage() for r in caplog.records if r.levelno == logging.WARNING)
    assert "temporary location" in warnings, warnings