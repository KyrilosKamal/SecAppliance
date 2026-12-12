"""Tests for utils.logger colour handling.

No real terminal is used: tty behaviour comes from fake streams, and all output
is captured in memory.
"""
import io
import logging

import pytest

from utils.logger import COLORS, LOG_DATE_FORMAT, LOG_FORMAT, ColoredFormatter, use_color

LEVELS = [logging.DEBUG, logging.INFO, logging.WARNING, logging.ERROR, logging.CRITICAL]


class FakeTTY(io.StringIO):
    """A stream that claims to be a terminal."""

    def isatty(self):
        return True


def _record(level, message="hello"):
    return logging.LogRecord(
        name="secappliance",
        level=level,
        pathname=__file__,
        lineno=1,
        msg=message,
        args=None,
        exc_info=None,
    )


def _formatter_for(stream):
    return ColoredFormatter(fmt=LOG_FORMAT, datefmt=LOG_DATE_FORMAT, stream=stream)


def _handler_for(stream):
    handler = logging.StreamHandler(stream)
    handler.setFormatter(_formatter_for(stream))
    return handler


# --------------------------------------------------------------------------
# use_color
# --------------------------------------------------------------------------
def test_use_color_true_for_a_tty():
    assert use_color(FakeTTY(), environ={}) is True


def test_use_color_false_for_a_string_buffer():
    assert use_color(io.StringIO(), environ={}) is False


def test_use_color_false_when_no_color_is_set():
    assert use_color(FakeTTY(), environ={"NO_COLOR": "1"}) is False


def test_use_color_true_when_no_color_is_empty():
    assert use_color(FakeTTY(), environ={"NO_COLOR": ""}) is True


def test_use_color_false_without_isatty():
    assert use_color(object(), environ={}) is False


# --------------------------------------------------------------------------
# formatter behaviour
# --------------------------------------------------------------------------
@pytest.mark.parametrize("level", LEVELS)
def test_no_ansi_codes_for_a_non_tty_stream(level):
    stream = io.StringIO()
    handler = _handler_for(stream)

    rendered = handler.format(_record(level))

    assert "\x1b[" not in rendered
    assert rendered.endswith("hello")


@pytest.mark.parametrize("level", LEVELS)
def test_ansi_codes_for_a_tty_stream(monkeypatch, level):
    # The ambient environment may set NO_COLOR (CI does); the formatter reads
    # os.environ, so clear it for this case.
    monkeypatch.delenv("NO_COLOR", raising=False)
    stream = FakeTTY()
    handler = _handler_for(stream)

    rendered = handler.format(_record(level))

    expected_colour = COLORS[logging.getLevelName(level)]
    assert expected_colour in rendered
    assert "\x1b[" in rendered


@pytest.mark.parametrize("level", LEVELS)
def test_no_ansi_when_no_color_is_set_even_on_a_tty(monkeypatch, level):
    monkeypatch.setenv("NO_COLOR", "1")
    stream = FakeTTY()
    handler = _handler_for(stream)

    rendered = handler.format(_record(level))

    assert "\x1b[" not in rendered


def test_handler_on_stringio_writes_plain_text():
    stream = io.StringIO()
    handler = _handler_for(stream)
    log = logging.getLogger("test_logger_plain")
    log.handlers = [handler]
    log.setLevel(logging.DEBUG)
    log.propagate = False

    log.info("a message")

    assert "\x1b[" not in stream.getvalue()
    assert "a message" in stream.getvalue()