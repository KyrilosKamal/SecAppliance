import logging
import os
import sys
from pathlib import Path
from colorama import Fore, Style, init

# Initialize colorama
init(autoreset=True)

# Define colors for log levels
COLORS = {
    'DEBUG': Fore.CYAN,
    'INFO': Fore.GREEN,
    'WARNING': Fore.YELLOW,
    'ERROR': Fore.RED,
    'CRITICAL': Fore.RED + Style.BRIGHT,
}


def use_color(stream, environ=None) -> bool:
    """Return True when ANSI colours should be written to ``stream``.

    Args:
        stream: Output stream the handler writes to.
        environ: Mapping to consult for NO_COLOR; defaults to os.environ.

    Returns:
        False when NO_COLOR is set and non-empty, when the stream has no
        isatty(), or when isatty() returns False. True otherwise.
    """
    env = os.environ if environ is None else environ
    if env.get("NO_COLOR"):
        return False

    isatty = getattr(stream, "isatty", None)
    if not callable(isatty):
        return False
    try:
        return bool(isatty())
    except Exception:
        # A stream whose isatty() raises is not a terminal we can colour.
        return False


def sanitize_log_value(value) -> str:
    """Escape control characters in untrusted text headed for a log.

    Row 13: banners and remote stderr reached logs raw, so a hostile
    service could clear the operator's terminal (ANSI), forge log
    lines (CRLF), or hide text (OSC hyperlinks). Control characters
    become visible ``\\xNN`` escapes; the text itself stays readable.
    """
    out = []
    for char in str(value):
        code = ord(char)
        if char == "\t":
            out.append(char)
        elif code < 0x20 or 0x7F <= code <= 0x9F:
            out.append(f"\\x{code:02x}")
        elif (0x200B <= code <= 0x200F or 0x202A <= code <= 0x202E
              or 0x2066 <= code <= 0x2069 or code == 0xFEFF):
            # R5: bidi/zero-width can reorder or hide log text.
            out.append(f"\\u{code:04x}")
        else:
            out.append(char)
    return "".join(out)


class SanitizingFormatter(logging.Formatter):
    """Formatter that sanitizes the record message (row 13).

    Central, so every call site (banner, remote stderr, exception
    text) is covered without trusting each caller. The record is
    restored afterwards so a second handler never double-escapes;
    exception tracebacks keep their real newlines.
    """

    def format(self, record):
        original_msg, original_args = record.msg, record.args
        try:
            record.msg = sanitize_log_value(record.getMessage())
            record.args = ()
            return super().format(record)
        finally:
            record.msg, record.args = original_msg, original_args


class ColoredFormatter(SanitizingFormatter):
    """Formatter that colours log levels only for terminals.

    ANSI codes in a pipe or a file are noise, so the decision is taken per
    handler stream rather than unconditionally.
    """

    def __init__(self, *args, stream=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.stream = stream

    def format(self, record):
        log_message = super().format(record)
        if self.stream is None or not use_color(self.stream):
            return log_message
        return COLORS.get(record.levelname, '') + log_message + Style.RESET_ALL

LOG_FORMAT = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
LOG_DATE_FORMAT = '%Y-%m-%d %H:%M:%S'


def setup_logger(name: str = 'secappliance', level: int = logging.INFO) -> logging.Logger:
    """
    Set up a logger with colorized console output only.

    File logging is opt-in through attach_file_handler(), so importing this
    module never touches the file system (a read-only working directory must not
    break startup).

    Args:
        name: Logger name.
        level: Logging level.

    Returns:
        Configured logger instance.
    """
    logger = logging.getLogger(name)
    logger.setLevel(level)

    # Prevent adding multiple handlers if already configured
    if logger.handlers:
        return logger

    # Console handler with color; the formatter decides per stream whether ANSI
    # codes are appropriate.
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(level)
    console_handler.setFormatter(
        ColoredFormatter(fmt=LOG_FORMAT, datefmt=LOG_DATE_FORMAT, stream=console_handler.stream)
    )
    logger.addHandler(console_handler)

    return logger


def attach_file_handler(logger: logging.Logger, log_path: Path | str, level: int | None = None) -> bool:
    """
    Attach a plain file handler to an already configured logger.

    Any previous file handler is replaced, so this is safe to call repeatedly.
    A path that cannot be opened (read-only, permission denied) leaves the logger
    on console output and warns instead of raising.

    Args:
        logger: Logger to attach to.
        log_path: File to write to.
        level: Handler level; defaults to the logger's level.

    Returns:
        True if the handler was attached, False if file logging is unavailable.
    """
    for handler in list(logger.handlers):
        if isinstance(handler, logging.FileHandler):
            logger.removeHandler(handler)
            handler.close()

    path = Path(log_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name != "nt" and not path.exists():
            # Row 30: create owner-only from the first byte, no
            # umask window before the chmod below.
            os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
        file_handler = logging.FileHandler(path, encoding='utf-8')
    except OSError as exc:
        logger.warning(f"File logging disabled, writing to console only ({path}): {exc}")
        return False

    # DATA-01: the log can name targets/findings; owner-only on POSIX.
    try:
        from utils.fs_permissions import ensure_private_file

        ensure_private_file(path)
    except Exception:
        pass
    file_handler.setLevel(logger.level if level is None else level)
    file_handler.setFormatter(SanitizingFormatter(fmt=LOG_FORMAT, datefmt=LOG_DATE_FORMAT))
    logger.addHandler(file_handler)
    return True


# Default logger instance
logger = setup_logger()