"""Version parsing, comparison and affected-range matching.

Banner versions are messy: ``7.2p2`` (OpenSSH portable), ``1.1.1k``
(OpenSSL letter releases), ``2.4.52-1ubuntu4.7`` (distro packaging),
``1.0.0-rc1`` (pre-releases). Comparing them as text, or on the first two
components, both misses real matches and invents false ones, so every
CVE layer (offline signatures and online records) compares through here.

Ordering rules (CVE-01):
- numeric components compare numerically, missing components are 0
  (``5.5`` < ``5.5.52``, ``2.4.49`` > ``2.4.9``);
- a trailing letter/patch suffix makes a version newer than the bare
  release (``1.1.1k`` > ``1.1.1``, ``7.2p2`` > ``7.2``) and suffixes
  compare by their number when present (``7.2p2`` < ``7.2p10``);
- pre-release suffixes sort before the release, attached or after
  ``-``/``~`` (``1.0beta2`` < ``1.0-rc1`` < ``1.0``, ``1.0~rc1`` < ``1.0``,
  ``1.0.0-alpha.2`` < ``1.0.0-alpha.10``). A pre-release is never equal
  to the final release it precedes;
- distro packaging after ``-`` is ignored (``2.4.52-1ubuntu4.7`` ==
  ``2.4.52`` upstream, ``1.0-1.el9`` == ``1.0``), as is ``+build``
  metadata (``1.0+build5`` == ``1.0``). Backported fixes are therefore
  invisible to banner matching; reports say so (medium confidence);
- an unrecognized ``-suffix`` is ambiguous: it is neither invented into
  final-release equality nor treated as packaging. It sorts before the
  bare release, distinct from other suffixes, and matching layers that
  support confidence downgrade such matches (see
  :func:`classify_version_suffix`).
"""

import re
from typing import Optional, Tuple

#: Pre-release words and their rank (lower = earlier). Keys are the
#: canonical spelling stored in the parsed form.
_PRERELEASE = {
    # Single letters are letter releases (OpenSSL 1.1.1a), not alpha/beta.
    "dev": 0, "snapshot": 0, "nightly": 0,
    "alpha": 1,
    "beta": 2, "milestone": 2,
    "pre": 3, "preview": 3, "ea": 3,
    "rc": 4, "cr": 4,
}

#: Canonical spelling for pre-release aliases with the same rank.
_PRERELEASE_CANONICAL = {"preview": "pre", "cr": "rc", "ea": "pre"}

#: Words that mean the final release itself (``1.0-final`` == ``1.0``).
_FINAL_WORDS = frozenset({"final", "release", "ga", "stable"})

#: Words that mean a patch level after the release (``1.0-p1`` > ``1.0``).
_PATCH_WORDS = frozenset({"p", "patch", "pl", "sp", "update", "hotfix"})

#: Distro/packaging words: a ``-suffix`` starting with one of these (or
#: with a digit, the Debian/RPM revision form) is packaging, not an
#: upstream version change.
_PACKAGING_WORDS = frozenset({
    "ubuntu", "debian", "deb", "el", "fc", "rhel", "centos", "fedora",
    "suse", "opensuse", "arch", "alpine", "gentoo", "mageia", "mandriva",
    "amazon", "amzn", "oracle", "rocky", "alma", "build", "rebuild",
    "pkg", "port", "freebsd", "openbsd", "netbsd",
})

# Stage ranks: pre-releases (rank - 6) < ambiguous (-1) < bare release
# (0) < letter/patch suffix (1).
_AMBIGUOUS_STAGE = -1

_BASE_RE = re.compile(
    r"^v?(\d+(?:\.\d+)*)([a-z]+)?(\d+)?(?:\.(\d+(?:\.\d+)*))?$",
    re.IGNORECASE,
)
_SUFFIX_WORD_RE = re.compile(
    r"^([a-z]+)(?:[._-]?(\d+(?:\.\d+)*))?", re.IGNORECASE)

#: A parsed version: (numeric components, stage rank, suffix text,
#: suffix numbers). Stage rank: pre-releases < ambiguous (-1) < bare
#: release (0) < letter/patch suffix (1).
ParsedVersion = Tuple[Tuple[int, ...], int, str, Tuple[int, ...]]


#: Longest digit run accepted in a version component (row 26): a
#: hostile 5000-digit Server header hit Python's int digit limit and
#: raised ValueError out of compare_versions.
_MAX_DIGITS = 18


def _numbers(text: Optional[str]) -> Tuple[int, ...]:
    """Parse ``2.10`` into ``(2, 10)``; trailing zeros carry no meaning."""
    if not text:
        return ()
    if any(len(part) > _MAX_DIGITS for part in text.split(".")):
        return ()
    values = tuple(int(part) for part in text.split("."))
    while values and values[-1] == 0:
        values = values[:-1]
    return values


def classify_version_suffix(suffix: Optional[str]) -> Optional[str]:
    """Classify a ``-``/``~``/``+`` suffix from a banner version.

    Returns ``"prerelease"``, ``"packaging"``, ``"build"``,
    ``"final"``, ``"patch"``, ``"ambiguous"``, or None when there is no
    suffix. Matching layers use this to keep pre-releases in the
    version, label packaging matches medium-confidence (possible
    backport), and downgrade ambiguous suffixes instead of inventing
    final-release equality.
    """
    if not suffix:
        return None
    text = str(suffix).strip()
    if not text:
        return None
    if text.startswith("+"):
        return "build"
    separator = text[0] if text[0] in "-~_" else "-"
    body = text[1:] if text[0] in "-~_" else text
    if not body:
        return "ambiguous"
    if separator == "~":
        # Debian tilde always sorts before the bare version, even for a
        # numeric or packaging-looking body (``1.0~1`` < ``1.0``).
        tilde_word = _SUFFIX_WORD_RE.match(body)
        if tilde_word and tilde_word.group(1).lower() in _PRERELEASE:
            return "prerelease"
        return "ambiguous"
    if body[0].isdigit():
        # Debian revision / RPM release: ``-1ubuntu4.7``, ``-1.el9``.
        return "packaging"
    word_match = _SUFFIX_WORD_RE.match(body)
    if not word_match:
        return "ambiguous"
    word = word_match.group(1).lower()
    if word in _PRERELEASE:
        return "prerelease"
    if word in _FINAL_WORDS:
        return "final"
    if word in _PATCH_WORDS:
        return "patch"
    if word in _PACKAGING_WORDS:
        return "packaging"
    return "ambiguous"


def parse_version(value) -> Optional[ParsedVersion]:
    """Parse a version string, or return None when it is not a version."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or len(text) > 128:
        return None
    if any(len(run) > _MAX_DIGITS
           for run in re.findall(r"\d+", text)):
        return None
    # +build metadata never changes ordering; a pre-release before the
    # "+" is preserved because only the build part is dropped.
    text = text.split("+", 1)[0]
    # Split the first -/~/_ suffix (the "_" form covers ``1.0_rc1``).
    base, separator, suffix_body = text, "", ""
    for index, char in enumerate(text):
        if char in "-~_" and index > 0:
            base, separator, suffix_body = (
                text[:index], char, text[index + 1:])
            break
    match = _BASE_RE.match(base)
    if not match:
        return None
    numbers = tuple(int(part) for part in match.group(1).split("."))
    attached = (match.group(2) or "").lower()
    attached_numbers = _numbers(
        ".".join(part for part in (match.group(3), match.group(4)) if part)
        if match.group(3) or match.group(4) else None)
    stage: int
    suffix: str
    suffix_numbers: Tuple[int, ...]
    if not attached:
        stage, suffix, suffix_numbers = 0, "", ()
    elif attached in _PRERELEASE:
        stage = _PRERELEASE[attached] - 6
        suffix = _PRERELEASE_CANONICAL.get(attached, attached)
        suffix_numbers = attached_numbers
    elif attached in _FINAL_WORDS:
        stage, suffix, suffix_numbers = 0, "", ()
    else:
        stage = 1  # letter/patch release after the bare version
        suffix, suffix_numbers = attached, attached_numbers

    if separator:
        kind = classify_version_suffix(separator + suffix_body)
        if kind in ("packaging", "build"):
            pass  # upstream version unchanged
        elif kind == "final" and stage == 0:
            pass
        elif kind == "prerelease":
            word_match = _SUFFIX_WORD_RE.match(suffix_body)
            word = word_match.group(1).lower() if word_match else ""
            # An attached pre-release already present (``1.0rc1-...``)
            # wins; the hyphenated part is then packaging detail.
            if stage >= 0:
                stage = _PRERELEASE[word] - 6
                suffix = _PRERELEASE_CANONICAL.get(word, word)
                suffix_numbers = _numbers(
                    word_match.group(2) if word_match else None)
        elif kind == "patch" and stage == 0:
            word_match = _SUFFIX_WORD_RE.match(suffix_body)
            stage = 1
            suffix = word_match.group(1).lower() if word_match else "p"
            suffix_numbers = _numbers(
                word_match.group(2) if word_match else None)
        elif stage == 0:
            # Ambiguous: distinct from, and before, the final release.
            stage = _AMBIGUOUS_STAGE
            suffix = suffix_body.lower()
            suffix_numbers = ()
    return (numbers, stage, suffix, suffix_numbers)


def _key(parsed: ParsedVersion, width: int):
    numbers, stage, suffix, suffix_numbers = parsed
    padded = numbers + (0,) * (width - len(numbers))
    return (padded, stage, suffix, suffix_numbers)


def compare_versions(a, b) -> Optional[int]:
    """Return -1/0/1 comparing two version strings, None if unparseable."""
    parsed_a, parsed_b = parse_version(a), parse_version(b)
    if parsed_a is None or parsed_b is None:
        return None
    width = max(len(parsed_a[0]), len(parsed_b[0]))
    key_a, key_b = _key(parsed_a, width), _key(parsed_b, width)
    return (key_a > key_b) - (key_a < key_b)


def version_in_range(version, affected) -> bool:
    """True when ``version`` falls inside an affected-range dict.

    Range keys (all optional): ``introduced`` (inclusive lower bound),
    ``fixed`` (exclusive upper bound), ``last_affected`` (inclusive upper
    bound). An unparseable version or bound never matches: unknown is
    reported as no match here and labelled by the caller, never guessed.
    """
    if parse_version(version) is None or not isinstance(affected, dict):
        return False
    introduced = affected.get("introduced")
    if introduced and compare_versions(version, introduced) in (None, -1):
        return False
    fixed = affected.get("fixed")
    if fixed and compare_versions(version, fixed) in (None, 0, 1):
        return False
    last = affected.get("last_affected")
    if last and compare_versions(version, last) in (None, 1):
        return False
    return bool(introduced or fixed or last)
