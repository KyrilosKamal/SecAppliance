"""Version parsing, comparison and affected-range matching.

Banner versions are messy: ``7.2p2`` (OpenSSH portable), ``1.1.1k``
(OpenSSL letter releases), ``2.4.52-1ubuntu4.7`` (distro packaging),
``1.0rc1`` (pre-releases). Comparing them as text, or on the first two
components, both misses real matches and invents false ones, so every
CVE layer (offline signatures and online records) compares through here.

Ordering rules:
- numeric components compare numerically, missing components are 0
  (``5.5`` < ``5.5.52``, ``2.4.49`` > ``2.4.9``);
- a trailing letter/patch suffix makes a version newer than the bare
  release (``1.1.1k`` > ``1.1.1``, ``7.2p2`` > ``7.2``) and suffixes
  compare by their number when present (``7.2p2`` < ``7.2p10``);
- pre-release suffixes sort before the release
  (``1.0beta2`` < ``1.0rc1`` < ``1.0``);
- distro packaging after ``-``/``+``/``~`` is ignored
  (``2.4.52-1ubuntu4.7`` == ``2.4.52`` upstream). Backported fixes are
  therefore invisible to banner matching; reports say so.
"""

import re
from typing import Optional, Tuple

#: Pre-release words and their rank (lower = earlier).
_PRERELEASE = {
    # Single letters are letter releases (OpenSSL 1.1.1a), not alpha/beta.
    "dev": 0, "alpha": 1, "beta": 2,
    "pre": 3, "preview": 3, "rc": 4,
}

_VERSION_RE = re.compile(
    r"^v?(\d+(?:\.\d+)*)([a-z]+)?(\d+)?(?:[-+~].*)?$", re.IGNORECASE
)

#: A parsed version: (numeric components, stage rank, suffix text, suffix num).
#: Stage rank: pre-releases < 0 < bare release (0) < letter/patch suffix (1).
ParsedVersion = Tuple[Tuple[int, ...], int, str, int]


def parse_version(value) -> Optional[ParsedVersion]:
    """Parse a version string, or return None when it is not a version."""
    if value is None:
        return None
    text = str(value).strip()
    match = _VERSION_RE.match(text)
    if not match:
        return None
    numbers = tuple(int(part) for part in match.group(1).split("."))
    suffix = (match.group(2) or "").lower()
    suffix_num = int(match.group(3)) if match.group(3) else 0
    if not suffix:
        stage = 0
    elif suffix in _PRERELEASE:
        stage = _PRERELEASE[suffix] - 5  # all pre-releases before release
    else:
        stage = 1  # letter/patch release after the bare version
    return (numbers, stage, suffix, suffix_num)


def _key(parsed: ParsedVersion, width: int):
    numbers, stage, suffix, suffix_num = parsed
    padded = numbers + (0,) * (width - len(numbers))
    return (padded, stage, suffix, suffix_num)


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
