"""Network Error Logging policy parsing and deterministic report sampling.

The module parses NEL policy values, samples report decisions from a stable
hash of the request URL, and aggregates a batch of requests.
"""

from __future__ import annotations

from collections.abc import Mapping

NEL_HEADER = "nel"
DEFAULT_MAX_AGE = 86400

_FNV_OFFSET_BASIS = 2166136261
_FNV_PRIME = 16777619
_MASK32 = 0xFFFFFFFF

_FRACTION_KEYS = ("success_fraction", "failure_fraction")
_POLICY_KEYS = ("report_to", "max_age", "include_subdomains") + _FRACTION_KEYS


def _headers(headers):
    if headers is None:
        return {}
    if isinstance(headers, Mapping):
        entries = list(headers.items())
    elif isinstance(headers, (list, tuple)):
        entries = []
        for line in headers:
            if isinstance(line, str):
                if ":" not in line:
                    raise ValueError("invalid header")
                name, _, value = line.partition(":")
                entries.append((name, value))
            elif isinstance(line, (list, tuple)) and len(line) == 2:
                entries.append((line[0], line[1]))
            else:
                raise ValueError("invalid header")
    else:
        raise ValueError("invalid header")
    found = {}
    for name, value in entries:
        if not isinstance(name, str) or not isinstance(value, str):
            raise ValueError("invalid header")
        found.setdefault(name.strip().lower(), []).append(value.strip())
    return found


def _empty_policy():
    """Policy used when no NEL header is present: reports stay disabled."""
    return {
        "report_to": None,
        "max_age": 0,
        "include_subdomains": False,
        "success_fraction": 0.0,
        "failure_fraction": 1.0,
        "codes": [],
    }


def _parse_boolean(token):
    lowered = token.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    return None


def parse_nel(value):
    """Return the parsed NEL policy fields and their diagnostic codes."""
    if value is None:
        return _empty_policy()
    if not isinstance(value, str):
        raise ValueError("invalid policy")
    if not value.strip():
        return _empty_policy()

    fields = {
        "report_to": None,
        "max_age": DEFAULT_MAX_AGE,
        "include_subdomains": False,
        "success_fraction": 0.0,
        "failure_fraction": 1.0,
    }
    codes = []
    seen = set()
    invalid = False
    report_to_seen = False

    for part in value.split(","):
        item = part.strip()
        if not item:
            continue

        if "=" in item:
            name, _, raw = item.partition("=")
            key = name.strip().lower()
            token = raw.strip()
            if not key:
                codes.append("nel-invalid")
                invalid = True
                continue
            if key in seen:
                codes.append("duplicate-key")
                invalid = True
                continue
            seen.add(key)

            if key == "report_to":
                report_to_seen = True
                if len(token) < 2 or token[0] != '"' or token[-1] != '"':
                    codes.append("nel-invalid")
                    invalid = True
                    continue
                fields["report_to"] = token[1:-1]
            elif key == "max_age":
                if not (token.isascii() and token.isdigit()):
                    codes.append("nel-invalid")
                    invalid = True
                    continue
                fields["max_age"] = int(token)
            elif key in _FRACTION_KEYS:
                try:
                    number = float(token)
                except ValueError:
                    codes.append("nel-invalid")
                    invalid = True
                    continue
                if not 0.0 <= number <= 1.0:
                    codes.append("fraction-invalid")
                    continue
                fields[key] = number
            elif key == "include_subdomains":
                parsed = _parse_boolean(token)
                if parsed is None:
                    codes.append("nel-invalid")
                    invalid = True
                    continue
                fields["include_subdomains"] = parsed
            else:
                codes.append("unknown-key")
        else:
            key = item.lower()
            if key in seen:
                codes.append("duplicate-key")
                invalid = True
                continue
            seen.add(key)
            if key == "include_subdomains":
                fields["include_subdomains"] = True
            elif key in _POLICY_KEYS:
                codes.append("nel-invalid")
                invalid = True
            else:
                codes.append("unknown-key")

    if not report_to_seen:
        codes.append("report-to-missing")
        invalid = True
    if invalid:
        fields["max_age"] = 0

    return {
        "report_to": fields["report_to"],
        "max_age": fields["max_age"],
        "include_subdomains": fields["include_subdomains"],
        "success_fraction": fields["success_fraction"],
        "failure_fraction": fields["failure_fraction"],
        "codes": sorted(set(codes)),
    }


def sample_point(url):
    """Return the stable sampling point in [0, 1) for a request URL."""
    if not isinstance(url, str):
        raise ValueError("invalid url")
    digest = _FNV_OFFSET_BASIS
    for byte in url.encode("utf-8"):
        digest ^= byte
        digest = (digest * _FNV_PRIME) & _MASK32
    return (digest % 1000) / 1000.0


def should_report(policy, url, failed):
    """Return whether one request produces a NEL report."""
    if not isinstance(policy, Mapping):
        raise ValueError("invalid policy")
    if not isinstance(url, str):
        raise ValueError("invalid url")
    if policy.get("max_age", 0) <= 0:
        return False
    fraction = policy["failure_fraction"] if failed else policy["success_fraction"]
    if fraction <= 0.0:
        return False
    if fraction >= 1.0:
        return True
    return sample_point(url) < fraction


def audit(records):
    """Aggregate report decisions for a batch of requests."""
    reported = 0
    skipped = 0
    codes = []
    for record in records or ():
        if not isinstance(record, Mapping) or not isinstance(record.get("url"), str):
            raise ValueError("invalid record")
        values = _headers(record.get("headers")).get(NEL_HEADER, [])
        policy = parse_nel(values[0] if values else None)
        if should_report(policy, record["url"], bool(record.get("failed", False))):
            reported += 1
        else:
            skipped += 1
        for code in policy["codes"]:
            if code not in codes:
                codes.append(code)
    return {"reported": reported, "skipped": skipped, "codes": sorted(codes)}
