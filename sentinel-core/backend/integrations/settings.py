"""What each kind of integration needs, and how that is checked and shown."""

from __future__ import annotations

import re
from typing import Any, Callable, Optional

from urllib3.util import parse_url

from integrations.network import http_host

SEVERITIES = ("critical", "high", "medium", "low")
DEFAULT_MIN_SEVERITY = "high"

_ADDRESS_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+")
_HEADER_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
_MAX_TEXT = 2048
_MAX_RECIPIENTS = 20


class InvalidSettings(ValueError):
    """``problem`` is meant for whoever sent the settings."""

    def __init__(self, problem: str):
        super().__init__(problem)
        self.problem = problem


def levels(minimum: str) -> list[str]:
    """Every severity from the worst down to ``minimum``."""
    wanted = list(SEVERITIES[: SEVERITIES.index(minimum) + 1])
    return wanted + ["info"] if minimum == "low" else wanted


def worse(severity: str, other: Optional[str]) -> bool:
    """Whether ``severity`` is above ``other``, which may be none at all."""
    order = (*SEVERITIES, "info")
    return other not in order or order.index(severity) < order.index(other)


def at_least(severity: Any, minimum: str) -> bool:
    known = isinstance(severity, str) and severity.lower() in (*SEVERITIES, "info")
    return (severity.lower() if known else "medium") in levels(minimum)


def _secret(value: Any) -> str:
    if not isinstance(value, str) or len(value) > _MAX_TEXT or not value.isprintable():
        raise ValueError("must be plain text on one line")
    return value


def _text(value: Any) -> str:
    return _secret(value).strip()


def _matching(pattern: str, what: str) -> Callable[[Any], str]:
    def check(value: Any) -> str:
        if not re.fullmatch(pattern, _text(value)):
            raise ValueError(f"must be {what}")
        return _text(value)

    return check


def _url(*schemes: str) -> Callable[[Any], str]:
    def check(value: Any) -> str:
        value = _text(value)
        try:
            parts = parse_url(value)
            valid = parts.scheme in schemes and http_host(value) and parts.port != 0
        except ValueError:
            valid = False
        if not valid or " " in value:
            raise ValueError(f"must be an address starting with {schemes[0]}://")
        # Parsers disagree about these, and so about where the alerts would go.
        if "\\" in value or parts.auth is not None:
            raise ValueError(
                "must not hold a backslash, or a user name before the host"
            )
        return value

    return check


def _number(low: int, high: int) -> Callable[[Any], int]:
    def check(value: Any) -> int:
        if isinstance(value, bool) or not re.fullmatch(r"[0-9]{1,5}", str(value)):
            raise ValueError("must be a whole number")
        if not low <= int(value) <= high:
            raise ValueError(f"must be between {low} and {high}")
        return int(value)

    return check


def _choice(*options: str) -> Callable[[Any], str]:
    def check(value: Any) -> str:
        if value not in options:
            raise ValueError(f"must be one of: {', '.join(options)}")
        return value

    return check


def _flag(value: Any) -> bool:
    if not isinstance(value, bool):
        raise ValueError("must be true or false")
    return value


def _address(value: Any) -> str:
    value = _text(value)
    if len(value) > 254 or not _ADDRESS_RE.fullmatch(value):
        raise ValueError("must be an email address")
    return value


def _addresses(value: Any) -> list[str]:
    given = value.split(",") if isinstance(value, str) else value
    if not isinstance(given, list) or not 0 < len(given) <= _MAX_RECIPIENTS:
        raise ValueError(f"must be 1 to {_MAX_RECIPIENTS} email addresses")
    return [_address(one) for one in given]


def _headers(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or len(value) > 20:
        raise ValueError("must be a set of up to 20 header names and values")
    if not all(_HEADER_RE.fullmatch(name) for name in value):
        raise ValueError("has a header name that is not allowed")
    return {name: _text(content) for name, content in value.items()}


_web = _url("https", "http")
_host = _matching(r"[A-Za-z0-9_.:-]{1,253}", "a host name or address")
_index = _matching(r"[a-z0-9_][a-z0-9._-]{0,254}", "a valid index name")

# type -> (required settings, optional settings)
_Checks = dict[str, Callable[[Any], Any]]
TYPES: dict[str, tuple[_Checks, _Checks]] = {
    # The path of a Slack address is the credential, so never in the clear.
    "slack": ({"url": _url("https")}, {}),
    "email": (
        {"host": _host, "sender": _address, "recipients": _addresses},
        {
            "port": _number(1, 65535),
            "security": _choice("starttls", "tls"),
            "username": _text,
            "password": _secret,
        },
    ),
    "webhook": (
        {"url": _web},
        {"secret": _secret, "headers": _headers, "timeout": _number(1, 30)},
    ),
    "syslog": (
        {"host": _host},
        {"port": _number(1, 65535), "protocol": _choice("tcp", "udp")},
    ),
    "siem_splunk": (
        {"hec_url": _web, "hec_token": _text},
        {"index": _index, "sourcetype": _text, "verify_ssl": _flag},
    ),
    "siem_elastic": ({"elastic_url": _web}, {"api_key": _text, "index": _index}),
    "soar_xsoar": ({"xsoar_url": _web, "api_key": _text}, {}),
    "ticketing_servicenow": (
        {
            # It becomes part of the address, so it must not be able to change it.
            "instance": _matching(r"[A-Za-z0-9-]{1,63}", "the instance name only"),
            "username": _text,
            "password": _secret,
        },
        {"table": _matching(r"[A-Za-z0-9_]{1,80}", "a table name")},
    ),
    "ticketing_jira": (
        {
            "jira_url": _web,
            "email": _address,
            "api_token": _text,
            "project_key": _matching(r"[A-Za-z0-9_]{1,40}", "a project key"),
        },
        {},
    ),
}


def validate(data: Any) -> dict[str, Any]:
    """Checked settings for a new integration, without an id."""
    if not isinstance(data, dict):
        raise InvalidSettings("type and name required")
    kind = data.get("type")
    if not isinstance(kind, str) or kind not in TYPES:
        raise InvalidSettings(f"Unknown type. Available: {', '.join(TYPES)}")
    required, optional = TYPES[kind]
    base = {
        "name": _matching(r".{1,100}", "1 to 100 characters"),
        "min_severity": _choice(*SEVERITIES),
    }
    config: dict[str, Any] = {"type": kind, "min_severity": DEFAULT_MIN_SEVERITY}
    given = {k: v for k, v in data.items() if k != "type" and v not in ("", None)}
    for key in ("name", *required):
        if key not in given:
            raise InvalidSettings(f"{key} is required")
    checks = {**base, **required, **optional}
    for key, value in given.items():
        if key not in checks:
            raise InvalidSettings(f"Unknown setting. Available: {', '.join(checks)}")
        try:
            config[key] = checks[key](value)
        except ValueError as exc:
            raise InvalidSettings(f"{key} {exc}") from None
    if ("username" in config) != ("password" in config):
        raise InvalidSettings("username and password go together")
    return config


_URL_SETTINGS = ("url", "hec_url", "elastic_url", "xsoar_url", "jira_url")


def destination(config: dict[str, Any]) -> Optional[str]:
    """Where alerts go, without the parts of an address that can be secret."""
    if config.get("type") == "ticketing_servicenow":
        return f"{config.get('instance')}.service-now.com"
    if config.get("recipients"):
        return ", ".join(config["recipients"])
    if config.get("host"):
        return str(config["host"])
    for key in _URL_SETTINGS:
        if config.get(key):
            try:
                return http_host(str(config[key]))
            except ValueError:
                return None
    return None


def public(config: dict[str, Any]) -> dict[str, Any]:
    """The only view of an integration that may leave the service."""
    return {
        "id": config["id"],
        "name": config["name"],
        "type": config["type"],
        "min_severity": config["min_severity"],
        "destination": destination(config),
    }
