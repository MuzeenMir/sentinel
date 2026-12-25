"""Adapters that hand a Sentinel event to another system.

An event is a dict with ``type``, ``severity``, ``description`` and
``timestamp``, and where known ``id``, ``alert_id``, ``hostname``, ``program``,
``path`` and ``chain``. An attack chain has ``steps``. A digest adds ``by_severity`` and ``examples``.

``deliver`` either succeeds or raises :class:`DeliveryError`. Errors from the
libraries underneath quote the address, and some addresses are secrets, so they
are never logged or passed on.
"""

import hashlib
import hmac
import json
import logging
import smtplib
import socket
import ssl
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import format_datetime
from typing import Any, Dict, List, Optional
from urllib.parse import quote

import requests

from integrations import network
from integrations.settings import DEFAULT_MIN_SEVERITY, at_least

logger = logging.getLogger(__name__)

TIMEOUT = 10
_NO_TLS = "no encrypted connection could be set up; check its certificate"


class DeliveryError(Exception):
    """Says what went wrong in words that hold no address and no secret.

    ``answered`` tells a receiver that is there but objects from an outage.
    """

    def __init__(self, problem: str, answered: bool = False):
        super().__init__(problem)
        self.problem = problem
        self.answered = answered


class Rejected(DeliveryError):
    """The receiver will never take this message, as opposed to not now."""


# ── Text ─────────────────────────────────────────────────────────────


def clean(value: Any, limit: int) -> str:
    """One bounded line. A process picks its own name and path, so either may
    hold line breaks, terminal codes or halves of characters."""
    text = str(value).encode("utf-8", "replace").decode("utf-8")
    return "".join(c if c.isprintable() else " " for c in text[:limit])


def _when(event: Dict[str, Any]) -> datetime:
    value = event.get("timestamp")
    try:
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value, timezone.utc)
        when = datetime.fromisoformat(str(value))
    except (ValueError, OverflowError, OSError):
        return datetime.now(timezone.utc)
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _title(event: Dict[str, Any], limit: int = 200) -> str:
    what = event.get("description") or event.get("type") or "security event"
    if event.get("type") == "attack_chain":
        what = f"Attack chain: {what}"
    severity = clean(event.get("severity") or "medium", 20).upper()
    return f"[{severity}] {clean(what, limit)}"


def _message(event: Dict[str, Any]) -> str:
    """The whole event as plain text, for people."""
    lines = [_title(event, 500), f"Time: {_when(event):%Y-%m-%d %H:%M:%S} UTC"]
    if event.get("hostname"):
        lines.append(f"Host: {clean(event['hostname'], 255)}")
    if event.get("program") or event.get("path"):
        path = f" ({clean(event['path'], 512)})" if event.get("path") else ""
        lines.append(f"Program: {clean(event.get('program') or '?', 64)}{path}")
    if event.get("chain"):
        lines.append(f"Attack chain: {clean(event['chain'], 200)}")
    if event.get("steps"):
        lines.append(f"Suspicious steps so far: {clean(event['steps'], 20)}")
    for example in event.get("examples") or []:
        lines.append(f"- {_title(example)} (alert {clean(example.get('id'), 80)})")
    if event.get("id"):
        kind = {"attack_chain": "Chain", "node_health": "Problem"}
        label = kind.get(str(event.get("type")), "Alert")
        lines.append(f"{label}: {clean(event['id'], 80)}")
    return "\n".join(lines)


# ── Adapters ─────────────────────────────────────────────────────────


def _check(host: str, port: int) -> None:
    try:
        allowed = network.allowed(host, port)
    except (OSError, ValueError):
        raise DeliveryError("its address could not be found") from None
    if not allowed:
        raise DeliveryError("its address is this machine's or Sentinel's own")


def _post(url: str, timeout: float = TIMEOUT, **kwargs: Any) -> None:
    try:
        host = network.http_host(url)
    except ValueError:
        raise DeliveryError("its settings cannot be used") from None
    _check(host, 443)
    try:
        # The answer's body is not needed, and could be endless.
        resp = requests.post(
            url, timeout=timeout, allow_redirects=False, stream=True, **kwargs
        )
        resp.close()
    except requests.exceptions.SSLError:
        problem = _NO_TLS
    except requests.exceptions.Timeout:
        problem = "it did not answer in time"
    except requests.exceptions.ConnectionError:
        problem = "it could not be reached"
    except (OSError, ValueError):  # which every other requests error is
        problem = "the request could not be made; check the settings"
    else:
        status = resp.status_code
        if 200 <= status < 300:
            return
        if status in (400, 413, 422):
            raise Rejected(f"it answered with status {status}")
        problem = f"it answered with status {status}"
        if 300 <= status < 400:
            problem += ", a redirect, which is not followed"
        elif status in (401, 403):
            problem += "; check the credentials"
        raise DeliveryError(problem, answered=True)
    raise DeliveryError(problem)


class IntegrationAdapter(ABC):
    """Base class for all integration adapters."""

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.name = config.get("name", "unnamed")
        self.type = config.get("type", "unknown")

    @abstractmethod
    def deliver(self, event: Dict[str, Any]) -> None:
        """Hand the event over, or raise DeliveryError."""

    def send(self, event: Dict[str, Any]) -> bool:
        """Like ``deliver``, but logs a failure and returns False."""
        try:
            self.deliver(event)
            return True
        except DeliveryError as exc:
            logger.error("Integration %s failed: %s", clean(self.name, 100), exc)
            return False

    def _need(self, *keys: str) -> List[Any]:
        values = [self.config.get(key) for key in keys]
        if not all(values):
            raise DeliveryError("its settings are incomplete")
        return values


class WebhookAdapter(IntegrationAdapter):
    """Generic HTTP webhook -- POSTs JSON events to a configured URL."""

    def deliver(self, event: Dict[str, Any]) -> None:
        (url,) = self._need("url")
        headers = {
            "Content-Type": "application/json",
            **(self.config.get("headers") or {}),
        }
        payload = {
            "source": "sentinel",
            "timestamp": datetime.now(timezone.utc).timestamp(),
            "event": event,
        }
        body = json.dumps(payload).encode()
        if self.config.get("secret"):
            headers["X-Sentinel-Signature"] = hmac.new(
                self.config["secret"].encode(), body, hashlib.sha256
            ).hexdigest()
        _post(
            url,
            data=body,
            headers=headers,
            timeout=self.config.get("timeout") or TIMEOUT,
        )


class SlackAdapter(IntegrationAdapter):
    """Slack incoming webhook."""

    def deliver(self, event: Dict[str, Any]) -> None:
        (url,) = self._need("url")
        # Unescaped, a program name could call a whole channel or fake a link.
        text = (
            _message(event)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        _post(
            url,
            json={
                "text": text,
                "mrkdwn": False,
                "unfurl_links": False,
                "unfurl_media": False,
            },
        )


class EmailAdapter(IntegrationAdapter):
    """Mail over an encrypted connection to a checked server."""

    def deliver(self, event: Dict[str, Any]) -> None:
        host, sender, recipients = self._need("host", "sender", "recipients")
        implicit_tls = self.config.get("security") == "tls"
        port = self.config.get("port") or (465 if implicit_tls else 587)
        message = EmailMessage()
        message["Subject"] = f"Sentinel: {_title(event)}"
        message["From"] = sender
        message["To"] = ", ".join(recipients)
        message["Date"] = format_datetime(datetime.now(timezone.utc))
        if event.get("alert_id"):
            # The same for a repeat, so that mail systems can drop it.
            domain = sender.rpartition("@")[2]
            message["Message-ID"] = f"<{clean(event['alert_id'], 80)}@{domain}>"
        message.set_content(_message(event) + "\n")

        _check(host, port)
        context = ssl.create_default_context()
        server: Optional[smtplib.SMTP] = None
        try:
            if implicit_tls:
                server = smtplib.SMTP_SSL(host, port, timeout=TIMEOUT, context=context)
            else:
                server = smtplib.SMTP(host, port, timeout=TIMEOUT)
                server.starttls(context=context)
            if self.config.get("username"):
                server.login(self.config["username"], self.config.get("password") or "")
            refused = server.send_message(message, sender, recipients)
        except ssl.SSLError:
            raise DeliveryError(_NO_TLS) from None
        except smtplib.SMTPAuthenticationError:
            raise DeliveryError("the mail server refused the login") from None
        except smtplib.SMTPNotSupportedError:
            raise DeliveryError(
                "the mail server does not offer encryption or login"
            ) from None
        except smtplib.SMTPDataError as exc:
            problem = "the mail server did not accept the message"
            permanent = exc.smtp_code >= 500
            kind = Rejected if permanent else DeliveryError
            raise kind(problem, answered=True) from None
        except (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused):
            raise DeliveryError("the mail server refused the addresses") from None
        except TimeoutError:
            raise DeliveryError("it did not answer in time") from None
        except (smtplib.SMTPConnectError, smtplib.SMTPServerDisconnected):
            raise DeliveryError("the mail server stopped answering") from None
        except smtplib.SMTPException:
            raise DeliveryError("the mail server refused the connection") from None
        except OSError:
            raise DeliveryError("it could not be reached") from None
        except ValueError:
            raise DeliveryError("its settings cannot be used") from None
        finally:
            if server is not None:
                _hang_up(server)
        if refused:
            logger.warning(
                "Integration %s: the mail server refused %d of %d recipients",
                clean(self.name, 100),
                len(refused),
                len(recipients),
            )


def _hang_up(server: smtplib.SMTP) -> None:
    # The mail is already accepted or not. An impolite goodbye must not turn it
    # into a failure, or it would be sent again.
    try:
        server.quit()
    except (smtplib.SMTPException, OSError):
        server.close()


class SyslogAdapter(IntegrationAdapter):
    """CEF over syslog, by TCP unless told otherwise. UDP gives no sign of whether anything arrived."""

    _LEVELS = {"critical": 2, "high": 3, "medium": 4, "low": 5}
    _AUTHPRIV = 10

    def deliver(self, event: Dict[str, Any]) -> None:
        (host,) = self._need("host")
        address = (host, self.config.get("port") or 514)
        line = self._line(event).encode("utf-8")
        _check(*address)
        try:
            if self.config.get("protocol") == "udp":
                family, kind, proto, _, target = socket.getaddrinfo(
                    *address, type=socket.SOCK_DGRAM
                )[0]
                with socket.socket(family, kind, proto) as conn:
                    conn.settimeout(TIMEOUT)
                    conn.sendto(line, target)
            else:
                with socket.create_connection(address, timeout=TIMEOUT) as conn:
                    conn.sendall(line + b"\n")
        except TimeoutError:
            raise DeliveryError("it did not answer in time") from None
        except (OSError, ValueError):
            raise DeliveryError("it could not be reached") from None

    def _line(self, event: Dict[str, Any]) -> str:
        """RFC 3164, which is the header the CEF format is defined with."""
        level = self._LEVELS.get(str(event.get("severity")), 4)
        when = _when(event)
        host = "".join(
            c if c.isascii() and (c.isalnum() or c in ".-") else "-"
            for c in clean(event.get("hostname") or "sentinel", 255)
        )
        stamp = f"{when:%b} {when.day:2d} {when:%H:%M:%S}"
        return f"<{self._AUTHPRIV * 8 + level}>{stamp} {host} {format_cef(event)}"


class SplunkHECAdapter(IntegrationAdapter):
    """Splunk HTTP Event Collector integration."""

    def deliver(self, event: Dict[str, Any]) -> None:
        url, token = self._need("hec_url", "hec_token")
        _post(
            url,
            json={
                "index": self.config.get("index", "sentinel"),
                "sourcetype": self.config.get("sourcetype", "sentinel:event"),
                "source": "sentinel",
                "event": event,
                "time": _when(event).timestamp(),
            },
            headers={"Authorization": f"Splunk {token}"},
            verify=self.config.get("verify_ssl", True),
        )


class ElasticSIEMAdapter(IntegrationAdapter):
    """Elasticsearch / Elastic SIEM integration."""

    def deliver(self, event: Dict[str, Any]) -> None:
        (url,) = self._need("elastic_url")
        index = self.config.get("index", "sentinel-events")
        headers = {}
        if self.config.get("api_key"):
            headers["Authorization"] = f"ApiKey {self.config['api_key']}"
        _post(
            f"{url.rstrip('/')}/{quote(index, safe='')}/_doc",
            json={
                "@timestamp": _when(event).isoformat(),
                "event": {"kind": "alert", "module": "sentinel"},
                **event,
            },
            headers=headers,
        )


class XSOARAdapter(IntegrationAdapter):
    """Palo Alto Cortex XSOAR incident creation."""

    def deliver(self, event: Dict[str, Any]) -> None:
        url, api_key = self._need("xsoar_url", "api_key")
        _post(
            f"{url.rstrip('/')}/incident",
            json={
                "name": f"SENTINEL: {_title(event)}",
                "type": "SENTINEL Alert",
                "severity": _map_severity_to_xsoar(event.get("severity", "medium")),
                "details": json.dumps(event),
                "createInvestigation": True,
            },
            headers={"Authorization": api_key},
        )


class ServiceNowAdapter(IntegrationAdapter):
    """ServiceNow incident table integration."""

    def deliver(self, event: Dict[str, Any]) -> None:
        instance, username = self._need("instance", "username")
        table = quote(self.config.get("table", "incident"), safe="")
        urgency = _map_severity_to_snow(event.get("severity", "medium"))
        _post(
            f"https://{instance}.service-now.com/api/now/table/{table}",
            json={
                "short_description": clean(f"SENTINEL: {_title(event)}", 160),
                "description": json.dumps(event, indent=2),
                "urgency": urgency,
                "impact": urgency,
                "category": "Security",
            },
            auth=(username, self.config.get("password") or ""),
            headers={"Accept": "application/json"},
        )


class JiraAdapter(IntegrationAdapter):
    """Jira Cloud / Server issue creation."""

    def deliver(self, event: Dict[str, Any]) -> None:
        url, email, api_token, project_key = self._need(
            "jira_url", "email", "api_token", "project_key"
        )
        severity = _map_severity_to_jira(event.get("severity", "medium"))
        _post(
            f"{url.rstrip('/')}/rest/api/2/issue",
            json={
                "fields": {
                    "project": {"key": project_key},
                    "summary": f"SENTINEL: {_title(event)}",
                    "description": json.dumps(event, indent=2),
                    "issuetype": {"name": "Bug"},
                    "priority": {"name": severity},
                }
            },
            auth=(email, api_token),
        )


ADAPTER_REGISTRY: Dict[str, type] = {
    "slack": SlackAdapter,
    "email": EmailAdapter,
    "webhook": WebhookAdapter,
    "syslog": SyslogAdapter,
    "siem_splunk": SplunkHECAdapter,
    "siem_elastic": ElasticSIEMAdapter,
    "soar_xsoar": XSOARAdapter,
    "ticketing_servicenow": ServiceNowAdapter,
    "ticketing_jira": JiraAdapter,
}


def build_adapter(config: Dict[str, Any]) -> IntegrationAdapter:
    adapter = ADAPTER_REGISTRY.get(config.get("type", ""))
    if adapter is None:
        raise DeliveryError("this type is not supported")
    return adapter(config)


def dispatch(configs: List[Dict[str, Any]], event: Dict[str, Any]) -> None:
    """Send one event, once, to every integration that wants its severity."""
    for config in configs:
        minimum = config.get("min_severity", DEFAULT_MIN_SEVERITY)
        if not at_least(event.get("severity"), minimum):
            continue
        try:
            build_adapter(config).send(event)
        except Exception as exc:  # noqa: BLE001 - the others still get theirs
            logger.error(
                "Integration %s failed: %s", config.get("id"), type(exc).__name__
            )


# ── Formats ──────────────────────────────────────────────────────────

_CEF_SEVERITY = {"low": 3, "medium": 5, "high": 7, "critical": 10}


def _cef_header(value: Any, limit: int) -> str:
    return clean(value, limit).replace("\\", "\\\\").replace("|", "\\|")


def _cef_value(value: Any, limit: int) -> str:
    text = str(value)[:limit].replace("\\", "\\\\").replace("=", "\\=")
    # The format has its own way to write a line break inside a value.
    text = text.replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\r")
    return clean(text, len(text))


def format_cef(event: Dict[str, Any]) -> str:
    """Format a SENTINEL event as CEF (Common Event Format) for SIEM ingestion."""
    sev = _CEF_SEVERITY.get(str(event.get("severity", "medium")), 5)
    fields = [
        ("src", event.get("source_ip"), 64),
        ("dst", event.get("dest_ip"), 64),
        ("externalId", event.get("alert_id") or event.get("id"), 80),
        ("dvchost", event.get("hostname"), 255),
        ("sproc", event.get("program"), 64),
        ("filePath", event.get("path"), 512),
        ("cs1Label", "attackChain" if event.get("chain") else None, 20),
        ("cs1", event.get("chain"), 200),
        ("msg", event.get("description"), 200),
    ]
    if event.get("timestamp"):
        fields.insert(0, ("rt", int(_when(event).timestamp() * 1000), 20))
    extension = " ".join(
        f"{key}={_cef_value(value, limit)}" for key, value, limit in fields if value
    )
    return (
        "CEF:0|SENTINEL|SecurityPlatform|1.0|"
        f"{_cef_header(event.get('type') or 'generic', 63)}|"
        f"{_cef_header(event.get('description') or 'Security Event', 100)}|"
        f"{sev}|{extension}"
    )


def format_leef(event: Dict[str, Any]) -> str:
    """Format a SENTINEL event as LEEF 2.0 (Log Event Extended Format) for IBM QRadar."""
    sev = _CEF_SEVERITY.get(str(event.get("severity", "medium")), 5)
    fields = [
        ("src", event.get("source_ip")),
        ("dst", event.get("dest_ip")),
        ("msg", event.get("description")),
        ("srcPort", event.get("source_port")),
        ("dstPort", event.get("dest_port")),
    ]
    # clean() also removes tabs, which would start a new attribute.
    attrs = [f"sev={sev}"] + [f"{k}={clean(v, 200)}" for k, v in fields if v]
    kind = clean(event.get("type") or "generic", 63).replace("|", " ")
    return f"LEEF:2.0|SENTINEL|SecurityPlatform|1.0|{kind}|" + "\t".join(attrs)


def _map_severity_to_xsoar(severity: Any) -> int:
    return {"low": 1, "medium": 2, "high": 3, "critical": 4}.get(
        str(severity).lower(), 2
    )


def _map_severity_to_snow(severity: Any) -> str:
    return {"low": "3", "medium": "2", "high": "1", "critical": "1"}.get(
        str(severity).lower(), "2"
    )


def _map_severity_to_jira(severity: Any) -> str:
    return {
        "low": "Low",
        "medium": "Medium",
        "high": "High",
        "critical": "Highest",
    }.get(str(severity).lower(), "Medium")
