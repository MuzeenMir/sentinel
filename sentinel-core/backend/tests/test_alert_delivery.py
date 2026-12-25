"""Each adapter against a stand-in server on this machine. Nothing leaves it."""

import hashlib
import hmac
import json
import logging
import os
import socket
import socketserver
import ssl
import sys
import threading
from datetime import datetime, timedelta, timezone
from email import message_from_bytes, policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from integrations import dispatcher, network, settings  # noqa: E402
from integrations.dispatcher import (  # noqa: E402
    DeliveryError,
    Rejected,
    build_adapter,
    format_cef,
    format_leef,
)

ALERT = {
    "type": "node_alert",
    "id": 7,
    "alert_id": "0b0c1f1e-0000-4000-8000-000000000007",
    "timestamp": "2026-12-24T10:00:00+00:00",
    "severity": "critical",
    "description": "reverse shell <!channel> & more",
    "program": "nc",
    "path": "/tmp/nc",
    "hostname": "web1",
    "chain": "Execution → Exfiltration",
}


_allowed = network.allowed


@pytest.fixture(autouse=True)
def _this_machine_is_fine(monkeypatch):
    monkeypatch.setattr(network, "allowed", lambda _host, _port: True)


def _serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


@pytest.fixture
def http():
    """Records what it is sent and answers with ``http.status``."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            server.seen.append((self.path, dict(self.headers), body))
            self.send_response(server.status)
            if server.status == 302:
                self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.seen, server.status = [], 200
    server.url = f"http://127.0.0.1:{_serve(server)}/secret-path"
    yield server
    server.shutdown()
    server.server_close()


def _closed_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# ── HTTP ─────────────────────────────────────────────────────────────


def test_slack_text_cannot_mention_or_link(http):
    build_adapter({"type": "slack", "url": http.url}).deliver(ALERT)
    ((_, _, body),) = http.seen
    sent = json.loads(body)
    assert "&lt;!channel&gt; &amp; more" in sent["text"]
    assert "<" not in sent["text"]
    assert sent["mrkdwn"] is False
    for part in ("[CRITICAL]", "web1", "nc (/tmp/nc)", "Exfiltration", "Alert: 7"):
        assert part in sent["text"]


def test_webhook_signs_the_bytes_it_sends_and_keeps_its_settings(http):
    headers = {"X-Team": "blue"}
    config = {"type": "webhook", "url": http.url, "secret": "k", "headers": headers}
    adapter = build_adapter(config)
    adapter.deliver(ALERT)
    adapter.deliver({**ALERT, "id": 8})
    for _, received, body in http.seen:
        expected = hmac.new(b"k", body, hashlib.sha256).hexdigest()
        assert received["X-Sentinel-Signature"] == expected
        assert received["X-Team"] == "blue"
        assert received["Content-Type"] == "application/json"
    assert headers == {"X-Team": "blue"}
    assert json.loads(http.seen[1][2])["event"]["id"] == 8


def test_siem_types_carry_the_time_of_the_alert(http):
    splunk = {"type": "siem_splunk", "hec_url": http.url, "hec_token": "t"}
    build_adapter(splunk).deliver(ALERT)
    build_adapter({"type": "siem_elastic", "elastic_url": http.url}).deliver(ALERT)
    splunk, elastic = (json.loads(body) for _, _, body in http.seen)
    assert splunk["time"] == datetime(2026, 12, 24, 10, tzinfo=timezone.utc).timestamp()
    assert elastic["@timestamp"] == ALERT["timestamp"]
    assert http.seen[1][0].endswith("/sentinel-events/_doc")


@pytest.mark.parametrize(
    "status, for_good",
    [(302, False), (400, True), (401, False), (403, False), (404, False)]
    + [(413, True), (422, True), (429, False), (500, False), (503, False)],
)
def test_a_refused_message_is_told_apart_from_an_outage(http, status, for_good):
    http.status = status
    with pytest.raises(DeliveryError, match=str(status)) as failure:
        build_adapter({"type": "slack", "url": http.url}).deliver(ALERT)
    assert isinstance(failure.value, Rejected) == for_good
    assert for_good or failure.value.answered
    assert len(http.seen) == 1  # redirects are not followed


def test_failures_do_not_reveal_the_address(caplog):
    caplog.set_level(logging.INFO)
    url = f"http://127.0.0.1:{_closed_port()}/services/SECRET"
    adapter = build_adapter({"type": "slack", "name": "chat", "url": url})
    assert adapter.send(ALERT) is False
    with pytest.raises(DeliveryError) as failure:
        adapter.deliver(ALERT)
    assert "could not be reached" in caplog.text
    assert "SECRET" not in caplog.text + str(failure.value)


def test_a_silent_server_does_not_hold_us(monkeypatch):
    monkeypatch.setattr(dispatcher, "TIMEOUT", 0.2)
    with socket.socket() as silent:
        silent.bind(("127.0.0.1", 0))
        silent.listen()
        port = silent.getsockname()[1]
        for config in (
            {"type": "webhook", "url": f"http://127.0.0.1:{port}", "timeout": 0.2},
            {
                "type": "email",
                "host": "127.0.0.1",
                "port": port,
                "sender": "a@example.com",
                "recipients": ["b@example.com"],
            },
        ):
            with pytest.raises(DeliveryError, match="in time|stopped answering"):
                build_adapter(config).deliver(ALERT)


# ── Mail ─────────────────────────────────────────────────────────────


@pytest.fixture
def certificate(tmp_path, monkeypatch):
    x509 = pytest.importorskip("cryptography.x509")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (tmp_path / "trusted.pem").write_bytes(pem)
    (tmp_path / "server.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + pem
    )
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "trusted.pem"))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "server.pem")
    return context


class _Smtp(socketserver.StreamRequestHandler):
    """Just enough of a mail server. It takes no mail unencrypted."""

    def handle(self):
        server, encrypted = self.server, self.server.implicit
        if encrypted:
            self._encrypt()
        self._say("220 test")
        while line := self.rfile.readline():
            verb = line.split()[0].upper()
            server.commands.append(line.strip().decode().upper())
            if verb == b"EHLO":
                offers = "AUTH PLAIN" if encrypted else server.offer
                self._say(f"250-localhost\r\n250 {offers}")
            elif verb == b"STARTTLS":
                self._say("220 go")
                self._encrypt()
                encrypted = True
            elif verb == b"AUTH":
                self._say("235 ok" if server.login_works else "535 no")
            elif verb in (b"MAIL", b"RCPT") and encrypted:
                self._say("250 ok")
            elif verb == b"DATA":
                self._say("354 go")
                data = b""
                while (line := self.rfile.readline()) != b".\r\n":
                    data += line
                server.mails.append(data)
                self._say(server.verdict)
            elif verb == b"QUIT":
                self._say(server.goodbye)
                return
            else:
                self._say("500 no")

    def _encrypt(self):
        self.connection = self.server.context.wrap_socket(self.request, True)
        self.rfile = self.connection.makefile("rb")

    def _say(self, text):
        self.connection.sendall(text.encode() + b"\r\n")


class _SmtpServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    implicit = False
    login_works = True
    offer = "STARTTLS"
    verdict = "250 ok"
    goodbye = "221 bye"

    def handle_error(self, request, client_address):
        pass  # a client that rejects the certificate hangs up


@pytest.fixture
def smtp(certificate):
    server = _SmtpServer(("127.0.0.1", 0), _Smtp)
    server.context, server.commands, server.mails = certificate, [], []
    server.config = {
        "type": "email",
        "host": "localhost",
        "port": _serve(server),
        "sender": "sentinel@example.com",
        "recipients": ["ops@example.com", "me@example.com"],
    }
    server.login = {**server.config, "username": "u", "password": "hunter2"}
    yield server
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("security", ["starttls", "tls"])
def test_mail_is_encrypted_and_signed_in(smtp, security):
    smtp.implicit = security == "tls"
    build_adapter({**smtp.login, "security": security}).deliver(ALERT)
    assert ("STARTTLS" in smtp.commands) == (security == "starttls")
    assert any(c.startswith("AUTH") for c in smtp.commands)
    (mail,) = smtp.mails
    message = message_from_bytes(mail, policy=policy.default)
    assert message["To"] == "ops@example.com, me@example.com"
    assert message["Message-ID"] == f"<{ALERT['alert_id']}@example.com>"
    assert "Program: nc (/tmp/nc)" in message.get_content()


def test_a_program_name_cannot_add_mail_headers(smtp):
    crafted = "x\r\nBcc: spy@example.com\r\n\r\nhello"
    build_adapter(smtp.config).deliver(
        {**ALERT, "description": crafted, "program": crafted, "alert_id": crafted}
    )
    message = message_from_bytes(smtp.mails[0], policy=policy.default)
    assert message["Bcc"] is None
    assert "Bcc: spy" in message["Subject"]
    assert sum(c.startswith("RCPT") for c in smtp.commands) == 2


def test_mail_needs_a_trusted_certificate(smtp, monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", os.devnull)
    with pytest.raises(DeliveryError, match="certificate"):
        build_adapter(smtp.config).deliver(ALERT)
    assert smtp.mails == []


def test_mail_is_not_sent_in_the_clear(smtp):
    smtp.offer = "SIZE"
    with pytest.raises(DeliveryError, match="encryption"):
        build_adapter(smtp.login).deliver(ALERT)
    assert not any(c.startswith(("AUTH", "MAIL")) for c in smtp.commands)


def test_a_refused_login_is_named_and_can_be_retried(smtp):
    smtp.login_works = False
    with pytest.raises(DeliveryError, match="login") as failure:
        build_adapter(smtp.login).deliver(ALERT)
    assert "hunter2" not in str(failure.value)
    assert not isinstance(failure.value, Rejected)


@pytest.mark.parametrize("verdict, for_good", [("554 no", True), ("451 later", False)])
def test_a_refused_mail_is_told_apart_from_a_busy_server(smtp, verdict, for_good):
    smtp.verdict = verdict
    with pytest.raises(DeliveryError) as failure:
        build_adapter(smtp.config).deliver(ALERT)
    assert isinstance(failure.value, Rejected) == for_good


def test_a_rude_goodbye_does_not_send_the_mail_again(smtp):
    smtp.goodbye = "451 no"
    build_adapter(smtp.config).deliver(ALERT)
    assert len(smtp.mails) == 1


# ── Syslog ───────────────────────────────────────────────────────────


def test_syslog_over_udp_is_one_cef_line():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(5)
        port = receiver.getsockname()[1]
        config = {"type": "syslog", "host": "127.0.0.1", "port": port}
        build_adapter({**config, "protocol": "udp"}).deliver(
            {**ALERT, "hostname": "web1 evil"}
        )
        line = receiver.recv(65535).decode()
    assert line.startswith("<82>Dec 24 10:00:00 web1-evil CEF:0|SENTINEL|")
    assert f"externalId={ALERT['alert_id']}" in line
    assert "rt=1798106400000" in line


def test_syslog_over_tcp_ends_each_message_with_one_line_break():
    received = []
    done = threading.Event()

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            received.append(self.rfile.read())
            done.set()

    with socketserver.TCPServer(("127.0.0.1", 0), Handler) as server:
        config = {
            "type": "syslog",
            "host": "127.0.0.1",
            "port": _serve(server),
        }
        build_adapter(config).deliver({**ALERT, "description": "a\nCEF:0|forged"})
        assert done.wait(5)
        server.shutdown()
    assert received[0].endswith(b"\n") and received[0].count(b"\n") == 1


def test_syslog_over_tcp_reports_a_dead_receiver():
    config = {
        "type": "syslog",
        "host": "127.0.0.1",
        "port": _closed_port(),
    }
    with pytest.raises(DeliveryError, match="reached"):
        build_adapter(config).deliver(ALERT)


def test_cef_and_leef_cannot_be_forged():
    crafted = "a|b\\c=d\r\nCEF:0|x\ttab\x1b[2J src=6.6.6.6"
    cef = format_cef({"type": "t|u", "description": crafted, "program": crafted})
    assert cef.isprintable()
    assert "|t\\|u|a\\|b\\\\c=d  CEF:0\\|x tab" in cef
    assert "sproc=a|b\\\\c\\=d\\nCEF:0|x tab" in cef
    assert " src=" not in cef.partition("|5|")[2]
    leef = format_leef({"type": "t|u", "description": crafted})
    assert "\n" not in leef and leef.count("\t") == 1 and "|t u|" in leef
    assert format_cef({"type": 3, "description": 4, "severity": []})


# ── Destinations ─────────────────────────────────────────────────────

ROUTES = """Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
eth0 00000000 010012AC 0003 0 0 0 00000000 0 0 0
eth0 000012AC 00000000 0001 0 0 0 0000FFFF 0 0 0
"""  # 172.18.0.0/16 with gateway 172.18.0.1, as /proc has it on x86 and arm
ROUTES6 = "0" * 32 + " 00 " + "0" * 32 + " 00 fd00" + "0" * 27 + "1 0 0 0 0 eth0\n"
ADDRESSES6 = "fd00" + "0" * 27 + "2 02 40 00 80 eth0\n"


@pytest.fixture
def container(tmp_path, monkeypatch):
    """Which names resolve to what, seen from inside a container."""
    for name, text in (
        ("route", ROUTES),
        ("ipv6_route", ROUTES6),
        ("if_inet6", ADDRESSES6),
    ):
        (tmp_path / name).write_text(text)
    monkeypatch.setattr(network, "_PROC", str(tmp_path))
    monkeypatch.setattr(network, "allowed", _allowed)
    names = {}
    real = socket.getaddrinfo

    def resolve(host, port, **kwargs):
        found = [real(a, port, **kwargs)[0] for a in names.get(host, [host])]
        return found

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    return names


@pytest.mark.parametrize(
    "address, allowed",
    [
        ("192.168.1.20", True),  # the LAN
        ("10.0.0.5", True),
        ("172.19.0.5", True),
        ("203.0.113.9", True),
        ("2001:db8::5", True),
        ("172.18.0.1", True),  # this host
        ("fd00::1", True),
        ("172.18.0.5", False),  # next to us: redis, postgres
        ("fd00::5", False),
        ("::ffff:172.18.0.5", False),
        ("127.0.0.1", False),
        ("127.0.0.11", False),  # the container's own name server
        ("2130706433", False),  # 127.0.0.1 in another spelling
        ("::1", False),
        ("::ffff:127.0.0.1", False),
        ("0.0.0.0", False),
        ("::", False),
        ("169.254.169.254", False),  # cloud credentials
        ("fe80::1", False),
        ("224.0.0.1", False),
    ],
)
def test_where_alerts_may_go(container, address, allowed):
    assert network.allowed(address, 514) is allowed


def test_every_address_of_a_name_counts(container):
    container["both.example"] = ["203.0.113.9", "172.18.0.5"]
    assert network.allowed("both.example", 443) is False


def test_nothing_is_sent_to_our_own_network(container, http):
    container["db.example"] = ["172.18.0.5"]
    mail = {"sender": "a@example.com", "recipients": ["b@example.com"]}
    for config in (
        {"type": "slack", "url": http.url},
        {"type": "webhook", "url": "http://db.example:6379/"},
        {"type": "syslog", "host": "db.example"},
        {"type": "syslog", "host": "db.example", "protocol": "udp"},
        {"type": "email", "host": "db.example", **mail},
    ):
        with pytest.raises(DeliveryError, match="own"):
            build_adapter(config).deliver(ALERT)
    assert http.seen == []


# ── Settings ─────────────────────────────────────────────────────────

MAIL = {
    "type": "email",
    "name": "mail",
    "host": "mail.example.com",
    "port": "587",
    "sender": "a@example.com",
    "recipients": "b@example.com, c@example.com",
}
HOOK = {"type": "webhook", "name": "x", "url": "https://h/"}
SNOW = {"type": "ticketing_servicenow", "name": "x", "username": "u", "password": "p"}


def test_valid_settings_are_normalised():
    config = settings.validate({**MAIL, "security": "", "username": ""})
    assert config == {
        **MAIL,
        "port": 587,
        "recipients": ["b@example.com", "c@example.com"],
        "min_severity": "high",
    }


@pytest.mark.parametrize(
    "wrong",
    [
        None,
        [],
        {"type": "carrier-pigeon", "name": "x"},
        {"type": ["slack"], "name": "x"},
        {"type": "slack", "name": "x"},
        {"type": "slack", "name": "x", "url": "http://hooks.example.com/a"},
        {**HOOK, "url": "file:///etc/passwd"},
        {**HOOK, "url": "https://"},
        {**HOOK, "url": "https://h:notaport/"},
        {**HOOK, "url": "https://user:pw@h/"},
        {**HOOK, "url": "https://h\\@evil.example/"},
        {**HOOK, "url": "https://evil.example\\.h/"},
        {**HOOK, "url": "https://h/\r\nX: y"},
        {**HOOK, "surprise": 1},
        {**HOOK, "name": "x\ny"},
        {**HOOK, "min_severity": "all"},
        {**HOOK, "headers": {"A": "b\nc"}},
        {"type": "syslog", "name": "x", "host": "h", "port": 70000},
        {"type": "syslog", "name": "x", "host": "h/../x"},
        {**MAIL, "sender": "a@example.com\nBcc: x@example.com"},
        {**MAIL, "recipients": ""},
        {**MAIL, "recipients": "b@example.com c@example.com"},
        {**MAIL, "security": "none"},
        {**MAIL, "username": "u"},
        {**SNOW, "instance": "evil.example/#"},
    ],
)
def test_wrong_settings_are_refused(wrong):
    with pytest.raises(settings.InvalidSettings):
        settings.validate(wrong)


def test_the_public_view_holds_no_secret():
    url = "https://hooks.example.com/services/SECRET?token=SECRET"
    config = settings.validate({"type": "slack", "name": "chat", "url": url})
    shown = settings.public({**config, "id": "1"})
    assert shown["destination"] == "hooks.example.com"
    assert "SECRET" not in str(shown)


@pytest.mark.parametrize(
    "url",
    [
        "https://a.example\\@b.example/",
        "https://a.example@b.example/",
        "https://a.example#@b.example/",
        "https://B%2eexample/x",
        "https://[2001:db8::1]:8443/x",
        "https://b\u00fccher.example/",
    ],
)
def test_the_host_shown_is_the_host_connected_to(url):
    """Old settings may hold addresses that are refused today."""
    import requests

    session = requests.Session()
    request = session.prepare_request(requests.Request("POST", url))
    adapter = session.get_adapter("https://")
    pool = adapter.get_connection_with_tls_context(request, True)
    shown = settings.destination({"type": "webhook", "url": url})
    assert shown == pool.host.strip("[]")


def test_every_type_can_be_set_up():
    assert set(settings.TYPES) == set(dispatcher.ADAPTER_REGISTRY)
