import os
import socket
import ssl
import struct
import threading
import time

import psycopg
import pytest

from .utils import (
    TLS_SUPPORT,
    WINDOWS,
    PortLock,
    wait_until,
)

AUTH_REQ_OK = 0
AUTH_REQ_PASSWORD = 3
AUTH_REQ_MD5 = 5
AUTH_REQ_SASL = 10
AUTH_REQ_SASL_CONT = 11
AUTH_REQ_SASL_FIN = 12

MAX_TOKEN = 65535 - 38


def _read_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


def _read_message(sock):
    msg_type = _read_exact(sock, 1)
    length = struct.unpack("!I", _read_exact(sock, 4))[0]
    return msg_type, _read_exact(sock, length - 4)


def _message(msg_type, payload):
    return msg_type + struct.pack("!I", len(payload) + 4) + payload


def _auth_request(code, extra=b""):
    return _message(b"R", struct.pack("!I", code) + extra)


def _error_response(message):
    payload = (
        b"S" + b"FATAL\0" + b"C" + b"28P01\0" + b"M" + message.encode() + b"\0" + b"\0"
    )
    return _message(b"E", payload)


class FakeBackend:
    """A small PostgreSQL protocol responder for backend authentication tests."""

    def __init__(
        self,
        cert_dir=None,
        mechanisms=("OAUTHBEARER",),
        result="ok",
        tls="reject",
        tls_ca="TestCA1",
        error_status="invalid_token",
        error_message="OAuth bearer authentication failed for user",
        malformed_list=False,
        close_during_send=False,
        accept_connections=True,
    ):
        self.cert_dir = cert_dir
        self.mechanisms = tuple(mechanisms)
        self.result = result
        self.tls = tls
        self.tls_ca = tls_ca
        self.error_status = error_status
        self.error_message = error_message
        self.malformed_list = malformed_list
        self.close_during_send = close_during_send
        self.accept_connections = accept_connections

        self.port_lock = PortLock()
        self.port = self.port_lock.port
        self._listen_sock = None
        self._thread = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._connections = []

        self.startup_parameters = []
        self.initial_responses = []
        self.sasl_responses = []
        self.password_messages = []
        self.errors = []

    def start(self):
        self._listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listen_sock.bind(("127.0.0.1", self.port))
        self._listen_sock.listen(16)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._listen_sock is not None:
            try:
                self._listen_sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self._listen_sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)
        for connection in self._connections:
            try:
                connection.close()
            except OSError:
                pass
        self.port_lock.release()

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._listen_sock.accept()
            except OSError:
                return
            with self._lock:
                self._connections.append(conn)
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _wrap_tls(self, sock):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(
            self.cert_dir / self.tls_ca / "sites" / "01-localhost.crt",
            self.cert_dir / self.tls_ca / "sites" / "01-localhost.key",
        )
        return context.wrap_socket(sock, server_side=True)

    def _handle(self, sock):
        try:
            sock.settimeout(10)
            startup, sock = self._read_startup(sock)
            if startup is None:
                return
            self._record_startup(startup)

            if self.result == "trust_ok":
                sock.sendall(_auth_request(AUTH_REQ_OK))
                self._serve_queries(sock)
                return

            if self.result == "password":
                sock.sendall(_auth_request(AUTH_REQ_PASSWORD))
                self._read_password_message(sock)
                return

            if self.result == "md5":
                sock.sendall(_auth_request(AUTH_REQ_MD5, b"abcd"))
                self._read_password_message(sock)
                return

            sock.sendall(self._sasl_request())

            if self.close_during_send:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
                try:
                    sock.recv(16)
                except OSError:
                    pass
                return

            if self.result == "no_response":
                return

            if self.result in ("ok", "error", "final", "continue_after_error"):
                msg_type, body = _read_message(sock)
                if msg_type != b"p":
                    raise AssertionError(
                        f"expected SASLInitialResponse, got {msg_type!r}"
                    )
                mech, response = self._parse_initial_response(body)
                with self._lock:
                    self.initial_responses.append((mech, response))

                if self.result == "ok":
                    sock.sendall(_auth_request(AUTH_REQ_OK))
                    self._send_startup_complete(sock)
                    self._serve_queries(sock)
                elif self.result == "error":
                    self._send_error_challenge(sock)
                elif self.result == "continue_after_error":
                    self._send_error_challenge(sock, send_error=False)
                    sock.sendall(
                        _auth_request(
                            AUTH_REQ_SASL_CONT,
                            b'{"status":"invalid_token"}',
                        )
                    )
                    time.sleep(0.2)
                elif self.result == "final":
                    sock.sendall(_auth_request(AUTH_REQ_SASL_FIN))
                    time.sleep(0.2)
        except (EOFError, OSError, ssl.SSLError):
            pass
        except Exception as exc:  # noqa: BLE001 - reported by the test
            with self._lock:
                self.errors.append(exc)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _read_startup(self, sock):
        length = struct.unpack("!I", _read_exact(sock, 4))[0]
        body = _read_exact(sock, length - 4)
        if length == 8 and struct.unpack("!I", body)[0] == 80877103:
            if self.tls == "accept":
                sock.sendall(b"S")
                sock = self._wrap_tls(sock)
            else:
                sock.sendall(b"N")
            length = struct.unpack("!I", _read_exact(sock, 4))[0]
            body = _read_exact(sock, length - 4)
        return body, sock

    def _record_startup(self, body):
        parts = body[4:].split(b"\0")
        params = {}
        for i in range(0, len(parts) - 1, 2):
            if parts[i]:
                params[parts[i].decode()] = parts[i + 1].decode()
        with self._lock:
            self.startup_parameters.append(params)

    def _sasl_request(self):
        if self.malformed_list:
            return _auth_request(AUTH_REQ_SASL, b"OAUTHBEARER\0")
        payload = b"".join(m.encode() + b"\0" for m in self.mechanisms) + b"\0"
        return _auth_request(AUTH_REQ_SASL, payload)

    def _parse_initial_response(self, body):
        mech, rest = body.split(b"\0", 1)
        response_len = struct.unpack("!I", rest[:4])[0]
        response = rest[4 : 4 + response_len]
        if len(rest) != 4 + response_len:
            raise AssertionError("unexpected trailing data in SASLInitialResponse")
        return mech, response

    def _read_password_message(self, sock):
        try:
            msg_type, body = _read_message(sock)
        except EOFError:
            return
        with self._lock:
            self.password_messages.append((msg_type, body))

    def _send_error_challenge(self, sock, send_error=True):
        challenge = (
            f'{{"status":"{self.error_status}",'
            '"openid-configuration":"https://issuer.example/.well-known/openid-configuration",'
            '"scope":"pgbouncer"}'
        )
        sock.sendall(_auth_request(AUTH_REQ_SASL_CONT, challenge.encode()))
        msg_type, body = _read_message(sock)
        if msg_type != b"p":
            raise AssertionError(f"expected SASLResponse, got {msg_type!r}")
        with self._lock:
            self.sasl_responses.append(body)
        if send_error:
            sock.sendall(_error_response(self.error_message))

    def _send_startup_complete(self, sock):
        sock.sendall(_message(b"S", b"server_version\0" + b"18.0\0"))
        sock.sendall(_message(b"S", b"client_encoding\0" + b"UTF8\0"))
        sock.sendall(_message(b"S", b"DateStyle\0" + b"ISO, MDY\0"))
        sock.sendall(_message(b"S", b"integer_datetimes\0" + b"on\0"))
        sock.sendall(_message(b"S", b"standard_conforming_strings\0" + b"on\0"))
        sock.sendall(_message(b"K", struct.pack("!II", 1, 2)))
        sock.sendall(_message(b"Z", b"I"))

    def _serve_queries(self, sock):
        while not self._stop.is_set():
            try:
                msg_type, body = _read_message(sock)
            except EOFError:
                return
            if msg_type == b"X":
                return
            if msg_type == b"Q":
                query = body[:-1].decode("utf-8", "replace")
                if query.strip() == "":
                    sock.sendall(_message(b"I", b""))
                else:
                    sock.sendall(_message(b"C", b"SELECT 1\0"))
                sock.sendall(_message(b"Z", b"I"))
            elif msg_type in (b"S", b"H"):
                sock.sendall(_message(b"Z", b"I"))


@pytest.fixture
def fake_backend(cert_dir):
    servers = []

    def create(**kwargs):
        kwargs.setdefault("cert_dir", cert_dir)
        server = FakeBackend(**kwargs).start()
        servers.append(server)
        return server

    yield create

    for server in servers:
        server.stop()


def _config(bouncer, db_lines="", settings=""):
    config = bouncer.ini_path.read_text()
    config = config.replace("\n[users]", "\n" + db_lines + "\n[users]", 1)
    return config.rstrip() + "\n" + settings + "\n"


def _write_token(path, token):
    if isinstance(token, str):
        token = token.encode()
    path.write_bytes(token)


def _replace_token(path, token):
    if isinstance(token, str):
        token = token.encode()
    tmp = path.with_name(path.name + ".new")
    tmp.write_bytes(token)
    os.replace(tmp, path)


def _oauth_db(name, fake, token_path, extra="", user="oauthuser"):
    user_param = f"user={user} " if user else ""
    return (
        f"{name} = host=127.0.0.1 port={fake.port} dbname=postgres "
        f"{user_param}oauth_token_file={token_path} {extra}\n"
    )


OAUTH_SETTINGS = """
server_oauth_allow_cleartext = 1
server_login_retry = 1
"""


def test_oauthbearer_negotiation_and_reuse(bouncer, fake_backend, tmp_path):
    counter = 0

    def next_id():
        nonlocal counter
        counter += 1
        return counter

    fake = fake_backend(mechanisms=("SCRAM-SHA-256", "OAUTHBEARER"))
    token = "test-token.abc-123_~+/" + str(next_id()) + "="
    token_path = tmp_path / "token"
    _write_token(token_path, token + "\n")

    config = _config(
        bouncer,
        _oauth_db("oauthdb", fake, token_path),
        OAUTH_SETTINGS,
    )

    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthdb", user="bouncer")
        bouncer.test(dbname="oauthdb", user="bouncer")
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.initial_responses == [
        (
            b"OAUTHBEARER",
            b"n,,\x01auth=Bearer " + token.encode() + b"\x01\x01",
        )
    ]
    assert fake.errors == []


def test_oauthbearer_only_mechanism(bouncer, fake_backend, tmp_path):
    fake = fake_backend(mechanisms=("OAUTHBEARER",))
    token_path = tmp_path / "token"
    _write_token(token_path, "only-token")

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.initial_responses[0][0] == b"OAUTHBEARER"


def test_oauthbearer_not_offered(bouncer, fake_backend, tmp_path):
    fake = fake_backend(mechanisms=("SCRAM-SHA-256",))
    token_path = tmp_path / "token"
    _write_token(token_path, "some-token")

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with (
        bouncer.run_with_config(config),
        pytest.raises(psycopg.OperationalError, match="does not offer OAUTHBEARER"),
    ):
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.initial_responses == []


def test_oauthbearer_malformed_mechanism_list(bouncer, fake_backend, tmp_path):
    fake = fake_backend(malformed_list=True)
    token_path = tmp_path / "token"
    _write_token(token_path, "some-token")

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with (
        bouncer.run_with_config(config),
        bouncer.log_contains("failed to answer authreq"),
        pytest.raises(psycopg.OperationalError),
    ):
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.initial_responses == []


def test_oauthbearer_error_challenge(bouncer, fake_backend, tmp_path):
    fake = fake_backend(result="error", error_status="invalid_token")
    token = "rejected-token-value"
    token_path = tmp_path / "token"
    _write_token(token_path, token)

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with (
        bouncer.run_with_config(config),
        bouncer.log_contains('status "invalid_token"'),
        pytest.raises(psycopg.OperationalError, match="OAuth authentication failed"),
    ):
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.sasl_responses == [b"\x01"]
    assert token not in bouncer.log_path.read_text()


def test_oauthbearer_unexpected_final(bouncer, fake_backend, tmp_path):
    fake = fake_backend(result="final")
    token_path = tmp_path / "token"
    _write_token(token_path, "some-token")

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with (
        bouncer.run_with_config(config),
        bouncer.log_contains("unexpected AuthenticationSASLFinal"),
        pytest.raises(psycopg.OperationalError),
    ):
        bouncer.test(dbname="oauthdb", user="bouncer")


def test_oauthbearer_second_challenge_after_error(bouncer, fake_backend, tmp_path):
    fake = fake_backend(result="continue_after_error")
    token_path = tmp_path / "token"
    _write_token(token_path, "some-token")

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with (
        bouncer.run_with_config(config),
        bouncer.log_contains(
            "second AuthenticationSASLContinue after the OAuth error challenge"
        ),
        pytest.raises(psycopg.OperationalError),
    ):
        bouncer.test(dbname="oauthdb", user="bouncer")


def test_oauthbearer_no_password_fallback(bouncer, fake_backend, tmp_path):
    for result in ("password", "md5"):
        fake = fake_backend(result=result)
        token_path = tmp_path / f"token-{result}"
        _write_token(token_path, "some-token")
        config = _config(
            bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS
        )
        with (
            bouncer.run_with_config(config),
            pytest.raises(
                psycopg.OperationalError,
                match="server requested password authentication",
            ),
        ):
            bouncer.test(dbname="oauthdb", user="bouncer")

        assert fake.password_messages == []
        assert fake.initial_responses == []


def test_oauthbearer_rejects_trust(bouncer, fake_backend, tmp_path):
    fake = fake_backend(result="trust_ok")
    token_path = tmp_path / "token"
    _write_token(token_path, "some-token")

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with (
        bouncer.run_with_config(config),
        pytest.raises(psycopg.OperationalError, match="did not use OAUTHBEARER"),
    ):
        bouncer.test(dbname="oauthdb", user="bouncer")


def test_oauthbearer_cleartext_requires_opt_in(bouncer, fake_backend, tmp_path):
    fake = fake_backend()
    token_path = tmp_path / "token"
    _write_token(token_path, "some-token")

    config = _config(
        bouncer,
        _oauth_db("oauthdb", fake, token_path),
        "server_login_retry = 1\n",
    )
    with (
        bouncer.run_with_config(config),
        pytest.raises(
            psycopg.OperationalError,
            match="OAuth requires an encrypted backend connection",
        ),
    ):
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.initial_responses == []


def test_oauthbearer_cleartext_opt_in_after_tls_fallback(
    bouncer, fake_backend, tmp_path
):
    fake = fake_backend(tls="reject")
    token_path = tmp_path / "token"
    _write_token(token_path, "some-token")

    config = _config(
        bouncer,
        _oauth_db("oauthdb", fake, token_path),
        "server_tls_sslmode = prefer\n" + OAUTH_SETTINGS,
    )
    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.initial_responses


@pytest.mark.skipif(not TLS_SUPPORT, reason="pgbouncer is built without TLS support")
def test_oauthbearer_over_tls(bouncer, fake_backend, tmp_path, cert_dir):
    fake = fake_backend(tls="accept")
    token_path = tmp_path / "token"
    _write_token(token_path, "tls-token")

    config = _config(
        bouncer,
        _oauth_db("oauthdb", fake, token_path),
        f"""
server_tls_sslmode = verify-ca
server_tls_ca_file = {cert_dir / "TestCA1" / "ca.crt"}
server_login_retry = 1
""",
    )
    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.initial_responses[0][1].endswith(b"tls-token\x01\x01")


@pytest.mark.skipif(not TLS_SUPPORT, reason="pgbouncer is built without TLS support")
def test_oauthbearer_tls_failure_does_not_fall_back(bouncer, fake_backend, tmp_path):
    fake = fake_backend(tls="reject")
    token_path = tmp_path / "token"
    _write_token(token_path, "some-token")

    config = _config(
        bouncer,
        _oauth_db("oauthdb", fake, token_path),
        "server_tls_sslmode = require\n" + "server_login_retry = 1\n",
    )
    with bouncer.run_with_config(config), pytest.raises(psycopg.OperationalError):
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.initial_responses == []


@pytest.mark.parametrize(
    "content,reason",
    [
        (b"valid-token\n", None),
        (b"valid-token\r\n", None),
        (b"valid-token", None),
        (b"", "token is empty"),
        (b"\n", "token is empty"),
        (b"valid!token", "not a valid RFC 6750 bearer token"),
        (b"valid token", "not a valid RFC 6750 bearer token"),
        (b"valid\ttoken", "not a valid RFC 6750 bearer token"),
        (b"valid\x01token", "not a valid RFC 6750 bearer token"),
        (b"valid\x00token", "not a valid RFC 6750 bearer token"),
        (b"valid\xfftoken", "not a valid RFC 6750 bearer token"),
        (b"a" * MAX_TOKEN, None),
        (b"a" * MAX_TOKEN + b"\n", None),
        (b"x" * (MAX_TOKEN + 1), "larger than the token size limit"),
    ],
)
def test_oauthbearer_token_file_validation(
    bouncer, fake_backend, tmp_path, content, reason
):
    fake = fake_backend()
    token_path = tmp_path / "token"
    token_path.write_bytes(content)

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with bouncer.run_with_config(config):
        if reason is None:
            bouncer.test(dbname="oauthdb", user="bouncer")
            assert fake.initial_responses[-1] == (
                b"OAUTHBEARER",
                b"n,,\x01auth=Bearer " + content.rstrip(b"\r\n") + b"\x01\x01",
            )
        else:
            with (
                bouncer.log_contains(reason),
                pytest.raises(
                    psycopg.OperationalError,
                    match="OAuth token is not available",
                ),
            ):
                bouncer.test(dbname="oauthdb", user="bouncer")
            assert fake.initial_responses == []


def test_oauthbearer_missing_token_file(bouncer, fake_backend, tmp_path):
    fake = fake_backend()
    token_path = tmp_path / "does-not-exist"

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with (
        bouncer.run_with_config(config),
        bouncer.log_contains("cannot read OAuth token file"),
        pytest.raises(psycopg.OperationalError, match="OAuth token is not available"),
    ):
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.initial_responses == []


@pytest.mark.skipif(WINDOWS, reason="directory semantics differ on Windows")
def test_oauthbearer_token_file_is_a_directory(bouncer, fake_backend, tmp_path):
    fake = fake_backend()
    token_path = tmp_path / "token-dir"
    token_path.mkdir()

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with (
        bouncer.run_with_config(config),
        bouncer.log_contains("not a regular file"),
        pytest.raises(psycopg.OperationalError, match="OAuth token is not available"),
    ):
        bouncer.test(dbname="oauthdb", user="bouncer")


@pytest.mark.skipif(WINDOWS, reason="POSIX file permissions are required")
def test_oauthbearer_token_file_permission_denied(bouncer, fake_backend, tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root can read a file with mode 000")

    fake = fake_backend()
    token_path = tmp_path / "token"
    _write_token(token_path, "some-token")
    token_path.chmod(0)

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with (
        bouncer.run_with_config(config),
        bouncer.log_contains("Permission denied"),
        pytest.raises(psycopg.OperationalError, match="OAuth token is not available"),
    ):
        bouncer.test(dbname="oauthdb", user="bouncer")
    token_path.chmod(0o600)


def test_oauthbearer_recovery_after_missing_token(bouncer, fake_backend, tmp_path):
    fake = fake_backend()
    token_path = tmp_path / "token"

    config = _config(
        bouncer,
        _oauth_db("oauthdb", fake, token_path),
        "server_login_retry = 1\n" + OAUTH_SETTINGS,
    )
    with bouncer.run_with_config(config):
        with pytest.raises(
            psycopg.OperationalError, match="OAuth token is not available"
        ):
            bouncer.test(dbname="oauthdb", user="bouncer")

        _write_token(token_path, "recovered-token")
        for _ in wait_until("OAuth token file becomes valid"):
            try:
                bouncer.test(dbname="oauthdb", user="bouncer")
                break
            except psycopg.OperationalError:
                time.sleep(0.2)
        else:
            pytest.fail("PgBouncer did not recover after the token file appeared")

    assert fake.initial_responses[0][1].endswith(b"recovered-token\x01\x01")


def test_oauthbearer_token_rotation_affects_new_connections(
    bouncer, fake_backend, tmp_path
):
    fake = fake_backend()
    token_path = tmp_path / "token"
    _write_token(token_path, "token-one")

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthdb", user="bouncer")
        assert len(fake.initial_responses) == 1

        _replace_token(token_path, "token-two")
        bouncer.test(dbname="oauthdb", user="bouncer")
        assert len(fake.initial_responses) == 1, (
            "an existing backend connection must stay usable after token rotation"
        )

        bouncer.admin("RECONNECT oauthdb")
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert len(fake.initial_responses) == 2
    assert fake.initial_responses[1][1].endswith(b"token-two\x01\x01")


@pytest.mark.skipif(WINDOWS, reason="symlinks require privileges on Windows")
def test_oauthbearer_projected_volume_symlink_rotation(bouncer, fake_backend, tmp_path):
    fake = fake_backend()
    mount = tmp_path / "mount"
    mount.mkdir()
    data1 = tmp_path / "data1"
    data2 = tmp_path / "data2"
    data1.mkdir()
    data2.mkdir()
    _write_token(data1 / "token", "projected-one")
    _write_token(data2 / "token", "projected-two")

    (mount / "..data").symlink_to(data1)
    (mount / "token").symlink_to("..data/token")
    token_path = mount / "token"

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthdb", user="bouncer")

        tmp_link = mount / "..data_tmp"
        tmp_link.symlink_to(data2)
        os.replace(tmp_link, mount / "..data")

        bouncer.admin("RECONNECT oauthdb")
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.initial_responses[0][1].endswith(b"projected-one\x01\x01")
    assert fake.initial_responses[1][1].endswith(b"projected-two\x01\x01")


def test_oauthbearer_token_not_logged(bouncer, fake_backend, tmp_path):
    fake = fake_backend()
    token = "super-secret-bearer-token"
    token_path = tmp_path / "token"
    _write_token(token_path, token)

    config = _config(
        bouncer,
        _oauth_db("oauthdb", fake, token_path),
        OAUTH_SETTINGS + "verbose = 2\n",
    )
    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthdb", user="bouncer")
        admin_output = "\n".join(
            "\t".join(str(value) for value in row)
            for row in bouncer.admin("SHOW DATABASES")
        )
        admin_output += "\n" + "\n".join(
            "\t".join(str(value) for value in row)
            for row in bouncer.admin("SHOW CONFIG")
        )

    log = bouncer.log_path.read_text()
    assert token not in log
    assert token not in admin_output


def test_oauthbearer_multiple_databases_and_token_files(
    bouncer, fake_backend, tmp_path
):
    fake_one = fake_backend()
    fake_two = fake_backend()
    token_one = tmp_path / "token-one"
    token_two = tmp_path / "token-two"
    _write_token(token_one, "shared-one")
    _write_token(token_two, "different-two")

    db_lines = (
        _oauth_db("oauth1", fake_one, token_one)
        + _oauth_db("oauth2", fake_two, token_one)
        + _oauth_db("oauth3", fake_two, token_two)
    )
    config = _config(bouncer, db_lines, OAUTH_SETTINGS)
    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauth1", user="bouncer")
        bouncer.test(dbname="oauth2", user="bouncer")
        bouncer.test(dbname="oauth3", user="bouncer")

    assert fake_one.initial_responses[0][1].endswith(b"shared-one\x01\x01")
    assert fake_two.initial_responses[0][1].endswith(b"shared-one\x01\x01")
    assert fake_two.initial_responses[1][1].endswith(b"different-two\x01\x01")


def test_oauthbearer_forced_backend_user(bouncer, fake_backend, tmp_path):
    fake = fake_backend()
    token_path = tmp_path / "token"
    _write_token(token_path, "forced-user-token")

    db = _oauth_db(
        "oauthdb", fake, token_path, extra="user=forced_oauth_user", user=None
    )
    config = _config(bouncer, db, OAUTH_SETTINGS)
    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.startup_parameters[0]["user"] == "forced_oauth_user"


@pytest.mark.parametrize("pool_mode", ["session", "transaction", "statement"])
def test_oauthbearer_pool_modes(bouncer, fake_backend, tmp_path, pool_mode):
    fake = fake_backend()
    token_path = tmp_path / "token"
    _write_token(token_path, "pool-mode-token")
    db = _oauth_db("oauthdb", fake, token_path, extra=f"pool_mode={pool_mode}")

    config = _config(bouncer, db, OAUTH_SETTINGS)
    with bouncer.run_with_config(config):
        for _ in range(3):
            bouncer.test(dbname="oauthdb", user="bouncer")

    assert len(fake.initial_responses) == 1


def test_oauthbearer_and_password_database_coexist(bouncer, fake_backend, tmp_path):
    fake = fake_backend()
    token_path = tmp_path / "token"
    _write_token(token_path, "mixed-token")

    db_lines = (
        _oauth_db("oauthdb", fake, token_path)
        + f"pwdb = host=127.0.0.1 port={bouncer.pg.port} dbname=p4 user=puser1 password=foo\n"
    )
    config = _config(bouncer, db_lines, OAUTH_SETTINGS)
    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthdb", user="bouncer")
        bouncer.test(dbname="pwdb", user="bouncer")

    assert len(fake.initial_responses) == 1


def test_oauthbearer_reload_identical_keeps_connection(bouncer, fake_backend, tmp_path):
    fake = fake_backend()
    token_path = tmp_path / "token"
    _write_token(token_path, "reload-token")
    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)

    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthdb", user="bouncer")
        bouncer.admin("RELOAD")
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert len(fake.initial_responses) == 1


def test_oauthbearer_reload_changes_token_file(bouncer, fake_backend, tmp_path):
    fake = fake_backend()
    token_one = tmp_path / "token-one"
    token_two = tmp_path / "token-two"
    _write_token(token_one, "path-one")
    _write_token(token_two, "path-two")

    with bouncer.run_with_config(
        _config(bouncer, _oauth_db("oauthdb", fake, token_one), OAUTH_SETTINGS)
    ):
        bouncer.test(dbname="oauthdb", user="bouncer")

        with bouncer.run_with_config(
            _config(bouncer, _oauth_db("oauthdb", fake, token_two), OAUTH_SETTINGS)
        ):
            bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.initial_responses[0][1].endswith(b"path-one\x01\x01")
    assert fake.initial_responses[1][1].endswith(b"path-two\x01\x01")


def test_oauthbearer_switch_from_password_to_oauth_and_back(
    bouncer, fake_backend, tmp_path
):
    fake = fake_backend()
    token_path = tmp_path / "token"
    _write_token(token_path, "switch-token")
    password_db = (
        f"switchdb = host=127.0.0.1 port={bouncer.pg.port} "
        f"dbname=p4 user=puser1 password=foo\n"
    )
    oauth_db = _oauth_db("switchdb", fake, token_path)

    with bouncer.run_with_config(_config(bouncer, password_db, OAUTH_SETTINGS)):
        bouncer.test(dbname="switchdb", user="bouncer")

    with bouncer.run_with_config(_config(bouncer, oauth_db, OAUTH_SETTINGS)):
        bouncer.test(dbname="switchdb", user="bouncer")

    with bouncer.run_with_config(_config(bouncer, password_db, OAUTH_SETTINGS)):
        bouncer.test(dbname="switchdb", user="bouncer")

    assert len(fake.initial_responses) == 1


def test_oauthbearer_rejects_password_in_database_config(
    bouncer, fake_backend, tmp_path
):
    fake = fake_backend()
    token_path = tmp_path / "token"
    _write_token(token_path, "some-token")
    db = _oauth_db("oauthdb", fake, token_path, extra="password=also-set")

    with (
        pytest.raises(psycopg.Error),
        bouncer.run_with_config(_config(bouncer, db, OAUTH_SETTINGS)),
    ):
        pass

    assert "oauth_token_file and password" in bouncer.log_path.read_text()
    assert fake.initial_responses == []


def test_oauthbearer_cleartext_policy_reload(bouncer, fake_backend, tmp_path):
    fake = fake_backend()
    token_path = tmp_path / "token"
    _write_token(token_path, "policy-token")
    db = _oauth_db("oauthdb", fake, token_path)

    with bouncer.run_with_config(_config(bouncer, db, "server_login_retry = 1\n")):
        with pytest.raises(
            psycopg.OperationalError,
            match="OAuth requires an encrypted backend connection",
        ):
            bouncer.test(dbname="oauthdb", user="bouncer")

        with bouncer.run_with_config(_config(bouncer, db, OAUTH_SETTINGS)):
            bouncer.test(dbname="oauthdb", user="bouncer")

    assert len(fake.initial_responses) == 1


def test_oauthbearer_database_removal(bouncer, fake_backend, tmp_path):
    fake = fake_backend()
    token_path = tmp_path / "token"
    _write_token(token_path, "removed-token")
    db = _oauth_db("oauthdb", fake, token_path)

    with bouncer.run_with_config(_config(bouncer, db, OAUTH_SETTINGS)):
        bouncer.test(dbname="oauthdb", user="bouncer")

        base_config = (
            bouncer.original_ini_contents.rstrip() + "\n" + OAUTH_SETTINGS + "\n"
        )
        with (
            bouncer.log_contains("dropping database 'oauthdb'"),
            bouncer.run_with_config(base_config),
            pytest.raises(psycopg.OperationalError),
        ):
            bouncer.test(dbname="oauthdb", user="bouncer")


def test_oauthbearer_concurrent_authentication_attempts(
    bouncer, fake_backend, tmp_path
):
    fake = fake_backend()
    token_path = tmp_path / "token"
    _write_token(token_path, "concurrent-token")
    db = _oauth_db("oauthdb", fake, token_path, extra="pool_size=5 pool_mode=session")

    config = _config(bouncer, db, OAUTH_SETTINGS)
    with (
        bouncer.run_with_config(config),
        bouncer.conn(dbname="oauthdb", user="bouncer") as first,
        bouncer.conn(dbname="oauthdb", user="bouncer") as second,
    ):
        first.execute(";")
        second.execute(";")

    assert len(fake.initial_responses) == 2
    for _, response in fake.initial_responses:
        assert response == b"n,,\x01auth=Bearer concurrent-token\x01\x01"


def test_oauthbearer_error_status_is_not_reflected(bouncer, fake_backend, tmp_path):
    token = "secret-token-in-error-status"
    fake = fake_backend(result="error", error_status=token)
    token_path = tmp_path / "token"
    _write_token(token_path, token)

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with bouncer.run_with_config(config), pytest.raises(psycopg.OperationalError):
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert token not in bouncer.log_path.read_text()


def test_oauthbearer_rejects_password_in_autodb_config(bouncer, tmp_path):
    token_path = tmp_path / "token"
    _write_token(token_path, "some-token")
    autodb = (
        "* = host=127.0.0.1 dbname=postgres user=oauthuser "
        f"oauth_token_file={token_path} password=also-set\n"
    )

    with (
        pytest.raises(psycopg.Error),
        bouncer.run_with_config(_config(bouncer, autodb, OAUTH_SETTINGS)),
    ):
        pass

    assert "oauth_token_file and password" in bouncer.log_path.read_text()


@pytest.mark.skipif(not TLS_SUPPORT, reason="pgbouncer is built without TLS support")
def test_oauthbearer_tls_certificate_failure(bouncer, fake_backend, tmp_path, cert_dir):
    fake = fake_backend(tls="accept", tls_ca="TestCA2")
    token_path = tmp_path / "token"
    _write_token(token_path, "untrusted-tls-token")

    config = _config(
        bouncer,
        _oauth_db("oauthdb", fake, token_path),
        f"""
server_tls_sslmode = verify-ca
server_tls_ca_file = {cert_dir / "TestCA1" / "ca.crt"}
server_login_retry = 1
""",
    )
    with bouncer.run_with_config(config), pytest.raises(psycopg.OperationalError):
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.initial_responses == []


def test_oauthbearer_non_forced_backend_user(bouncer, fake_backend, tmp_path):
    fake = fake_backend()
    token_path = tmp_path / "token"
    _write_token(token_path, "pooled-user-token")

    db = _oauth_db("oauthdb", fake, token_path, user=None)
    config = _config(bouncer, db, OAUTH_SETTINGS)
    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthdb", user="bouncer")

    assert fake.startup_parameters[0]["user"] == "bouncer"


def test_oauthbearer_error_response_does_not_leak_token(
    bouncer, fake_backend, tmp_path
):
    token = "token-in-final-error-response"
    fake = fake_backend(result="error", error_message=token)
    token_path = tmp_path / "token"
    _write_token(token_path, token)

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with bouncer.run_with_config(config):
        with pytest.raises(psycopg.OperationalError) as exc_info:
            bouncer.test(dbname="oauthdb", user="bouncer")

        assert token not in str(exc_info.value)

    assert token not in bouncer.log_path.read_text()


def test_oauthbearer_replication_error_does_not_leak_token(
    bouncer, fake_backend, tmp_path
):
    token = "token-in-replication-error"
    fake = fake_backend(result="error", error_message=token)
    token_path = tmp_path / "token"
    _write_token(token_path, token)

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with bouncer.run_with_config(config), pytest.raises(psycopg.OperationalError):
        bouncer.sql(
            "IDENTIFY_SYSTEM",
            dbname="oauthdb",
            user="bouncer",
            replication="database",
        )

    assert token not in bouncer.log_path.read_text()


def test_oauthbearer_replication_missing_token_does_not_disconnect_twice(
    bouncer, fake_backend, tmp_path
):
    fake = fake_backend()
    token_path = tmp_path / "does-not-exist"

    config = _config(bouncer, _oauth_db("oauthdb", fake, token_path), OAUTH_SETTINGS)
    with bouncer.run_with_config(config):
        with pytest.raises(psycopg.OperationalError):
            bouncer.sql(
                "IDENTIFY_SYSTEM",
                dbname="oauthdb",
                user="bouncer",
                replication="database",
            )

        assert bouncer.admin_value("show version").startswith("PgBouncer")


def test_oauthbearer_backend_closes_during_queued_send(bouncer, fake_backend, tmp_path):
    fake = fake_backend(close_during_send=True)
    token_path = tmp_path / "token"
    _write_token(token_path, "a" * MAX_TOKEN)

    config = _config(
        bouncer,
        _oauth_db("oauthdb", fake, token_path),
        "tcp_socket_buffer = 1024\n" + OAUTH_SETTINGS,
    )
    with bouncer.run_with_config(config):
        with pytest.raises(psycopg.OperationalError):
            bouncer.test(dbname="oauthdb", user="bouncer")

        assert bouncer.admin_value("show version").startswith("PgBouncer")
