import os
import platform
import shutil
import subprocess
import time

import psycopg
import pytest

from .utils import PG_MAJOR_VERSION, TEST_DIR, TLS_SUPPORT, WINDOWS, wait_until

pytestmark = pytest.mark.skipif(
    WINDOWS, reason="the test OAuth validator is built for POSIX shared libraries"
)

REQUIRE_VALIDATOR = os.environ.get("REQUIRE_OAUTH_VALIDATOR") == "1"
VALIDATOR_SOURCE = TEST_DIR / "oauth_validator" / "pgbouncer_test_validator.c"


def _missing_validator(message):
    if REQUIRE_VALIDATOR:
        pytest.fail(message)
    pytest.skip(message)


def _command_output(command):
    return subprocess.check_output(command, text=True).strip()


@pytest.fixture(scope="session")
def oauth_validator(tmp_path_factory):
    if PG_MAJOR_VERSION < 18:
        pytest.skip("OAuth authentication requires PostgreSQL 18 or later")

    pg_config = shutil.which("pg_config")
    if pg_config is None:
        _missing_validator("pg_config is not available")

    server_include = _command_output([pg_config, "--includedir-server"])
    client_include = _command_output([pg_config, "--includedir"])
    if not os.path.exists(os.path.join(server_include, "libpq", "oauth.h")):
        _missing_validator("PostgreSQL server headers are not installed")

    build_dir = tmp_path_factory.mktemp("oauth-validator")
    suffix = ".dylib" if platform.system() == "Darwin" else ".so"
    output = build_dir / f"pgbouncer_test_validator{suffix}"
    cc = os.environ.get("CC", "cc")

    command = [cc]
    if platform.system() == "Darwin":
        command += ["-bundle", "-undefined", "dynamic_lookup"]
    else:
        command += ["-shared", "-fPIC"]
    command += [f"-I{server_include}", f"-I{client_include}"]
    homebrew_include = "/opt/homebrew/include"
    if platform.system() == "Darwin" and os.path.isdir(homebrew_include):
        command.append(f"-I{homebrew_include}")
    krb5_include = "/opt/homebrew/opt/krb5/include"
    if platform.system() == "Darwin" and os.path.isdir(krb5_include):
        command.append(f"-I{krb5_include}")
    command += ["-o", str(output), str(VALIDATOR_SOURCE)]

    try:
        subprocess.run(command, check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        _missing_validator(f"cannot build the test OAuth validator: {detail}")

    return output


def _enable_oauth(pg, validator):
    pg.configure("oauth_validator_libraries = 'pgbouncer_test_validator'")
    pg.configure(f"dynamic_library_path = '$libdir:{validator.parent}'")
    pg.reload()


def _add_oauth_hba(pg, role, tls):
    kind = "hostssl" if tls else "host"
    rule = (
        f"{kind} all {role} 127.0.0.1/32 oauth "
        'issuer="https://issuer.example.test" scope="pgbouncer"\n'
    )
    content = pg.hba_path.read_text()
    pg.hba_path.write_text(rule + content)
    pg.reload()


def _write_token(path, token):
    path.write_text(token + "\n")


def _replace_token(path, token):
    tmp = path.with_name(path.name + ".new")
    tmp.write_text(token + "\n")
    os.replace(tmp, path)


def _config(bouncer, db_line, settings):
    config = bouncer.ini_path.read_text()
    config = config.replace("\n[users]", "\n" + db_line + "\n[users]", 1)
    return config.rstrip() + "\n" + settings + "\n"


@pytest.fixture
def oauth_pg_role(pg):
    pg.sql(
        "select pg_terminate_backend(pid) from pg_stat_activity "
        "where usename = 'oauthpg'"
    )
    pg.sql("drop role if exists oauthpg")
    pg.sql("create role oauthpg login")
    yield "oauthpg"
    pg.sql(
        "select pg_terminate_backend(pid) from pg_stat_activity "
        "where usename = 'oauthpg'"
    )
    pg.sql("drop role if exists oauthpg")


def _oauth_db(pg, token_path, user="oauthpg"):
    user_param = f"user={user} " if user else ""
    return (
        f"oauthpgdb = host=127.0.0.1 port={pg.port} dbname=postgres "
        f"{user_param}oauth_token_file={token_path}\n"
    )


def test_postgres_oauth_without_tls(
    pg, bouncer, oauth_validator, oauth_pg_role, tmp_path
):
    _enable_oauth(pg, oauth_validator)
    _add_oauth_hba(pg, oauth_pg_role, tls=False)

    token_path = tmp_path / "token"
    _write_token(token_path, "valid-non-tls-token")

    config = _config(
        bouncer,
        _oauth_db(pg, token_path),
        """
server_tls_sslmode = disable
server_oauth_allow_cleartext = 1
server_login_retry = 1
""",
    )

    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthpgdb", user="bouncer")
        assert (
            bouncer.sql_value("select current_user", dbname="oauthpgdb", user="bouncer")
            == "oauthpg"
        )


def test_postgres_oauth_rejects_cleartext_by_default(
    pg, bouncer, oauth_validator, oauth_pg_role, tmp_path
):
    _enable_oauth(pg, oauth_validator)
    _add_oauth_hba(pg, oauth_pg_role, tls=False)

    token_path = tmp_path / "token"
    _write_token(token_path, "valid-non-tls-token")

    config = _config(
        bouncer,
        _oauth_db(pg, token_path),
        """
server_tls_sslmode = disable
server_login_retry = 1
""",
    )

    with (
        bouncer.run_with_config(config),
        pytest.raises(
            psycopg.OperationalError,
            match="OAuth requires an encrypted backend connection",
        ),
    ):
        bouncer.test(dbname="oauthpgdb", user="bouncer")


@pytest.mark.skipif(not TLS_SUPPORT, reason="pgbouncer is built without TLS support")
def test_postgres_oauth_with_tls(
    pg, bouncer, oauth_validator, oauth_pg_role, tmp_path, cert_dir
):
    _enable_oauth(pg, oauth_validator)
    pg.configure("ssl = on")
    pg.configure(f"ssl_ca_file = '{cert_dir / 'TestCA1' / 'ca.crt'}'")
    pg.reload()
    _add_oauth_hba(pg, oauth_pg_role, tls=True)

    token_path = tmp_path / "token"
    _write_token(token_path, "valid-tls-token")

    config = _config(
        bouncer,
        _oauth_db(pg, token_path),
        f"""
server_tls_sslmode = verify-ca
server_tls_ca_file = {cert_dir / "TestCA1" / "ca.crt"}
server_oauth_allow_cleartext = 0
server_login_retry = 1
""",
    )

    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthpgdb", user="bouncer")
        assert (
            bouncer.sql_value("select current_user", dbname="oauthpgdb", user="bouncer")
            == "oauthpg"
        )


def test_postgres_oauth_token_rotation(
    pg, bouncer, oauth_validator, oauth_pg_role, tmp_path
):
    _enable_oauth(pg, oauth_validator)
    _add_oauth_hba(pg, oauth_pg_role, tls=False)

    token_path = tmp_path / "token"
    _write_token(token_path, "valid-first-token")

    config = _config(
        bouncer,
        _oauth_db(pg, token_path),
        """
server_tls_sslmode = disable
server_oauth_allow_cleartext = 1
server_login_retry = 1
""",
    )

    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthpgdb", user="bouncer")

        _replace_token(token_path, "invalid-second-token")
        bouncer.admin("RECONNECT oauthpgdb")

        with pytest.raises(
            psycopg.OperationalError, match="OAuth authentication failed"
        ):
            bouncer.test(dbname="oauthpgdb", user="bouncer")

        _replace_token(token_path, "valid-third-token")
        for _ in wait_until("PostgreSQL accepts the rotated OAuth token", timeout=10):
            try:
                bouncer.test(dbname="oauthpgdb", user="bouncer")
                break
            except psycopg.OperationalError:
                time.sleep(0.2)


def test_postgres_oauth_rejected_token_and_recovery(
    pg, bouncer, oauth_validator, oauth_pg_role, tmp_path
):
    _enable_oauth(pg, oauth_validator)
    _add_oauth_hba(pg, oauth_pg_role, tls=False)

    token_path = tmp_path / "token"
    _write_token(token_path, "invalid-token")

    config = _config(
        bouncer,
        _oauth_db(pg, token_path),
        """
server_tls_sslmode = disable
server_oauth_allow_cleartext = 1
server_login_retry = 1
""",
    )

    with bouncer.run_with_config(config):
        with pytest.raises(
            psycopg.OperationalError, match="OAuth authentication failed"
        ):
            bouncer.test(dbname="oauthpgdb", user="bouncer")

        _write_token(token_path, "valid-after-recovery")
        bouncer.admin("RECONNECT oauthpgdb")

        for _ in wait_until("PostgreSQL accepts the new OAuth token", timeout=10):
            try:
                bouncer.test(dbname="oauthpgdb", user="bouncer")
                break
            except psycopg.OperationalError:
                time.sleep(0.2)
        else:  # pragma: no cover - wait_until raises first
            pytest.fail("PgBouncer did not recover after the token was replaced")


def test_postgres_oauth_non_forced_user(pg, bouncer, oauth_validator, tmp_path):
    _enable_oauth(pg, oauth_validator)
    _add_oauth_hba(pg, "bouncer", tls=False)

    token_path = tmp_path / "token"
    _write_token(token_path, "valid-pooled-user-token")

    config = _config(
        bouncer,
        _oauth_db(pg, token_path, user=None),
        """
server_tls_sslmode = disable
server_oauth_allow_cleartext = 1
server_login_retry = 1
""",
    )

    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthpgdb", user="bouncer")
        assert (
            bouncer.sql_value("select current_user", dbname="oauthpgdb", user="bouncer")
            == "bouncer"
        )


def test_postgres_oauth_max_token_length(
    pg, bouncer, oauth_validator, oauth_pg_role, tmp_path
):
    _enable_oauth(pg, oauth_validator)
    _add_oauth_hba(pg, oauth_pg_role, tls=False)

    token_path = tmp_path / "token"
    _write_token(token_path, "valid-" + "a" * (65497 - 6))

    config = _config(
        bouncer,
        _oauth_db(pg, token_path),
        """
server_tls_sslmode = disable
server_oauth_allow_cleartext = 1
server_login_retry = 1
""",
    )

    with bouncer.run_with_config(config):
        bouncer.test(dbname="oauthpgdb", user="bouncer")
