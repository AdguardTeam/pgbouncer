# About outbound OAuth authentication

PgBouncer can authenticate its physical connections to PostgreSQL with the
SASL OAUTHBEARER mechanism defined in RFC 7628.  The bearer token is read from
a file.  PgBouncer does not obtain, refresh or validate tokens.

This feature is for the server side of PgBouncer only.  It does not change how
clients authenticate to PgBouncer, and PgBouncer never shows a bearer token to
a client.

## Architecture

    Application
        |
        | Frontend authentication, unchanged
        v
    PgBouncer
        |
        | SASL OAUTHBEARER over a backend connection
        | Bearer token from a local file
        v
    PostgreSQL 18 or later
        |
        | OAuth validator module
        | Token validation and identity mapping
        v
    PostgreSQL roles and permissions

A database entry selects this mode with `oauth_token_file`.  Databases without
that parameter continue to use password, MD5 or SCRAM authentication as
before.  One PgBouncer process can use both kinds of database at the same time.

The token can come from Kubernetes, Vault, an OAuth authorization server or
any other process.  PgBouncer treats it as opaque data.  It does not parse JWT
claims and does not check the issuer, audience, signature or expiration.
PostgreSQL validates the token.

## SASL exchange

PgBouncer uses these steps for each new physical backend connection:

1. PgBouncer sends the StartupMessage.  The user name is the forced backend
   user if `user=` is set, or the client user name otherwise.
2. The server sends AuthenticationSASL with its mechanism list.
3. PgBouncer reads the complete list and selects `OAUTHBEARER`.  Other
   mechanisms in the list do not change that choice.
4. PgBouncer reads the current token from the configured file.  If the token
   cannot be used, the connection fails before PgBouncer sends authentication
   data.
5. PgBouncer sends an AuthenticationSASLInitialResponse with this content:

       n,,<0x01>auth=Bearer <token><0x01><0x01>

   The first part is the GS2 header `n,,`: no channel binding and no
   authorization identity.  The `auth` key contains an RFC 6750 Bearer
   credentials value.
6. The server either sends AuthenticationOk or sends
   AuthenticationSASLContinue with an RFC 7628 error object.
7. If the token is rejected, PgBouncer sends a SASLResponse that contains one
   kvsep byte (`0x01`), as RFC 7628 section 3.2.3 requires.  PgBouncer then
   reads the ErrorResponse from the server and closes the connection.

OAUTHBEARER has no channel binding and no successful AuthenticationSASLFinal
message.  PgBouncer rejects an AuthenticationSASLFinal message, a second
challenge after an error, and AuthenticationOk after a rejected token.

If the database uses OAuth, PgBouncer refuses to send a password.  This covers
AuthenticationCleartextPassword and AuthenticationMD5Password.  PgBouncer also
refuses a server that completes authentication without SASL, and a server that
offers SASL without `OAUTHBEARER`.  There is no fallback to another
authentication method.

## Token file

`oauth_token_file` contains one bearer token and an optional trailing newline.
The token must use the RFC 6750 bearer token alphabet: `A-Z`, `a-z`, `0-9`,
`-`, `.`, `_`, `~`, `+` and `/`, with optional trailing `=` padding.  Spaces,
tabs, control characters, NUL bytes and non-ASCII bytes are rejected.  The
token must not be larger than 65497 bytes.  PostgreSQL 18 limits the complete
SASL message to 65535 bytes, and the OAUTHBEARER framing uses 38 bytes.
Typical Kubernetes service account tokens and JWT access tokens fit well below
that limit.

PgBouncer opens and reads the path for each new backend authentication
attempt.  It does not keep a file descriptor, cache a token in memory, watch
the file, or keep the resolved target of a symbolic link.  A token replacement
therefore affects the next new backend connection.  It does not affect client
connections, queries, or backend connections that are already authenticated.

The token is not read again when PgBouncer reuses a pooled backend connection.
The cost is one small local file read for each new physical connection.  The
read is synchronous and bounded by the size limit.  Keep the token file on a
local filesystem so that a slow network filesystem cannot delay the event loop.

A Kubernetes projected service account volume replaces the token through a
symbolic link such as `/run/identity/postgres/token` ->
`..data/token`.  Readers of `/run/identity/postgres/token` see the current
token without a restart.  Do not mount that file with `subPath`: a `subPath`
mount does not receive projected volume updates.

Kubernetes example:

```yaml
volumes:
  - name: postgres-identity
    projected:
      sources:
        - serviceAccountToken:
            audience: agrd-postgres
            expirationSeconds: 900
            path: token

volumeMounts:
  - name: postgres-identity
    mountPath: /run/identity/postgres
    readOnly: true
```

Then use this database entry:

    profiles = host=postgres.internal port=5432 dbname=profiles user=profiles_rw oauth_token_file=/run/identity/postgres/token

A complete example with encrypted backend connections:

```ini
[databases]
legacy = host=postgres-old.internal port=5432 dbname=legacy user=legacy_user password=example
profiles = host=postgres-new.internal port=5432 dbname=profiles user=profiles_rw oauth_token_file=/run/identity/postgres/token
billing = host=postgres-new.internal port=5432 dbname=billing user=billing_ro oauth_token_file=/run/identity/postgres/token

[pgbouncer]
# Frontend authentication is deployment-specific.  This example assumes the
# application uses placeholder credentials and the operator accepts that.
auth_type = trust
auth_file = /etc/pgbouncer/userlist.txt
pool_mode = transaction
server_tls_sslmode = verify-ca
server_tls_ca_file = /etc/pgbouncer/postgres-ca.crt
```

For a lab network or a trusted internal network without PostgreSQL TLS, use
this configuration only when every network path to the server is trusted:

```ini
[pgbouncer]
server_tls_sslmode = disable
server_oauth_allow_cleartext = 1
```

RFC 7628 requires TLS for OAUTHBEARER.  A bearer token sent over a cleartext
connection can be read and reused by anyone on the path.

## Transport security

A bearer token is a password equivalent.  RFC 7628 requires TLS, and PgBouncer
follows that rule by default.  PgBouncer checks the transport that the backend
connection actually negotiated, not the configured `server_tls_sslmode`.  A
connection that started with SSLRequest but received `N` from the server counts
as unencrypted.  A connection over a Unix-domain socket is also unencrypted.

When the backend connection is not encrypted, PgBouncer refuses to send the
token with this error:

    server login failed: OAuth requires an encrypted backend connection

Set `server_oauth_allow_cleartext = 1` to permit tokens on unencrypted backend
connections.  Use this setting only on a trusted network.  Any host on the path
can read the token and use it until it expires.

PostgreSQL 18 accepts the `oauth` HBA method on `host` (non-SSL) rows.  It
documents TLS as a deployment requirement but does not reject a non-TLS
connection in the server code.  The PgBouncer opt-in is stricter than the
PostgreSQL 18 server behaviour.

## Connection lifecycle

OAuth authentication applies to physical backend connections.  Session,
transaction and statement pooling keep their existing semantics.

A backend connection that authenticated successfully stays in the pool and is
reused as before.  A token rotation does not close it.  Its PostgreSQL session
stays authenticated until one of these events occurs:

- PgBouncer closes the connection because of `server_lifetime`,
  `server_idle_timeout`, `RECONNECT`, a configuration change, a network error
  or a server restart.
- PostgreSQL ends the session.

`server_lifetime` and `server_idle_timeout` do not always bound the time an
authenticated session can exist.  `server_lifetime` is checked when a server is
released and by the janitor, not during an active transaction.  In session
pooling, a client can hold a server connection for a long time, and
`server_idle_timeout` does not apply while the connection is in use.
`server_lifetime` also uses a staggered kill gap between connections in a
pool.  Do not use these settings as an absolute session timeout.

If a token file is missing, empty, unreadable or invalid, the new backend
connection fails.  PgBouncer writes the reason and the path to its log.  Waiting
clients receive a sanitized authentication failure.  The pool uses the normal
`server_login_retry` delay, so a broken token file does not create a retry
storm.  When the file becomes valid, the next retry succeeds without a restart
or reload.

A configuration change to `oauth_token_file` marks the database dirty.  This
closes existing backend connections when they are released and disconnects
connections that are still in the login phase.  Adding, removing or changing an
OAuth database therefore follows the normal `RELOAD` and `RECONNECT` rules.

Changing `server_oauth_allow_cleartext` affects new authentication attempts.
It does not close existing backend connections.

All tokens used for one database and pool must map to the same PostgreSQL
role.  A token replacement that changes the identity can produce sessions with
different privileges in the same pool.  Run `RECONNECT <db>` after such a
change, or wait for the old server connections to retire.

## Security considerations

- PgBouncer never writes token data to the log, the admin console, statistics
  or error messages.  Error messages contain the file path and a reason, not
  the content.
- Token buffers are cleared with `explicit_bzero()` before they are freed.
- PgBouncer does not write a token to another file and does not send it to a
  frontend client.
- PgBouncer reads only the JSON `status` field from the SASL error challenge
  for its log message.  For an OAuth database, it does not copy the later
  server ErrorResponse into the log or send it to frontend clients, because a
  malicious server could reflect the token in that text.
- File permissions are the responsibility of the operator.  Use a mode that
  only the PgBouncer user can read.
- A token that is valid for PostgreSQL can be reused by anyone who can read it.
  Keep the file on a local filesystem with restricted access.
- PostgreSQL must map the OAuth identity to a role.  Configure `map` or
  `delegate_ident_mapping` in `pg_hba.conf` as needed.

## PostgreSQL requirements

- PostgreSQL 18 or later.
- A build with OAuth server support.
- An OAuth validator module in `oauth_validator_libraries`.
- An `oauth` row in `pg_hba.conf` with `issuer`, `scope` and, when needed,
  `validator`.
- A role for the authenticated identity.

PgBouncer does not implement a validator and does not change PostgreSQL.

## Limitations

- PgBouncer does not refresh tokens.  A new backend connection uses the current
  file content; an existing connection keeps its authenticated session.
- PgBouncer does not parse or validate JWTs.
- PgBouncer does not support channel binding for OAUTHBEARER.  RFC 7628 does
  not define it.
- Frontend OAuth authentication is not implemented.
