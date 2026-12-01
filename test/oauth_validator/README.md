# Test OAuth validator

`pgbouncer_test_validator.c` is a test-only PostgreSQL OAuth validator module
for the real-server integration tests in `test/test_oauth_pg.py`.  It accepts
bearer tokens that start with `valid-` and sets the authenticated identity to
the requested role.

The test builds this module with the PostgreSQL server headers and loads it
through `oauth_validator_libraries`.  It is not a production validator and it
does not validate signatures, issuers, audiences or expiration.
