/*
 * Minimal OAuth validator for PgBouncer integration tests.
 *
 * This module accepts any bearer token that starts with "valid-".  It does not
 * log token contents and does not implement production token validation.
 */

#include "postgres.h"

#include "fmgr.h"
#include "libpq/oauth.h"

PG_MODULE_MAGIC;

static bool validate_token(const ValidatorModuleState *state,
			   const char *token, const char *role,
			   ValidatorModuleResult *res);

static const OAuthValidatorCallbacks validator_callbacks = {
	PG_OAUTH_VALIDATOR_MAGIC,
	NULL,
	NULL,
	validate_token,
};

const OAuthValidatorCallbacks *_PG_oauth_validator_module_init(void)
{
	return &validator_callbacks;
}

static bool validate_token(const ValidatorModuleState *state, const char *token,
			   const char *role, ValidatorModuleResult *res)
{
	(void) state;

	if (strncmp(token, "valid-", 6) != 0)
		return true;

	res->authorized = true;
	res->authn_id = pstrdup(role);
	return true;
}
