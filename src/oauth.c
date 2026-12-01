/*
 * PgBouncer - Lightweight connection pooler for PostgreSQL.
 *
 * Copyright (c) 2007-2009  Marko Kreen, Skype Technologies OÜ
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * OAuth bearer token support for backend connections.
 */

#include "bouncer.h"
#include "oauth.h"

#include <fcntl.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#ifndef O_NONBLOCK
#define O_NONBLOCK 0
#endif

#ifdef O_BINARY
#define PGB_O_BINARY O_BINARY
#else
#define PGB_O_BINARY 0
#endif

#define MAX_OAUTH_TOKEN_FILE_LENGTH (MAX_OAUTH_TOKEN_LENGTH + 2)

#ifdef WIN32
#define pgb_is_regular_file(mode) (((mode)&_S_IFMT) == _S_IFREG)
#else
#define pgb_is_regular_file(mode) S_ISREG(mode)
#endif

/*
 * RFC 6750 b64token:
 *   b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="
 *
 * PostgreSQL 18 enforces the same alphabet when it parses the Bearer
 * credentials value, so reject other bytes before sending a token that can
 * never authenticate.
 */
static bool token_char_ok(unsigned char c)
{
	return (c >= 'a' && c <= 'z') ||
	       (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') ||
	       c == '-' || c == '.' || c == '_' || c == '~' || c == '+' || c == '/';
}

static bool token_bytes_ok(const char *token, size_t len)
{
	size_t i;
	bool padding = false;

	for (i = 0; i < len; i++) {
		unsigned char c = token[i];

		if (c == '=') {
			padding = true;
			continue;
		}
		if (padding || !token_char_ok(c))
			return false;
	}
	return len > 0 && token[0] != '=';
}

static void set_error(char *errbuf, size_t errbuf_len, const char *msg)
{
	if (errbuf_len > 0)
		snprintf(errbuf, errbuf_len, "%s", msg);
}

static void set_errno_error(char *errbuf, size_t errbuf_len, const char *msg)
{
	if (errbuf_len > 0)
		snprintf(errbuf, errbuf_len, "%s: %s", msg, strerror(errno));
}

/*
 * Reads the current bearer token from path.
 *
 * The file is opened for every call, so an atomic replacement or a rotated
 * projected-volume symlink is picked up by the next authentication attempt.
 * Returns a malloc'd, NUL-terminated token, or NULL with a sanitized reason
 * in errbuf.  The caller must pass a returned token to oauth_clear_token().
 */
char *oauth_load_token(const char *path, char *errbuf, size_t errbuf_len)
{
	int fd = -1;
	struct stat st;
	char *buf = NULL;
	size_t len = 0;
	ssize_t n;
	int open_flags;

	if (errbuf_len > 0)
		errbuf[0] = '\0';

	if (path == NULL || path[0] == '\0') {
		set_error(errbuf, errbuf_len, "token file path is empty");
		return NULL;
	}

	open_flags = O_RDONLY | PGB_O_BINARY;
#ifdef WIN32
#ifdef O_NOINHERIT
	open_flags |= O_NOINHERIT;
#endif
#else
	open_flags |= O_CLOEXEC | O_NONBLOCK;
#endif

	fd = open(path, open_flags);
	if (fd < 0) {
		set_errno_error(errbuf, errbuf_len, "cannot open file");
		return NULL;
	}

	if (fstat(fd, &st) != 0) {
		set_errno_error(errbuf, errbuf_len, "cannot stat file");
		goto fail;
	}
	if (!pgb_is_regular_file(st.st_mode)) {
		set_error(errbuf, errbuf_len, "not a regular file");
		goto fail;
	}
	if (st.st_size > MAX_OAUTH_TOKEN_FILE_LENGTH) {
		set_error(errbuf, errbuf_len, "file is larger than the token size limit");
		goto fail;
	}

	buf = malloc(MAX_OAUTH_TOKEN_FILE_LENGTH + 1);
	if (buf == NULL) {
		set_error(errbuf, errbuf_len, "out of memory");
		goto fail;
	}

	for (;;) {
		n = read(fd, buf + len, MAX_OAUTH_TOKEN_FILE_LENGTH + 1 - len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			set_errno_error(errbuf, errbuf_len, "cannot read file");
			goto fail;
		}
		if (n == 0)
			break;
		len += n;
		if (len > MAX_OAUTH_TOKEN_FILE_LENGTH) {
			set_error(errbuf, errbuf_len, "file is larger than the token size limit");
			goto fail;
		}
	}

	close(fd);
	fd = -1;

	/* A token file normally ends with a newline; accept CRLF too. */
	while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
		len--;

	if (len == 0) {
		set_error(errbuf, errbuf_len, "token is empty");
		goto fail;
	}

	if (len > MAX_OAUTH_TOKEN_LENGTH) {
		set_error(errbuf, errbuf_len, "token is larger than the token size limit");
		goto fail;
	}

	if (!token_bytes_ok(buf, len)) {
		set_error(errbuf, errbuf_len, "token is not a valid RFC 6750 bearer token");
		goto fail;
	}

	buf[len] = '\0';
	return buf;

fail:
	if (fd >= 0)
		close(fd);
	if (buf != NULL) {
		explicit_bzero(buf, MAX_OAUTH_TOKEN_FILE_LENGTH + 1);
		free(buf);
	}
	return NULL;
}

/*
 * Clears and frees a token returned by oauth_load_token().
 */
void oauth_clear_token(char *token)
{
	if (token == NULL)
		return;

	explicit_bzero(token, strlen(token));
	free(token);
}
