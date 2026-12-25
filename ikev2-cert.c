/* SPDX-License-Identifier: LGPL-2.1-only */
#include <config.h>
#ifdef OC_CHARON
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <libxml/parser.h>
#define _(s) (s)
#else
#include "openconnect-internal.h"
#endif
#include "ikev2.h"

#ifdef OPENCONNECT_GNUTLS
#include <gnutls/x509.h>
#include <time.h>

/* Require a single value for each selected O/OU field. */
static int dn_equal(gnutls_x509_crt_t crt, const char *oid, const char *expected)
{
	char field[512];
	size_t len = sizeof(field), more = sizeof(field);

	if (gnutls_x509_crt_get_dn_by_oid(crt, oid, 0, 0, field, &len) ||
	    len >= sizeof(field) || len != strlen(expected))
		return 0;
	field[len] = 0;
	if (strlen(field) != len || xmlStrcasecmp(BAD_CAST field, BAD_CAST expected))
		return 0;
	return gnutls_x509_crt_get_dn_by_oid(crt, oid, 1, 0, field, &more)
		== GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE;
}

static int match_eku(gnutls_x509_crt_t crt, const char *required)
{
	unsigned int i, critical;
	int custom = 0, client = 0;
	for (i = 0; ; i++) {
		char oid[256];
		size_t len = sizeof(oid);
		int rc = gnutls_x509_crt_get_key_purpose_oid(crt, i, oid, &len, &critical);
		if (rc == GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE)
			return custom && client;
		if (rc < 0 || len >= sizeof(oid))
			return 0;
		oid[len] = 0;
		custom |= !strcmp(oid, required);
		client |= !strcmp(oid, GNUTLS_KP_TLS_WWW_CLIENT);
	}
}

static int check_cert(gnutls_datum_t data, gnutls_x509_crt_fmt_t format,
		      const struct ikev2_cert_filter *filter)
{
	gnutls_x509_crt_t crt;
	const char *error = NULL;
	time_t now, start, end;

	if (gnutls_global_init() < 0)
		return -1;
	if (gnutls_x509_crt_init(&crt) < 0) {
		gnutls_global_deinit();
		return -1;
	}
	if (gnutls_x509_crt_import(crt, &data, format) < 0) {
		error = _("Invalid client certificate");
		goto out;
	}
	now = time(NULL);
	start = gnutls_x509_crt_get_activation_time(crt);
	end = gnutls_x509_crt_get_expiration_time(crt);
	if (now == (time_t)-1 || start == (time_t)-1 || end == (time_t)-1 ||
	    now < start || now > end)
		error = _("Client certificate is outside its validity period");
	else if (!dn_equal(crt, GNUTLS_OID_X520_ORGANIZATION_NAME, filter->org))
		error = _("Client certificate does not match O");
	else if (!dn_equal(crt, GNUTLS_OID_X520_ORGANIZATIONAL_UNIT_NAME, filter->unit))
		error = _("Client certificate does not match OU");
	else if (!match_eku(crt, filter->eku))
		error = _("Client certificate lacks a required extended key usage");
out:
	gnutls_x509_crt_deinit(crt);
	gnutls_global_deinit();
	if (error && format == GNUTLS_X509_FMT_PEM)
		fprintf(stderr, "%s\n", error);
	return error ? -1 : 0;
}

int ikev2_cert_der(const unsigned char *data, size_t size,
		   const struct ikev2_cert_filter *filter)
{
	gnutls_datum_t der;
	if (!data || !size || size > 65536)
		return -1;
	der.data = (unsigned char *)data;
	der.size = size;
	return check_cert(der, GNUTLS_X509_FMT_DER, filter);
}

/* Only the public leaf certificate is needed. No password callbacks or
 * key-store enumeration. A selection match is not chain validation. */
int ikev2_cert_check(const char *file, const struct ikev2_cert_filter *filter)
{
	unsigned char buf[65537];
	gnutls_datum_t data;
	FILE *fp = !strcmp(file, "-") ? stdin : fopen(file, "rb");
	const char *footer;
	static const char begin[] = "-----BEGIN CERTIFICATE-----";
	static const char finish[] = "-----END CERTIFICATE-----";

	if (!fp)
		return -1;
	data.data = buf;
	data.size = fread(buf, 1, sizeof(buf), fp);
	if (ferror(fp))
		data.size = 0;
	if (fp != stdin)
		fclose(fp);
	if (!data.size || data.size == sizeof(buf) || memchr(buf, 0, data.size))
		return -1;
	buf[data.size] = 0;
	if (strncmp((char *)buf, begin, sizeof(begin) - 1) ||
	    !(footer = strstr((char *)buf, finish)) ||
	    strstr((char *)buf + sizeof(begin) - 1, "-----BEGIN ") ||
	    strspn(footer + sizeof(finish) - 1, " \r\n\t") != strlen(footer + sizeof(finish) - 1)) {
		fprintf(stderr, _("Supply exactly one PEM public certificate\n"));
		return -1;
	}
	return check_cert(data, GNUTLS_X509_FMT_PEM, filter);
}
#endif
