/* SPDX-License-Identifier: LGPL-2.1-only */
#ifndef OC_IKEV2_H
#define OC_IKEV2_H
#include <stddef.h>
struct ikev2_cert_filter {
	char *org;
	char *unit;
	char *eku;
};
/* Pass a zero-initialized filter and release it with ikev2_filter_clear(). */
int ikev2_profile_load(const char *file, const char *name, char **address,
		       struct ikev2_cert_filter *filter);
void ikev2_filter_clear(struct ikev2_cert_filter *filter);
#ifdef OPENCONNECT_GNUTLS
/* Public certificate only. Free the resulting DER with free(). */
struct ikev2_bundle {
	unsigned char *data;
	size_t size;
};
int ikev2_cert_bundle(const unsigned char *data, size_t size,
		      const struct ikev2_cert_filter *filter, struct ikev2_bundle *out);
int ikev2_cert_der(const unsigned char *data, size_t size,
		   const struct ikev2_cert_filter *filter);
int ikev2_cert_check(const char *file, const struct ikev2_cert_filter *filter);
#endif
#ifdef HAVE_IKEV2_VICI
int ikev2_vici(const char *name, const char *child, int initiate);
#endif
int ikev2_command(int argc, char **argv);
#endif
