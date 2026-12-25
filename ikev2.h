/* SPDX-License-Identifier: LGPL-2.1-only */
#ifndef OC_IKEV2_H
#define OC_IKEV2_H
#ifdef OPENCONNECT_GNUTLS
struct ikev2_cert_filter {
	char *org;
	char *unit;
	char *eku;
};
int ikev2_cert_check(const char *file, const struct ikev2_cert_filter *filter);
#endif
#ifdef HAVE_IKEV2_VICI
int ikev2_vici(const char *name, const char *child, int initiate);
#endif
int ikev2_command(int argc, char **argv);
#endif
