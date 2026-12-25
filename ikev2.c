/* SPDX-License-Identifier: LGPL-2.1-only */
#include <config.h>
#include "openconnect-internal.h"
#include "ikev2.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <dirent.h>
#include <strings.h>
#include <unistd.h>
#endif

static int profile(const char *file, const char *name, char **address, const char *cert,
		   struct ikev2_profile_info *info)
{
	struct ikev2_cert_filter filter = { 0 };
	int rc = ikev2_profile_load(file, name, address, cert ? &filter : NULL, info);

#ifdef OPENCONNECT_GNUTLS
	if (rc == 1 && cert && ikev2_cert_check(cert, &filter)) {
		free(*address);
		*address = NULL;
		rc = -1;
	}
#endif
	ikev2_filter_clear(&filter);
	return rc;
}

#ifndef _WIN32
/* Match the installed agent's own profile directory. Do not copy a
 * user-supplied profile into a system location or invoke a shell. */
static int installed(const char *dir, const char *name)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	int matches = 0;
	if (!d)
		return 0;
	for (;;) {
		char path[512], *address = NULL;
		const char *ext;
		int rc;

		errno = 0;
		e = readdir(d);
		if (!e) {
			if (errno)
				matches = -1;
			break;
		}
		ext = strrchr(e->d_name, '.');
		if (!ext || strcasecmp(ext, ".xml"))
			continue;
		if (snprintf(path, sizeof(path), "%s/%s", dir, e->d_name) >= (int)sizeof(path)) {
			matches = -1;
			break;
		}
		rc = profile(path, name, &address, NULL, NULL);
		free(address);
		if (rc < 0 || (rc == 1 && ++matches > 1)) {
			matches = -1;
			break;
		}
	}
	closedir(d);
	return matches == 1;
}
#endif

int ikev2_command(int argc, char **argv)
{
#ifdef HAVE_IKEV2_VICI
	if (argc == 3 && !strcmp(argv[0], "negotiate"))
		return ikev2_vici(argv[1], argv[2], 1);
	if (argc == 2 && !strcmp(argv[0], "negotiate")) {
		fprintf(stderr, _("IPsec requires a CHILD name. Use --ikev2 negotiate NAME CHILD.\n"));
		return 2;
	}
	if (argc == 2 && !strcmp(argv[0], "ike-only"))
		return ikev2_vici(argv[1], NULL, 1);
	if (argc == 2 && !strcmp(argv[0], "release"))
		return ikev2_vici(argv[1], NULL, 0);
#endif
	if ((argc == 3 || argc == 4) && !strcmp(argv[0], "check")) {
		char *address = NULL;
		struct ikev2_profile_info info;
		if (profile(argv[1], argv[2], &address, argc == 4 ? argv[3] : NULL, &info) != 1) {
			fprintf(stderr, _("IPsec profile or certificate check failed\n"));
			return 1;
		}
		printf("HostAddress=%s\nPrimaryProtocol=IPsec\nStandardAuthenticationOnly=false\n", address);
		printf("AuthenticationTimeout=%u\nUserGroup=%s\nCertificatePinList=%s\n",
		       info.auth_seconds, info.has_group ? "present" : "absent",
		       info.has_pins ? "present" : "absent");
		free(address);
		if (argc == 4)
			puts("CertificateMatch=yes");
		return 0;
	}
#ifndef _WIN32
	if ((argc == 2 && !strcmp(argv[0], "connect") && *argv[1] && *argv[1] != '-') ||
	    (argc == 1 && (!strcmp(argv[0], "stats") || !strcmp(argv[0], "disconnect")))) {
		const char *bin = "/opt/cisco/secureclient/bin/vpn";
		const char *dir = "/opt/cisco/secureclient/vpn/profile";
		if (access(bin, X_OK)) {
			bin = "/opt/cisco/anyconnect/bin/vpn";
			dir = "/opt/cisco/anyconnect/profile";
		}
		if (access(bin, X_OK)) {
			fprintf(stderr, _("Cisco VPN CLI not installed\n"));
			return 1;
		}
		if (argc == 2 && (!isatty(STDIN_FILENO) || !installed(dir, argv[1]))) {
			fprintf(stderr, _("Interactive terminal and one installed IPsec profile required\n"));
			return 1;
		}
		execl(bin, bin, argv[0], argc == 2 ? argv[1] : NULL, (char *)NULL);
		perror(bin);
		return 1;
	}
#endif
	fprintf(stderr, _("Usage: openconnect --ikev2 check XML NAME [PEM] | connect NAME | stats | disconnect\n"));
#ifdef HAVE_IKEV2_VICI
	fprintf(stderr, _("       openconnect --ikev2 negotiate NAME CHILD | ike-only NAME | release NAME\n"));
#endif
	return 2;
}
