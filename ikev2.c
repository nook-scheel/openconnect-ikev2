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

/* A Cisco profile can have SSL and IPsec entries for the same address.
 * Never choose by address. PrimaryProtocol is mixed content: its child
 * StandardAuthenticationOnly is not part of the protocol name. */
static int named(xmlNode *n, const char *name)
{
	return n && n->type == XML_ELEMENT_NODE &&
		xmlStrEqual(n->name, BAD_CAST name) &&
		(!n->ns || xmlStrEqual(n->ns->href, BAD_CAST "http://schemas.xmlsoap.org/encoding/"));
}

static int child(xmlNode *parent, const char *name, xmlNode **out)
{
	xmlNode *n;
	*out = NULL;
	for (n = parent->children; n; n = n->next) {
		if (!named(n, name))
			continue;
		if (*out)
			return -1;
		*out = n;
	}
	return 0;
}

static char *value(xmlNode *parent, int mixed)
{
	xmlNode *n;
	char *v = NULL;
	for (n = parent->children; n; n = n->next) {
		const char *s = (const char *)n->content;
		size_t len;
		if (n->type == XML_COMMENT_NODE ||
		    (mixed && named(n, "StandardAuthenticationOnly")))
			continue;
		if (n->type != XML_TEXT_NODE && n->type != XML_CDATA_SECTION_NODE)
			goto bad;
		if (!s)
			continue;
		s += strspn(s, " \t\r\n");
		len = strlen(s);
		while (len && strchr(" \t\r\n", s[len - 1]))
			len--;
		if (!len)
			continue;
		if (v || strcspn(s, "\r\n\t\033") < len)
			goto bad;
		v = strndup(s, len);
		if (!v)
			goto bad;
	}
	return v;
bad:
	free(v);
	return NULL;
}

/* Return 1 for an exact match, 0 for no match, -1 for ambiguous,
 * unsupported or malformed input. No URL fallback or network access. */
static int profile(const char *file, const char *name, char **address)
{
	xmlDoc *doc;
	xmlNode *root, *list, *entry, *n, *auth;
	int ret = -1;
	char *v = NULL, *found = NULL;
	FILE *fp = fopen(file, "rb");
	char *buf;
	size_t len;
	const size_t limit = 1024 * 1024;

	if (!fp)
		return -1;
	buf = malloc(limit + 1);
	len = buf ? fread(buf, 1, limit + 1, fp) : 0;
	if (ferror(fp))
		len = 0;
	fclose(fp);
	doc = len && len <= limit ? xmlReadMemory(buf, len, NULL, NULL,
			XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING) : NULL;
	free(buf);
	if (!doc)
		return -1;
	root = xmlDocGetRootElement(doc);
	if (doc->intSubset || doc->extSubset || !named(root, "AnyConnectProfile") ||
	    child(root, "ServerList", &list) || !list)
		goto out;
	for (entry = list->children; entry; entry = entry->next) {
		if (!named(entry, "HostEntry"))
			continue;
		if (child(entry, "HostName", &n) || !n || !(v = value(n, 0)))
			goto out;
		if (strcmp(name, v)) {
			free(v);
			v = NULL;
			continue;
		}
		free(v);
		v = NULL;
		if (found || child(entry, "HostAddress", &n) || !n ||
		    !(found = value(n, 0)) || strpbrk(found, " \t\033") ||
		    child(entry, "PrimaryProtocol", &n) || !n ||
		    !(v = value(n, 1)) || strcmp(v, "IPsec") ||
		    child(n, "StandardAuthenticationOnly", &auth))
			goto out;
		free(v);
		v = auth ? value(auth, 0) : NULL;
		if (auth && (!v || (strcmp(v, "false") && strcmp(v, "0"))))
			goto out;
		free(v);
		v = NULL;
	}
	ret = found != NULL;
	*address = found;
	found = NULL;
out:
	free(found);
	free(v);
	xmlFreeDoc(doc);
	return ret;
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
		rc = profile(path, name, &address);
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
	if (argc == 3 && !strcmp(argv[0], "check")) {
		char *address = NULL;
		if (profile(argv[1], argv[2], &address) != 1) {
			fprintf(stderr, _("Expected one IPsec profile allowing EAP-AnyConnect\n"));
			return 1;
		}
		printf("HostAddress=%s\nPrimaryProtocol=IPsec\nStandardAuthenticationOnly=false\n", address);
		free(address);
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
	fprintf(stderr, _("Usage: openconnect --ikev2 check XML NAME | connect NAME | stats | disconnect\n"));
	return 2;
}
