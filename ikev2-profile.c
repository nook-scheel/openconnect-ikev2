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
#include <errno.h>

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

#ifdef OPENCONNECT_GNUTLS
static int attribute(xmlNode *n, const char *name, const char *expected)
{
	xmlChar *v = xmlGetProp(n, BAD_CAST name);
	int ok = v && xmlStrEqual(v, BAD_CAST expected);
	xmlFree(v);
	return ok;
}

static int literal(xmlNode *parent, const char *name, const char *expected)
{
	xmlNode *n;
	char *v;
	int ok;
	if (child(parent, name, &n) || !n)
		return 0;
	v = value(n, 0);
	ok = v && !strcmp(v, expected);
	free(v);
	return ok;
}

/* This is intentionally a narrow subset of CertificateMatch. Unknown
 * rules must not silently broaden the set of eligible certificates. */
static int cert_filter(xmlNode *root, struct ikev2_cert_filter *f)
{
	xmlNode *init, *match, *dn, *usage, *key, *n;

	if (child(root, "ClientInitialization", &init) || !init ||
	    child(init, "CertificateMatch", &match) || !match ||
	    !literal(match, "MatchOnlyCertsWithEKU", "true") ||
	    !literal(match, "MatchOnlyCertsWithKU", "false") ||
	    child(match, "ExtendedKeyUsage", &usage) || !usage ||
	    child(usage, "CustomExtendedMatchKey", &key) || !key ||
	    child(match, "DistinguishedName", &dn) || !dn)
		return -1;
	for (n = match->children; n; n = n->next)
		if (n->type == XML_ELEMENT_NODE && n != usage && n != dn &&
		    !named(n, "MatchOnlyCertsWithEKU") && !named(n, "MatchOnlyCertsWithKU"))
			return -1;
	for (n = usage->children; n; n = n->next)
		if (n->type == XML_ELEMENT_NODE && n != key)
			return -1;
	f->eku = value(key, 0);
	if (!f->eku || strspn(f->eku, "0123456789.") != strlen(f->eku))
		return -1;
	for (n = dn->children; n; n = n->next) {
		xmlNode *pattern, *field;
		char **slot;
		if (n->type != XML_ELEMENT_NODE)
			continue;
		if (!named(n, "DistinguishedNameDefinition") ||
		    !attribute(n, "Operator", "Equal") ||
		    !attribute(n, "Wildcard", "Disabled") ||
		    !attribute(n, "MatchCase", "Disabled") ||
		    child(n, "Pattern", &pattern) || !pattern)
			return -1;
		for (field = n->children; field; field = field->next)
			if (field->type == XML_ELEMENT_NODE && field != pattern &&
			    !named(field, "Name"))
				return -1;
		if (literal(n, "Name", "O"))
			slot = &f->org;
		else if (literal(n, "Name", "OU"))
			slot = &f->unit;
		else
			return -1;
		if (*slot || !(*slot = value(pattern, 0)))
			return -1;
	}
	return f->org && f->unit ? 0 : -1;
}
#endif

/* AuthenticationTimeout is global in the AnyConnect schema. */
static int auth_timeout(xmlNode *root)
{
	xmlNode *init, *n;
	char *text, *end;
	long seconds;

	if (child(root, "ClientInitialization", &init) ||
	    (init && child(init, "AuthenticationTimeout", &n)))
		return -1;
	if (!init || !n)
		return 12;
	text = value(n, 0);
	if (!text)
		return -1;
	seconds = strtol(text, &end, 10);
	if (*end || seconds < 10 || seconds > 120 || strspn(text, "0123456789") != strlen(text))
		seconds = -1;
	free(text);
	return (int)seconds;
}

static xmlDoc *read_profile(const char *file, int *seconds)
{
	xmlDoc *doc;
	xmlNode *root;
	FILE *fp = fopen(file, "rb");
	char *buf;
	size_t len;
	const size_t limit = 1024 * 1024;

	*seconds = -1;
	if (!fp) {
		if (errno == ENOENT)
			*seconds = 0;
		return NULL;
	}
	buf = malloc(limit + 1);
	len = buf ? fread(buf, 1, limit + 1, fp) : 0;
	if (ferror(fp))
		len = 0;
	fclose(fp);
	doc = len && len <= limit ? xmlReadMemory(buf, len, NULL, NULL,
			XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING) : NULL;
	free(buf);
	if (!doc)
		return NULL;
	root = xmlDocGetRootElement(doc);
	if (doc->intSubset || doc->extSubset || !named(root, "AnyConnectProfile") ||
	    (*seconds = auth_timeout(root)) < 0) {
		xmlFreeDoc(doc);
		return NULL;
	}
	return doc;
}

int ikev2_profile_timeout(const char *file)
{
	int seconds;
	xmlDoc *doc = read_profile(file, &seconds);
	if (doc)
		xmlFreeDoc(doc);
	return seconds;
}

/* Return 1 for an exact match, 0 for no match, -1 for ambiguous,
 * unsupported or malformed input. No URL fallback or network access. */
int ikev2_profile_load(const char *file, const char *name, char **address,
		       struct ikev2_cert_filter *filter, struct ikev2_profile_info *info)
{
	int ret = -1, seconds;
	xmlDoc *doc = read_profile(file, &seconds);
	xmlNode *root, *list, *entry, *n, *auth, *group = NULL, *pins = NULL;
	char *v = NULL, *found = NULL;

	if (!doc)
		return -1;
	root = xmlDocGetRootElement(doc);
	if (child(root, "ServerList", &list) || !list)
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
		if (found || child(entry, "UserGroup", &group) ||
		    child(entry, "CertificatePinList", &pins) ||
		    child(entry, "HostAddress", &n) || !n ||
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
	if (found && filter) {
#ifdef OPENCONNECT_GNUTLS
		if (cert_filter(root, filter)) {
			ikev2_filter_clear(filter);
			fprintf(stderr, _("Missing or unsupported CertificateMatch rules\n"));
			goto out;
		}
#else
		fprintf(stderr, _("Certificate matching requires a GnuTLS build\n"));
		goto out;
#endif
	}
	if (found && info) {
		info->auth_seconds = seconds;
		info->has_group = group != NULL;
		info->has_pins = pins != NULL;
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

void ikev2_filter_clear(struct ikev2_cert_filter *filter)
{
	free(filter->org);
	free(filter->unit);
	free(filter->eku);
	*filter = (struct ikev2_cert_filter){ 0 };
}
