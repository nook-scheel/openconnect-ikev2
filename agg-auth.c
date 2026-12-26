/* SPDX-License-Identifier: LGPL-2.1-only */
#include <config.h>
#include <errno.h>
#include <limits.h>
#include <string.h>
#include <libxml/parser.h>
#include "agg-auth.h"

static int tag(xmlNode *n, const char *name)
{
	return n && n->type == XML_ELEMENT_NODE && !n->ns &&
		xmlStrEqual(n->name, BAD_CAST name);
}

static int attr(xmlNode *n, const char *key, const char *expected)
{
	xmlChar *actual = xmlGetProp(n, BAD_CAST key);
	int ok = actual && xmlStrEqual(actual, BAD_CAST expected);
	xmlFree(actual);
	return ok;
}

void oc_agg_release(struct oc_agg_message *msg)
{
	xmlFreeDoc(msg->doc);
	*msg = (struct oc_agg_message){ 0 };
}

int oc_agg_read(struct oc_agg_message *msg, const char *data, size_t len,
		enum oc_agg_format format)
{
	xmlNode *root;
	int flags = XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING;

	*msg = (struct oc_agg_message){ 0 };
	if (!data || !len || len > INT_MAX)
		return -EINVAL;
	if (format == OC_AGG_SSL)
		flags |= XML_PARSE_RECOVER;
	else if (format != OC_AGG_IKE || len > 65535 || memchr(data, 0, len))
		return -EINVAL;
	msg->doc = xmlReadMemory(data, (int)len, NULL, NULL, flags);
	if (!msg->doc)
		return -EINVAL;
	root = xmlDocGetRootElement(msg->doc);
	if (!root || msg->doc->intSubset || msg->doc->extSubset)
		goto bad;
	if (format == OC_AGG_IKE && (!tag(root, "config-auth") ||
	    !attr(root, "client", "vpn") ||
	    (!attr(root, "aggregate-auth-version", "2") &&
	     (xmlHasProp(root, BAD_CAST "aggregate-auth-version") ||
	      !attr(root, "type", "auth-request")))))
		goto bad;
	msg->first = xmlStrEqual(root->name, BAD_CAST "config-auth") ? root->children : root;
	if (msg->first || (format == OC_AGG_IKE && attr(root, "type", "hello")))
		return 0;
bad:
	oc_agg_release(msg);
	return -EINVAL;
}

/* Do not interpret hidden data, second-factor challenges or a password
 * change as a request for the user's normal password. */
static int password_form(xmlNode *auth, int *username)
{
	xmlNode *n, *form = NULL;
	int password = 0;

	for (n = auth->children; n; n = n->next) {
		if (n->type != XML_ELEMENT_NODE || tag(n, "title") || tag(n, "message") || tag(n, "banner"))
			continue;
		if (tag(n, "error"))
			return -EACCES;
		if (!tag(n, "form") || form)
			return -EINVAL;
		form = n;
	}
	if (!form || xmlHasProp(form, BAD_CAST "action") ||
	    (xmlHasProp(form, BAD_CAST "method") && !attr(form, "method", "POST")))
		return -EINVAL;
	for (n = form->children; n; n = n->next) {
		if (n->type != XML_ELEMENT_NODE)
			continue;
		if (!tag(n, "input") || xmlFirstElementChild(n) ||
		    xmlHasProp(n, BAD_CAST "second-auth"))
			return -EINVAL;
		if (attr(n, "type", "text") && attr(n, "name", "username") && !*username)
			*username = 1;
		else if (attr(n, "type", "password") && attr(n, "name", "password") && !password)
			password = 1;
		else if (!attr(n, "type", "submit"))
			return -EINVAL;
	}
	return password ? 0 : -EINVAL;
}

/* Only the two documented opaque values can be echoed, never raw XML. */
static int field(xmlNode *n, char *out, size_t cap, const char *allowed)
{
	const char *v;
	size_t len;

	if (n->properties || !n->children || n->children->next ||
	    n->children->type != XML_TEXT_NODE || !n->children->content)
		return -EINVAL;
	v = (const char *)n->children->content;
	len = strlen(v);
	if (!len || len >= cap || strspn(v, allowed) != len)
		return -EINVAL;
	memcpy(out, v, len + 1);
	return 0;
}

static int main_form(xmlNode *root, struct oc_agg_exchange *next)
{
	xmlNode *n, *opaque = NULL, *auth = NULL;
	int version = 0, port = 0;
	char number[6];
	const char *digits = "0123456789";

	for (n = root->children; n; n = n->next) {
		if (xmlIsBlankNode(n))
			continue;
		if (tag(n, "version") && !version && attr(n, "who", "sg") &&
		    !xmlFirstElementChild(n))
			version = 1;
		else if (tag(n, "csport") && !port && !field(n, number, sizeof(number), digits) &&
			 !strcmp(number, "443"))
			port = 1;
		else if (tag(n, "opaque") && !opaque && attr(n, "is-for", "sg") &&
			 n->properties && !n->properties->next)
			opaque = n;
		else if (tag(n, "auth") && !auth && attr(n, "id", "main") &&
			 n->properties && !n->properties->next)
			auth = n;
		else
			return -EINVAL;
	}
	if (!version || !port || !auth || !opaque)
		return -EINVAL;
	for (n = opaque->children; n; n = n->next) {
		if (xmlIsBlankNode(n))
			continue;
		if (tag(n, "tunnel-group") && !next->group[0] &&
		    !field(n, next->group, sizeof(next->group),
			   "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"))
			continue;
		if (tag(n, "config-hash") && !next->config_hash[0] &&
		    !field(n, next->config_hash, sizeof(next->config_hash), digits))
			continue;
		return -EINVAL;
	}
	if (!next->group[0] || !next->config_hash[0] ||
	    password_form(auth, &next->username_requested) || !next->username_requested)
		return -EINVAL;
	next->event = OC_AGG_PASSWORD;
	return 0;
}

/* Форма пароля после проверки сертификата: aggregate-auth-version=2,
 * opaque от шлюза с auth-method, csport 0 и форма main. Эхом вернём только
 * проверенные значения группы, хеша и способа входа. */
static int v2_main_form(xmlNode *opaque, xmlNode *auth, struct oc_agg_exchange *next)
{
	char method[32] = { 0 };
	xmlNode *n;

	for (n = opaque->children; n; n = n->next) {
		if (xmlIsBlankNode(n))
			continue;
		if (tag(n, "tunnel-group") && !next->group[0] &&
		    !field(n, next->group, sizeof(next->group),
			   "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"))
			continue;
		if (tag(n, "config-hash") && !next->config_hash[0] &&
		    !field(n, next->config_hash, sizeof(next->config_hash), "0123456789"))
			continue;
		if (tag(n, "auth-method") && !method[0] &&
		    !field(n, method, sizeof(method), "-0123456789abcdefghijklmnopqrstuvwxyz") &&
		    !strcmp(method, "single-sign-on-v2"))
			continue;
		return -EINVAL;
	}
	if (!next->group[0] || !next->config_hash[0] || !method[0] ||
	    password_form(auth, &next->username_requested))
		return -EINVAL;
	next->v2_main = 1;
	next->event = OC_AGG_PASSWORD;
	return 0;
}

/* The static lab profile does not process any extensions or pushed
 * configuration. Never acknowledge such a document as an empty result. */
static int bare_completion(xmlNode *root, xmlNode *auth)
{
	xmlAttr *a;
	int count = 0;

	if (root->nsDef || auth->nsDef || auth->children || auth->next ||
	    root->children != auth || !auth->properties || auth->properties->ns ||
	    auth->properties->next || !xmlStrEqual(auth->properties->name, BAD_CAST "id"))
		return 0;
	for (a = root->properties; a; a = a->next) {
		if (a->ns || (!xmlStrEqual(a->name, BAD_CAST "type") &&
		    !xmlStrEqual(a->name, BAD_CAST "client") &&
		    !xmlStrEqual(a->name, BAD_CAST "aggregate-auth-version")))
			return 0;
		count++;
	}
	return count == 3;
}

static int classify(struct oc_agg_message *msg, enum oc_agg_event previous,
		    struct oc_agg_exchange *next)
{
	xmlNode *root = xmlDocGetRootElement(msg->doc);
	xmlNode *n, *auth = NULL;
	int cert = 0, marker = 0, opaque = 0, cert_port = 0;
	xmlNode *opaque_node = NULL;
	char port[2];
	int token = 0, session = 0, capabilities = 0, config = 0;
	int complete = attr(root, "type", "complete");

	if (!xmlHasProp(root, BAD_CAST "aggregate-auth-version")) {
		if (previous != OC_AGG_CERTIFICATE)
			return -EINVAL;
		return main_form(root, next);
	}
	if (attr(root, "type", "hello")) {
		if (previous != OC_AGG_START)
			return -EINVAL;
		for (n = msg->first; n; n = n->next)
			if (!xmlIsBlankNode(n))
				return -EINVAL;
		next->event = OC_AGG_HELLO;
		return 0;
	}
	for (n = msg->first; n; n = n->next) {
		if (n->type != XML_ELEMENT_NODE)
			continue;
		if (tag(n, "error"))
			return -EACCES;
		if (tag(n, "opaque") && !opaque && (complete || (!n->properties && !n->children)))
			opaque = 1;
		else if (tag(n, "opaque") && !opaque && !opaque_node && !complete &&
			 previous == OC_AGG_CERTIFICATE && attr(n, "is-for", "sg") &&
			 n->properties && !n->properties->next)
			opaque_node = n;
		else if (tag(n, "auth") && !auth)
			auth = n;
		else if (tag(n, "client-cert-request") && !cert && !xmlFirstElementChild(n))
			cert = 1;
		/* В запросе сертификата после hello ноль не задаёт адрес подключения. */
		else if ((previous == OC_AGG_HELLO || previous == OC_AGG_CERTIFICATE) &&
			 !complete && !cert_port &&
			 tag(n, "csport") && !field(n, port, sizeof(port), "0"))
			cert_port = 1;
		else if (complete && tag(n, "session-id") && !session)
			session = 1;
		else if (complete && tag(n, "session-token") && !token)
			token = 1;
		else if (complete && tag(n, "capabilities") && !capabilities)
			capabilities = 1;
		else if (complete && tag(n, "config") && !config)
			config = 1;
		else if (tag(n, "cert-authenticated") && !marker)
			marker = 1;
		else
			return -EINVAL;
	}
	if (complete) {
		if (previous != OC_AGG_PASSWORD || cert || marker || !auth ||
		    !attr(auth, "id", "success"))
			return -EINVAL;
		for (n = auth->children; n; n = n->next)
			if (n->type == XML_ELEMENT_NODE && !tag(n, "message"))
				return -EINVAL;
		/* Do not turn config-bearing completion into a usable session.
		 * The transport must retain the original bytes for policy processing. */
		next->bare_completion = bare_completion(root, auth);
		next->event = config ? OC_AGG_CONFIG_REQUIRED : OC_AGG_COMPLETE;
		return 0;
	}
	if (!attr(root, "type", "auth-request"))
		return -EINVAL;
	if ((previous == OC_AGG_START || previous == OC_AGG_HELLO) && cert && !auth && !marker) {
		next->event = OC_AGG_CERTIFICATE;
		return 0;
	}
	if (previous == OC_AGG_CERTIFICATE && opaque_node && cert_port && auth &&
	    !cert && !marker && attr(auth, "id", "main"))
		return v2_main_form(opaque_node, auth, next);
	if (previous == OC_AGG_CERTIFICATE && auth && !cert && !opaque_node && !cert_port && attr(auth, "id", "login")) {
		next->event = OC_AGG_PASSWORD;
		return password_form(auth, &next->username_requested);
	}
	return -EINVAL;
}

int oc_agg_consume(struct oc_agg_exchange *exchange, const char *data, size_t len)
{
	struct oc_agg_message msg;
	struct oc_agg_exchange next = { 0 };
	enum oc_agg_event previous = exchange->event;
	int rc;

	*exchange = (struct oc_agg_exchange){ .event = OC_AGG_STOP };
	if (previous == OC_AGG_STOP || previous == OC_AGG_COMPLETE ||
	    previous == OC_AGG_CONFIG_REQUIRED)
		return -EINVAL;
	rc = oc_agg_read(&msg, data, len, OC_AGG_IKE);
	if (rc)
		return rc;
	rc = classify(&msg, previous, &next);
	oc_agg_release(&msg);
	if (!rc)
		*exchange = next;
	return rc;
}
