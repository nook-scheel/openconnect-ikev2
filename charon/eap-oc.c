/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Experimental strongSwan adapter. No credentials are transmitted. */
#include <daemon.h>
#include <sa/eap/eap_method.h>
#include <encoding/payloads/eap_payload.h>
#include "../eap-anyconnect.h"
#include "../ikev2.h"
#include <credentials/certificates/x509.h>

struct method {
	eap_method_t public;
	struct oc_eap_ac exchange;
	certificate_t *leaf;
	uint8_t id;
};

static eap_type_t method_type(eap_method_t *method, pen_t *vendor)
{
	*vendor = OC_AC_PEN;
	return OC_AC_METHOD;
}

static uint8_t get_id(eap_method_t *method)
{
	return ((struct method *)method)->id;
}

static void set_id(eap_method_t *method, uint8_t id)
{
	((struct method *)method)->id = id;
}

static bool mutual(eap_method_t *method)
{
	return FALSE;
}

static status_t get_msk(eap_method_t *method, chunk_t *key)
{
	/* A premature EAP Success must never complete IKE authentication. */
	*key = chunk_empty;
	return FAILED;
}

static void dispose(eap_method_t *method)
{
	struct method *m = (struct method *)method;
	if (m->leaf)
		m->leaf->destroy(m->leaf);
	free(m);
}

#ifdef OC_TEST_RESPONDER
#include "../tests/oc-eap-responder.h"
#else
/* Read identities from the active IKE SA, never from a challenge or AAA
 * override. Only locally configured profile names may select a certificate. */
static certificate_t *select_leaf(void)
{
	struct ikev2_cert_filter filter = { 0 };
	ike_sa_t *sa = charon->bus->get_sa(charon->bus);
	identification_t *server, *client;
	char *name, *host = NULL;
	certificate_t *cert, *leaf = NULL;
	enumerator_t *certs;
	chunk_t fqdn;

	if (!sa)
		return NULL;
	server = sa->get_other_id(sa);
	client = sa->get_my_id(sa);
	if (!server || !client || server->get_type(server) != ID_FQDN ||
	    client->get_type(client) == ID_ANY)
		return NULL;
	name = lib->settings->get_str(lib->settings, "%s.plugins.eap-oc.profile",
				      NULL, lib->ns);
	if (!name || !*name || ikev2_profile_load("/etc/openconnect/profile.xml",
						 name, &host, &filter) != 1)
		goto done;
	fqdn = server->get_encoding(server);
	if (strlen(host) != fqdn.len || memchr(fqdn.ptr, 0, fqdn.len) ||
	    strncasecmp(host, (char *)fqdn.ptr, fqdn.len)) {
		DBG1(DBG_IKE, "OpenConnect profile does not match IKE server identity");
		goto done;
	}

	certs = lib->credmgr->create_cert_enumerator(lib->credmgr, CERT_X509,
						     KEY_ANY, client, FALSE);
	while (certs->enumerate(certs, &cert)) {
		chunk_t der = chunk_empty;
		x509_t *x509 = (x509_t *)cert;
		int rc;

		if ((x509->get_flags(x509) & X509_CA) ||
		    cert->has_subject(cert, client) != ID_MATCH_PERFECT)
			continue;
		if (!cert->get_encoding(cert, CERT_ASN1_DER, &der)) {
			DESTROY_IF(leaf);
			leaf = NULL;
			break;
		}
		rc = ikev2_cert_der(der.ptr, der.len, &filter);
		chunk_free(&der);
		if (rc || (leaf && cert->equals(cert, leaf)))
			continue;
		if (leaf) {
			DBG1(DBG_IKE, "OpenConnect ambiguous client certificate");
			leaf->destroy(leaf);
			leaf = NULL;
			break;
		}
		leaf = cert->get_ref(cert);
	}
	certs->destroy(certs);
done:
	ikev2_filter_clear(&filter);
	free(host);
	return leaf;
}

/* Look up only the selected key, after releasing the credential enumerator.
 * The key identifier is a lookup hint. Confirm the actual key pair too. */
static bool matching_key(certificate_t *leaf)
{
	x509_t *x509 = (x509_t *)leaf;
	chunk_t ski = x509->get_subjectKeyIdentifier(x509);
	public_key_t *pub;
	private_key_t *key;
	identification_t *id;
	bool ok = FALSE;

	if (!ski.len)
		return FALSE;
	pub = leaf->get_public_key(leaf);
	if (!pub)
		return FALSE;
	id = identification_create_from_encoding(ID_KEY_ID, ski);
	if (id) {
		key = lib->credmgr->get_private(lib->credmgr, pub->get_type(pub), id, NULL);
		id->destroy(id);
		if (key) {
			ok = key->belongs_to(key, pub);
			key->destroy(key);
		}
	}
	pub->destroy(pub);
	return ok;
}

static status_t initiate(eap_method_t *method, eap_payload_t **out)
{
	return FAILED;
}

static status_t process_request(eap_method_t *method, eap_payload_t *in,
				eap_payload_t **out)
{
	struct method *m = (struct method *)method;
	chunk_t data = in->get_data(in);
	uint8_t payload[256];
	int len;

	DBG1(DBG_IKE, "OC plugin processing EAP request");
	*out = NULL;
	if (oc_eap_ac_request(&m->exchange, data.ptr, data.len))
		return FAILED;
	m->id = m->exchange.id;
	if (m->exchange.agg.event != OC_AGG_HELLO) {
		if (m->exchange.agg.event == OC_AGG_CERTIFICATE) {
			DBG1(DBG_IKE, "OpenConnect received certificate challenge");
			m->leaf = select_leaf();
			if (!m->leaf)
				DBG1(DBG_IKE, "OpenConnect certificate selection refused");
			else if (!matching_key(m->leaf))
				DBG1(DBG_IKE, "OpenConnect matching private key unavailable");
			else
				DBG1(DBG_IKE, "OpenConnect matched client certificate and key");
		}
		return FAILED;
	}
	len = oc_eap_ac_init(&m->exchange, payload, sizeof(payload));
	if (len < 0)
		return FAILED;
	*out = eap_payload_create_data(chunk_create(payload, len));
	return *out ? NEED_MORE : FAILED;
}
#endif

static eap_method_t *new_method(identification_t *server, identification_t *peer)
{
	struct method *m = calloc(1, sizeof(*m));

	if (!m)
		return NULL;
	m->public = (eap_method_t){
		.initiate = initiate,
		.process = process_request,
		.get_type = method_type,
		.is_mutual = mutual,
		.get_msk = get_msk,
		.get_identifier = get_id,
		.set_identifier = set_id,
		.destroy = dispose,
	};
	return &m->public;
}

static char *plugin_name(plugin_t *plugin)
{
	return "eap-oc";
}

static int features(plugin_t *plugin, plugin_feature_t **out)
{
	static plugin_feature_t list[] = {
		PLUGIN_CALLBACK(eap_method_register, new_method),
#ifdef OC_TEST_RESPONDER
		PLUGIN_PROVIDE(EAP_SERVER_VENDOR, OC_AC_METHOD, OC_AC_PEN),
#else
		PLUGIN_PROVIDE(EAP_PEER_VENDOR, OC_AC_METHOD, OC_AC_PEN),
#endif
	};
	*out = list;
	return countof(list);
}

static void close_plugin(plugin_t *plugin)
{
	free(plugin);
}

PLUGIN_DEFINE(eap_oc)
{
	plugin_t *plugin = calloc(1, sizeof(*plugin));
	if (plugin) {
		plugin->get_name = plugin_name;
		plugin->get_features = features;
		plugin->destroy = close_plugin;
	}
	return plugin;
}
