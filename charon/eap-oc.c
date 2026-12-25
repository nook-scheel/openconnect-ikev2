/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Experimental strongSwan adapter. No credentials or usable session yet. */
#include <daemon.h>
#include <sa/eap/eap_method.h>
#include <encoding/payloads/eap_payload.h>
#include "../eap-anyconnect.h"

struct method {
	eap_method_t public;
	struct oc_eap_ac exchange;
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
	free(method);
}

#ifdef OC_TEST_RESPONDER
#include "../tests/oc-eap-responder.h"
#else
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
		if (m->exchange.agg.event == OC_AGG_CERTIFICATE)
			DBG1(DBG_IKE, "OpenConnect received certificate challenge; stopping before credentials");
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
