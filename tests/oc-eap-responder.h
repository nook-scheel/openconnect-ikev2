/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Test-only scripted peer. Never returns EAP Success. */
static status_t send_fixture(eap_method_t *method, eap_payload_t **out,
			     const char *xml)
{
	uint8_t message[255] = { 1, get_id(method), 0, 0, 254, 0, 0, 9,
				 0x44, 0x42, 0x52, 0x50 };
	size_t len = strlen(xml);

	if (len > sizeof(message) - 16)
		return FAILED;
	message[3] = 16 + len;
	message[15] = len;
	memcpy(message + 16, xml, len);
	*out = eap_payload_create_data(chunk_create(message, 16 + len));
	return *out ? NEED_MORE : FAILED;
}

static status_t initiate(eap_method_t *method, eap_payload_t **out)
{
	set_id(method, 41);
	return send_fixture(method, out,
		"<config-auth client='vpn' type='hello' aggregate-auth-version='2'/>");
}

static status_t process_request(eap_method_t *method, eap_payload_t *in,
				eap_payload_t **out)
{
	chunk_t data = in->get_data(in);
	struct oc_eap_packet reply;
	struct oc_agg_message xml;
	xmlNode *root;
	int ok;

	if (get_id(method) != 41 || oc_eap_read(&reply, data.ptr, data.len) ||
	    reply.id != 41 || reply.code != OC_EAP_RESPONSE || reply.type != 254 ||
	    reply.vendor != 9 || reply.method != 0x44425250 || reply.len < 5 ||
	    reply.data[0] || reply.data[1] || reply.data[2] ||
	    reply.data[3] != reply.len - 4 ||
	    oc_agg_read(&xml, (char *)reply.data + 4, reply.len - 4, OC_AGG_IKE))
		return FAILED;
	root = xmlDocGetRootElement(xml.doc);
	xmlChar *type = xmlGetProp(root, BAD_CAST "type");
	xmlChar *version = xmlNodeGetContent(xml.first);
	ok = xmlStrEqual(type, BAD_CAST "init") &&
	     xmlStrEqual(xml.first->name, BAD_CAST "version") &&
	     xmlStrEqual(version, BAD_CAST "OpenConnect") && !xml.first->next;
	xmlFree(type);
	xmlFree(version);
	oc_agg_release(&xml);
	if (!ok)
		return FAILED;
	DBG1(DBG_IKE, "Test peer verified OpenConnect init");
	set_id(method, 42);
	return send_fixture(method, out,
		"<config-auth client='vpn' type='auth-request' aggregate-auth-version='2'>"
		"<client-cert-request/></config-auth>");
}

/* Only the optional third lab node is configured with a redirect target. */
static bool redirect_init(redirect_provider_t *provider, ike_sa_t *sa,
			  identification_t **gateway)
{
	char *ip = lib->settings->get_str(lib->settings,
			"%s.plugins.eap-oc.test_redirect", NULL, lib->ns);
	identification_t *target;

	if (!ip || !*ip)
		return FALSE;
	target = identification_create_from_string(ip);
	if (!target || target->get_type(target) != ID_IPV4_ADDR) {
		DESTROY_IF(target);
		return FALSE;
	}
	*gateway = target;
	DBG1(DBG_IKE, "Test peer requested an IKE redirect");
	return TRUE;
}

static bool redirect_auth(redirect_provider_t *provider, ike_sa_t *sa,
			  identification_t **gateway)
{
	return FALSE;
}

static bool register_redirect(plugin_t *plugin, plugin_feature_t *feature,
			      bool reg, void *data)
{
	static redirect_provider_t provider = {
		.redirect_on_init = redirect_init,
		.redirect_on_auth = redirect_auth,
	};
	if (reg)
		charon->redirect->add_provider(charon->redirect, &provider);
	else
		charon->redirect->remove_provider(charon->redirect, &provider);
	return TRUE;
}
