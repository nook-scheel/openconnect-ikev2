/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <unistd.h>

/* Test-only scripted peer. Static completion is opt-in. */
static status_t send_fixture(eap_method_t *method, eap_payload_t **out,
			     const char *xml)
{
	uint8_t message[2048] = { 1, get_id(method), 0, 0, 254, 0, 0, 9,
				 0x44, 0x42, 0x52, 0x50 };
	size_t len = strlen(xml);

	if (len > sizeof(message) - 16)
		return FAILED;
	message[2] = (16 + len) >> 8;
	message[3] = 16 + len;
	message[14] = len >> 8;
	message[15] = len;
	memcpy(message + 16, xml, len);
	*out = eap_payload_create_data(chunk_create(message, 16 + len));
	return *out ? NEED_MORE : FAILED;
}

static status_t initiate(eap_method_t *method, eap_payload_t **out)
{
	if (lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.test_group", FALSE, lib->ns)) {
		ike_sa_t *sa = charon->bus->get_sa(charon->bus);
		identification_t *id = sa ? sa->get_other_id(sa) : NULL;

		/* AnyConnect marks the shared group with private ID type 201. */
		if (!id || (id->get_type(id) != ID_KEY_ID && id->get_type(id) != 201) ||
		    !chunk_equals(id->get_encoding(id), chunk_from_str("*$AnyConnectClient$*")))
			return FAILED;
		DBG1(DBG_IKE, "Test peer verified exact group ID bytes");
	}
	set_id(method, 41);
	return send_fixture(method, out,
		"<config-auth client='vpn' type='hello' aggregate-auth-version='2'/>");
}

/* Последнее поле ответа должно содержать документ init. */
static bool valid_init(const uint8_t *data, size_t len)
{
	xmlDoc *doc;
	xmlNode *root;
	xmlAttr *a;
	bool type = FALSE, version = FALSE;

	if (memchr(data, 0, len))
		return FALSE;
	doc = xmlReadMemory((const char *)data, len, NULL, NULL,
			    XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
	if (!doc)
		return FALSE;
	root = xmlDocGetRootElement(doc);
	if (root && !xmlStrcmp(root->name, (xmlChar *)"config-auth")) {
		for (a = root->properties; a; a = a->next) {
			xmlChar *v = xmlNodeListGetString(doc, a->children, 1);
			if (!xmlStrcmp(a->name, (xmlChar *)"type"))
				type = v && !xmlStrcmp(v, (xmlChar *)"init");
			if (!xmlStrcmp(a->name, (xmlChar *)"aggregate-auth-version"))
				version = v && !xmlStrcmp(v, (xmlChar *)"2");
			xmlFree(v);
		}
	}
	xmlFreeDoc(doc);
	return type && version;
}

static bool verify_response(struct method *m, struct oc_eap_packet *reply)
{
	const uint8_t *p;
	size_t left, n;
	certificate_t *cert;
	public_key_t *pub;
	FILE *file;
	bool ok = FALSE;

	if (!m->signed_octets.len)
		return FALSE;
	p = reply->data;
	left = reply->len;
	if (left < 4 || p[0] || p[1] != 3)
		return FALSE;
	n = p[2] * 256U + p[3];
	if (!n || n > left - 4)
		return FALSE;
	file = fopen("/tmp/expected.p7b", "rb");
	if (!file)
		return FALSE;
	for (size_t i = 0; i < n; i++) {
		if (fgetc(file) != p[4 + i]) {
			fclose(file);
			return FALSE;
		}
	}
	ok = fgetc(file) == EOF && !ferror(file);
	fclose(file);
	p += 4 + n;
	left -= 4 + n;
	if (!ok || left <= 4 || p[0] || p[1] != 1)
		return FALSE;
	n = p[2] * 256U + p[3];
	if (!n || n > left - 4)
		return FALSE;
	const uint8_t *xml = p + 4 + n;
	left -= 4 + n;
	if (left <= 4 || xml[0] || xml[1] || xml[2] * 256U + xml[3] != left - 4 ||
	    !valid_init(xml + 4, left - 4))
		return FALSE;
	cert = lib->creds->create(lib->creds, CRED_CERTIFICATE, CERT_X509,
				  BUILD_FROM_FILE, "/tmp/expected.pem", BUILD_END);
	if (!cert)
		return FALSE;
	pub = cert->get_public_key(cert);
	cert->destroy(cert);
	if (!pub)
		return FALSE;
	ok = pub->verify(pub, SIGN_RSA_EMSA_PKCS1_SHA2_256, NULL, m->signed_octets,
			 chunk_create((uint8_t *)p + 4, n));
	pub->destroy(pub);
	chunk_clear(&m->signed_octets);
	return ok;
}

static status_t process_request(eap_method_t *method, eap_payload_t *in,
				eap_payload_t **out)
{
	chunk_t data = in->get_data(in);
	struct oc_eap_packet reply;
	struct oc_agg_message xml;
	xmlNode *root;
	int ok;

	if (oc_eap_read(&reply, data.ptr, data.len) ||
	    reply.id != get_id(method) || reply.code != OC_EAP_RESPONSE || reply.type != 254 ||
	    reply.vendor != 9 || reply.method != 0x44425250 || reply.len < 5)
		return FAILED;
	/* Learn the real client's wire format instead of checking fixtures. */
	if (lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.test_learn", FALSE, lib->ns)) {
		/* В ответе могут быть учётные данные. В журнал пишем только метаданные. */
		DBG1(DBG_IKE, "Test peer learning EAP response: id %u, %zu bytes",
		     (unsigned)reply.id, data.len);
		/* Replay of the real ASA exchange order from probe 9. Credentials on
		 * the lab gateway are synthetic; log the XML auth-reply body. */
		if (lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.test_asa_seq", FALSE, lib->ns)) {
			if (reply.id == 41) {
				set_id(method, 42);
				return send_fixture(method, out,
					"<config-auth client='vpn' type='auth-request' aggregate-auth-version='2'>"
					"<csport>0</csport><client-cert-request/></config-auth>");
			}
			if (reply.id == 42) {
				set_id(method, 43);
				return send_fixture(method, out,
					"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
					"<config-auth client=\"vpn\" type=\"auth-request\" aggregate-auth-version=\"2\">\n"
					"<opaque is-for=\"sg\">\n<tunnel-group>example-group</tunnel-group>\n"
					"<auth-method>single-sign-on-v2</auth-method>\n<config-hash>1700000000000</config-hash>\n"
					"</opaque>\n<csport>0</csport>\n<auth id=\"main\">\n<title>Login</title>\n"
					"<message>Please enter your username and password.</message>\n<banner></banner>\n"
					"<form>\n<input type=\"password\" name=\"password\" label=\"Password:\"></input>\n"
					"</form>\n</auth>\n</config-auth>\n");
			}
			if (reply.id == 43) {
				DBG1(DBG_IKE, "Test peer ASA-replay auth-reply XML: %.*s",
				     (int)(reply.len > 4 ? reply.len - 4 : 0),
				     reply.len > 4 ? (const char *)reply.data + 4 : "");
				set_id(method, 44);
				return send_fixture(method, out,
					"<config-auth client='vpn' type='complete' aggregate-auth-version='2'>"
					"<auth id='success'/></config-auth>");
			}
			return FAILED;
		}
		switch (reply.id) {
		case 41:
			set_id(method, 42);
			return send_fixture(method, out,
				"<config-auth client='vpn' type='auth-request' aggregate-auth-version='2'>"
				"<client-cert-request/></config-auth>");
		case 42:
			set_id(method, 43);
			return send_fixture(method, out,
				"<config-auth client='vpn' type='auth-request' aggregate-auth-version='2'>"
				"<auth id='login'><form><input type='password' name='password'/>"
				"</form></auth></config-auth>");
		case 43:
			set_id(method, 44);
			return send_fixture(method, out,
				"<config-auth client='vpn' type='complete' aggregate-auth-version='2'>"
				"<auth id='success'/></config-auth>");
		default:
			return FAILED;
		}
	}
	if (reply.id == 44 &&
	    lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.test_session_ack", FALSE, lib->ns)) {
		xmlChar *t;
		if (reply.len < 5 || reply.data[0] || reply.data[1] ||
		    reply.data[2] * 256U + reply.data[3] != reply.len - 4 ||
		    oc_agg_read(&xml, (char *)reply.data + 4, reply.len - 4, OC_AGG_IKE))
			return FAILED;
		t = xmlGetProp(xmlDocGetRootElement(xml.doc), BAD_CAST "type");
		ok = xmlStrEqual(t, BAD_CAST "ack");
		xmlFree(t);
		oc_agg_release(&xml);
		if (!ok)
			return FAILED;
		((struct method *)method)->completion_ready = TRUE;
		DBG1(DBG_IKE, "Test peer verified session completion ACK");
		return SUCCESS;
	}
	if (reply.id == 44) {
		static const char ack[] =
			"<config-auth client=\"vpn\" type=\"ack\" aggregate-auth-version=\"2\">"
			"<version who=\"vpn\">OpenConnect</version></config-auth>";
		if (!lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.lab_static", FALSE, lib->ns) ||
		    reply.len != 4 + sizeof(ack) - 1 || reply.data[0] || reply.data[1] ||
		    reply.data[2] * 256U + reply.data[3] != reply.len - 4 ||
		    memcmp(reply.data + 4, ack, sizeof(ack) - 1))
			return FAILED;
		((struct method *)method)->completion_ready = TRUE;
		DBG1(DBG_IKE, "Test peer verified static completion ACK");
		return SUCCESS;
	}
	if (reply.id == 43) {
		static const char login[] =
			"<config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\">"
			"<version who=\"vpn\">OpenConnect</version><auth>"
			"<password>fixture&amp;&lt;42&gt;</password></auth></config-auth>";
		static const char main_reply[] =
			"<config-auth client=\"vpn\" type=\"auth-reply\">"
			"<version who=\"vpn\">OpenConnect</version><session-token/><session-id/>"
			"<opaque is-for=\"sg\"><tunnel-group>LabGroup</tunnel-group>"
			"<config-hash>00981</config-hash></opaque><auth><username>example</username>"
			"<password>fixture&amp;&lt;42&gt;</password></auth></config-auth>";
		const char *expected = lib->settings->get_bool(lib->settings,
			"%s.plugins.eap-oc.test_main", FALSE, lib->ns) ? main_reply : login;
		if (reply.len != 4 + strlen(expected) || reply.data[0] || reply.data[1] ||
		    reply.data[2] * 256U + reply.data[3] != reply.len - 4 ||
		    memcmp(reply.data + 4, expected, strlen(expected))) {
			DBG1(DBG_IKE, "Test peer rejected login fixture");
			return FAILED;
		}
		DBG1(DBG_IKE, "Test peer verified login fixture");
		/* A peer that ends EAP after checking the password but without
		 * a complete/ack exchange must not establish a client SA. */
		if (lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.test_short", FALSE, lib->ns)) {
			((struct method *)method)->completion_ready = TRUE;
			DBG1(DBG_IKE, "Test peer finished EAP without XML completion");
			return SUCCESS;
		}
		set_id(method, 44);
		if (lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.test_session_ack", FALSE, lib->ns)) {
			set_id(method, 44);
			return send_fixture(method, out,
				"<config-auth client='vpn' type='complete' aggregate-auth-version='2'>"
				"<session-id>32768</session-id><session-token>tok</session-token>"
				"<auth id='success'/><config/></config-auth>");
		}
		if (lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.lab_static", FALSE, lib->ns))
			return send_fixture(method, out,
				"<config-auth client='vpn' type='complete' aggregate-auth-version='2'>"
				"<auth id='success'/></config-auth>");
		return send_fixture(method, out,
			"<config-auth client='vpn' type='complete' aggregate-auth-version='2'>"
			"<auth id='success'/><config/></config-auth>");
	}
	if (reply.id == 42) {
		if (!verify_response((struct method *)method, &reply)) {
			DBG1(DBG_IKE, "Test peer rejected certificate proof");
			return FAILED;
		}
		DBG1(DBG_IKE, "Test peer verified certificate proof");
		int delay = lib->settings->get_int(lib->settings,
			"%s.plugins.eap-oc.test_delay", 0, lib->ns);
		if (delay > 0 && delay <= 20) {
			DBG1(DBG_IKE, "Test peer delaying password challenge by %d seconds", delay);
			sleep(delay);
		}
		set_id(method, 43);
		if (lib->settings->get_bool(lib->settings,
				"%s.plugins.eap-oc.test_main", FALSE, lib->ns))
			return send_fixture(method, out,
				"<config-auth type='auth-request' client='vpn'><version who='sg'>test</version>"
				"<opaque is-for='sg'><tunnel-group>LabGroup</tunnel-group>"
				"<config-hash>00981</config-hash></opaque><csport>443</csport>"
				"<auth id='main'><form><input name='username' type='text'/>"
				"<input name='password' type='password'/></form></auth></config-auth>");
		return send_fixture(method, out,
			"<config-auth client='vpn' type='auth-request' aggregate-auth-version='2'>"
			"<auth id='login'><form><input type='password' name='password'/>"
			"</form></auth></config-auth>");
	}
	if (reply.id != 41 ||
	    reply.data[0] || reply.data[1] ||
	    reply.data[2] * 256U + reply.data[3] != reply.len - 4 ||
	    oc_agg_read(&xml, (char *)reply.data + 4, reply.len - 4, OC_AGG_IKE))
		return FAILED;
	root = xmlDocGetRootElement(xml.doc);
	xmlChar *type = xmlGetProp(root, BAD_CAST "type");
	xmlChar *version = xmlNodeGetContent(xml.first);
	ok = xmlStrEqual(type, BAD_CAST "init") &&
	     xmlStrEqual(xml.first->name, BAD_CAST "version") &&
	     xmlStrEqual(version, BAD_CAST "OpenConnect");
	xmlFree(type);
	xmlFree(version);
	if (ok) {
		/* The client identity follows the version element. */
		xmlNode *extra;
		for (extra = xml.first->next; extra; extra = extra->next) {
			if (xmlStrEqual(extra->name, BAD_CAST "device-id") ||
			    xmlStrEqual(extra->name, BAD_CAST "mac-address-list") ||
			    xmlStrEqual(extra->name, BAD_CAST "capabilities"))
				continue;
			ok = FALSE;
			break;
		}
	}
	oc_agg_release(&xml);
	if (!ok)
		return FAILED;
	DBG1(DBG_IKE, "Test peer verified OpenConnect init");
	set_id(method, 42);
	if (lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.test_cert_port", FALSE, lib->ns)) {
		DBG1(DBG_IKE, "Test peer requested certificate with csport zero");
		return send_fixture(method, out,
			"<config-auth client='vpn' type='auth-request' aggregate-auth-version='2'>"
			"<csport>0</csport><client-cert-request/></config-auth>");
	}
	return send_fixture(method, out,
		"<config-auth client='vpn' type='auth-request' aggregate-auth-version='2'>"
		"<client-cert-request/></config-auth>");
}

/* Only the optional third lab node is configured with a redirect target. */
static bool redirect_target(const char *setting, identification_t **gateway)
{
	char *ip = lib->settings->get_str(lib->settings,
			"%s.plugins.eap-oc.%s", NULL, lib->ns, setting);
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

static bool redirect_init(redirect_provider_t *provider, ike_sa_t *sa,
			  identification_t **gateway)
{
	return redirect_target("test_redirect", gateway);
}

static bool redirect_auth(redirect_provider_t *provider, ike_sa_t *sa,
			  identification_t **gateway)
{
	return redirect_target("test_redirect_auth", gateway);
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

/* Check the received CP independently of the sender's log. */
static bool inspect_request(listener_t *listener, ike_sa_t *sa, message_t *msg,
			    bool incoming, bool plain)
{
	cp_payload_t *cp;
	configuration_attribute_t *attr;
	enumerator_t *it;
	unsigned versions = 0, addresses = 0;
	bool valid = FALSE;

	if (!incoming || !plain || !msg->get_request(msg) ||
	    msg->get_exchange_type(msg) != IKE_AUTH)
		return TRUE;
	cp = (cp_payload_t *)msg->get_payload(msg, PLV2_CONFIGURATION);
	if (!cp || cp->get_type(cp) != CFG_REQUEST)
		return TRUE;
	it = cp->create_attribute_enumerator(cp);
	while (it->enumerate(it, &attr)) {
		if (attr->get_type(attr) == APPLICATION_VERSION) {
			versions++;
			valid = chunk_equals(attr->get_chunk(attr), chunk_from_str("OpenConnect (IKEv2)"));
		}
		if (attr->get_type(attr) == INTERNAL_IP4_ADDRESS)
			addresses++;
	}
	it->destroy(it);
	if (addresses == 1 && versions == 1 && valid)
		DBG1(DBG_IKE, "Test peer verified OpenConnect application information with IPv4 request");
	if (addresses == 1 && versions == 0)
		DBG1(DBG_IKE, "Test peer verified IPv4 request without application information");
	return TRUE;
}

static listener_t test_listener = { .message = inspect_request };
