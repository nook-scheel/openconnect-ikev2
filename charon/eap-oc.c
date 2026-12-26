/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Экспериментальный адаптер strongSwan. Вход с привязкой к профилю или стенд. */
#include <daemon.h>
#include <plugins/eap_identity/eap_identity.h>
#include <encoding/payloads/cp_payload.h>
#include <encoding/payloads/configuration_attribute.h>
#include <sa/eap/eap_method.h>
#include <encoding/payloads/eap_payload.h>
#include "../eap-anyconnect.h"
#include "../ikev2.h"
#include <credentials/certificates/x509.h>

struct method {
	eap_method_t public;
	chunk_t signed_octets;
	struct oc_eap_ac exchange;
	certificate_t *leaf;
#ifndef OC_TEST_RESPONDER
	struct ikev2_cert_filter filter;
	struct ikev2_bundle bundle;
	identification_t *server, *credential_id;
	uint32_t sa_id;
	timeval_t deadline;
	bool proof_sent, login_sent, profile_auth;
#endif
	bool completion_ready;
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

#ifndef OC_TEST_RESPONDER
static bool auth_expired(struct method *m)
{
	timeval_t now;
	time_monotonic(&now);
	if (timercmp(&now, &m->deadline, <))
		return FALSE;
	DBG1(DBG_IKE, "OpenConnect profile authentication timeout expired");
	return TRUE;
}
#endif

static status_t get_msk(eap_method_t *method, chunk_t *key)
{
	struct method *m = (struct method *)method;

	*key = chunk_empty;
	if (!m->completion_ready) {
		DBG1(DBG_IKE, "OpenConnect refused incomplete EAP exchange");
		return FAILED;
	}
#ifndef OC_TEST_RESPONDER
	if (auth_expired(m))
		return FAILED;
#endif
	/* The lab method authenticates the IKE transcript with a certificate
	 * and exports no MSK. charon must still exchange and verify both
	 * final AUTH payloads (RFC 7296 sections 2.15 and 2.16). */
	return NOT_SUPPORTED;
}

static void dispose(eap_method_t *method)
{
	struct method *m = (struct method *)method;
	chunk_clear(&m->signed_octets);
	if (m->leaf)
		m->leaf->destroy(m->leaf);
#ifndef OC_TEST_RESPONDER
	free(m->bundle.data);
	ikev2_filter_clear(&m->filter);
	DESTROY_IF(m->server);
	DESTROY_IF(m->credential_id);
#endif
	free(m);
}

#ifdef OC_TEST_RESPONDER
#include "../tests/oc-eap-responder.h"
#else
#include <dirent.h>
#include <errno.h>

#include <arpa/inet.h>

/* Check non-forwarding namespaces, including per-interface overrides.
 * This is a precondition for EAP, not enforcement for an established SA. */
static bool forwarding_off(const char *directory)
{
	DIR *dir = opendir(directory);
	struct dirent *entry;
	bool all = FALSE, defaults = FALSE, ok = FALSE;

	if (!dir)
		return FALSE;
	for (;;) {
		char path[512], value[4];
		int len;
		FILE *file;

		errno = 0;
		entry = readdir(dir);
		if (!entry) {
			ok = !errno && all && defaults;
			break;
		}
		if (streq(entry->d_name, ".") || streq(entry->d_name, ".."))
			continue;
		len = snprintf(path, sizeof(path), "%s/%s/forwarding", directory, entry->d_name);
		if (len < 0 || (size_t)len >= sizeof(path))
			break;
		file = fopen(path, "r");
		if (!file)
			break;
		bool disabled = fread(value, 1, sizeof(value), file) == 2 &&
				!ferror(file) && !memcmp(value, "0\n", 2);
		fclose(file);
		if (!disabled)
			break;
		all |= streq(entry->d_name, "all");
		defaults |= streq(entry->d_name, "default");
	}
	closedir(dir);
	return ok;
}

/* Never reinterpret a host-only or dynamic virtual IP as a LAN selector. */
static bool single_address(child_cfg_t *child, bool local, struct in_addr address,
			   uint8_t protocol)
{
	linked_list_t *list = child->get_traffic_selectors(child, local, NULL);
	traffic_selector_t *ts;
	bool ok = FALSE;

	if (!list)
		return FALSE;
	if (list->get_count(list) == 1 && list->get_first(list, (void **)&ts) == SUCCESS &&
	    !ts->is_dynamic(ts) && ts->get_type(ts) == TS_IPV4_ADDR_RANGE &&
	    ts->get_protocol(ts) == protocol) {
		chunk_t expected = chunk_from_thing(address);
		ok = chunk_equals(ts->get_from_address(ts), expected) &&
		     chunk_equals(ts->get_to_address(ts), expected);
	}
	list->destroy_offset(list, offsetof(traffic_selector_t, destroy));
	return ok;
}

/* Each configured service must map to one exact remote selector. Keep
 * the address and port together, never take their Cartesian product. */
static bool tcp_services(child_cfg_t *child, struct in_addr src, const char *services)
{
	linked_list_t *list = child->get_traffic_selectors(child, FALSE, NULL);
	traffic_selector_t *ts;
	enumerator_t *iter;
	struct service {
		struct in_addr address;
		uint16_t port;
		bool matched;
	} allowed[64] = { 0 };
	size_t count = 0, matched = 0;
	bool ok = FALSE;

	if (!list)
		return FALSE;
	do {
		const char *sep = strchr(services, ':');
		char host[INET_ADDRSTRLEN];
		unsigned port = 0;

		if (count == countof(allowed) || !sep || sep == services ||
		    (size_t)(sep - services) >= sizeof(host))
			goto done;
		memcpy(host, services, sep - services);
		host[sep - services] = 0;
		if (inet_pton(AF_INET, host, &allowed[count].address) != 1 ||
		    !allowed[count].address.s_addr || allowed[count].address.s_addr == src.s_addr)
			goto done;
		services = sep + 1;
		if (*services < '1' || *services > '9')
			goto done;
		while (*services >= '0' && *services <= '9') {
			port = port * 10 + (*services++ - '0');
			if (port > UINT16_MAX)
				goto done;
		}
		allowed[count].port = port;
		for (size_t i = 0; i < count; i++)
			if (allowed[i].address.s_addr == allowed[count].address.s_addr &&
			    allowed[i].port == port)
				goto done;
		count++;
		if (!*services)
			break;
		if (*services++ != ',')
			goto done;
	} while (TRUE);
	if (list->get_count(list) != count)
		goto done;
	iter = list->create_enumerator(list);
	while (iter->enumerate(iter, &ts)) {
		if (ts->is_dynamic(ts) || ts->get_type(ts) != TS_IPV4_ADDR_RANGE ||
		    ts->get_protocol(ts) != IPPROTO_TCP ||
		    ts->get_from_port(ts) != ts->get_to_port(ts))
			break;
		for (size_t i = 0; i < count; i++) {
			chunk_t ip = chunk_from_thing(allowed[i].address);
			if (!allowed[i].matched && allowed[i].port == ts->get_from_port(ts) &&
			    chunk_equals(ts->get_from_address(ts), ip) &&
			    chunk_equals(ts->get_to_address(ts), ip)) {
				allowed[i].matched = TRUE;
				matched++;
				break;
			}
		}
	}
	iter->destroy(iter);
	ok = matched == count;
done:
	list->destroy_offset(list, offsetof(traffic_selector_t, destroy));
	return ok;
}

static bool gateway_policy(ike_sa_t *sa)
{
	peer_cfg_t *peer = sa->get_peer_cfg(sa);
	child_cfg_t *child;
	enumerator_t *configs;
	struct in_addr src, dst;
	char *source, *destination, *services;
	bool ok = FALSE;

	source = lib->settings->get_str(lib->settings, "%s.plugins.eap-oc.gateway_source",
				       NULL, lib->ns);
	destination = lib->settings->get_str(lib->settings, "%s.plugins.eap-oc.gateway_destination",
					    NULL, lib->ns);
	services = lib->settings->get_str(lib->settings, "%s.plugins.eap-oc.gateway_tcp",
					 NULL, lib->ns);
	if (!peer || !source || (!!destination == !!services) ||
	    inet_pton(AF_INET, source, &src) != 1 || !src.s_addr)
		return FALSE;
	if (destination && (inet_pton(AF_INET, destination, &dst) != 1 ||
			    !dst.s_addr || src.s_addr == dst.s_addr))
		return FALSE;
	configs = peer->create_child_cfg_enumerator(peer);
	if (configs->enumerate(configs, &child)) {
		ok = child->get_mode(child) == MODE_TUNNEL &&
		     single_address(child, TRUE, src, services ? IPPROTO_TCP : IPPROTO_ICMP) &&
		     (services ? tcp_services(child, src, services) :
				 single_address(child, FALSE, dst, IPPROTO_ICMP)) &&
		     !configs->enumerate(configs, &child);
	}
	configs->destroy(configs);
	return ok;
}

static bool network_policy(ike_sa_t *sa)
{
	char *mode = lib->settings->get_str(lib->settings, "%s.plugins.eap-oc.mode",
					   "host", lib->ns);
	if (!forwarding_off("/proc/sys/net/ipv6/conf"))
		return FALSE;
	if (streq(mode, "host"))
		return forwarding_off("/proc/sys/net/ipv4/conf");
	/* Режим VTI: маршрутизацию пакетов и NAT выполняет интерфейс XFRM хоста.
	 * Здесь проверяем только включённую пересылку IPv4. */
	if (streq(mode, "vti"))
		return !forwarding_off("/proc/sys/net/ipv4/conf");
	if (streq(mode, "gateway") && gateway_policy(sa)) {
		DBG1(DBG_IKE, "OpenConnect verified gateway traffic selectors");
		return TRUE;
	}
	return FALSE;
}

/* A responder may legally narrow a proposal. In gateway mode the configured
 * services are all required, so compare both sets before installing ESP.
 * Consume only the private copy returned by get_traffic_selectors(). */
static bool exact_selectors(child_cfg_t *cfg, bool local, linked_list_t *negotiated)
{
	linked_list_t *expected = cfg->get_traffic_selectors(cfg, local, NULL);
	traffic_selector_t *chosen, *want;
	enumerator_t *outer, *inner;
	bool ok = FALSE;

	if (!expected)
		return FALSE;
	if (!expected->get_count(expected) ||
	    expected->get_count(expected) != negotiated->get_count(negotiated))
		goto done;
	outer = negotiated->create_enumerator(negotiated);
	while (outer->enumerate(outer, &chosen)) {
		inner = expected->create_enumerator(expected);
		while (inner->enumerate(inner, &want)) {
			if (!want->is_dynamic(want) && want->equals(want, chosen)) {
				expected->remove_at(expected, inner);
				want->destroy(want);
				break;
			}
		}
		inner->destroy(inner);
	}
	outer->destroy(outer);
	ok = !expected->get_count(expected);
done:
	expected->destroy_offset(expected, offsetof(traffic_selector_t, destroy));
	return ok;
}

/* The bus is process-wide. Other authentication methods, including the
 * standard certificate-only profiles, do not belong to this plugin. */
static bool our_method(ike_sa_t *sa)
{
	peer_cfg_t *peer = sa ? sa->get_peer_cfg(sa) : NULL;
	auth_cfg_t *auth;
	enumerator_t *rounds;
	bool found = FALSE;

	if (!peer)
		return FALSE;
	rounds = peer->create_auth_cfg_enumerator(peer, TRUE);
	while (rounds->enumerate(rounds, &auth)) {
		if ((uintptr_t)auth->get(auth, AUTH_RULE_AUTH_CLASS) == AUTH_CLASS_EAP &&
		    (uintptr_t)auth->get(auth, AUTH_RULE_EAP_TYPE) == OC_AC_METHOD &&
		    (uintptr_t)auth->get(auth, AUTH_RULE_EAP_VENDOR) == OC_AC_PEN) {
			found = TRUE;
			break;
		}
	}
	rounds->destroy(rounds);
	return found;
}

static bool our_gateway(ike_sa_t *sa)
{
	return streq(lib->settings->get_str(lib->settings, "%s.plugins.eap-oc.mode",
					  "host", lib->ns), "gateway") && our_method(sa);
}

/* RFC 7296 section 3.15.1. Only add our own application information to
 * an existing initial configuration request, before charon encrypts it. */
static bool application_info(listener_t *listener, ike_sa_t *sa, message_t *msg,
			     bool incoming, bool plain)
{
	cp_payload_t *cp;
	configuration_attribute_t *attr;
	enumerator_t *it;
	bool present = FALSE;

	if (incoming || !plain || !msg->get_request(msg) ||
	    msg->get_exchange_type(msg) != IKE_AUTH ||
	    !msg->get_payload(msg, PLV2_ID_INITIATOR) ||
	    !lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.send_app_info",
				     FALSE, lib->ns) || !our_method(sa))
		return TRUE;
	cp = (cp_payload_t *)msg->get_payload(msg, PLV2_CONFIGURATION);
	if (!cp || cp->get_type(cp) != CFG_REQUEST)
		return TRUE;
	it = cp->create_attribute_enumerator(cp);
	while (it->enumerate(it, &attr)) {
		if (attr->get_type(attr) == APPLICATION_VERSION) {
			present = TRUE;
			break;
		}
	}
	it->destroy(it);
	if (!present) {
		attr = configuration_attribute_create_chunk(PLV2_CONFIGURATION_ATTRIBUTE,
				APPLICATION_VERSION, chunk_from_str("OpenConnect (IKEv2)"));
		cp->add_attribute(cp, attr);
	}
	return TRUE;
}

static bool check_negotiated(listener_t *listener, ike_sa_t *sa, child_sa_t *child,
			     narrow_hook_t phase, linked_list_t *local, linked_list_t *remote)
{
	child_cfg_t *cfg;
	traffic_selector_t *ts;

	if ((phase != NARROW_INITIATOR_POST_NOAUTH && phase != NARROW_INITIATOR_POST_AUTH &&
	     phase != NARROW_RESPONDER_POST) || !our_gateway(sa))
		return TRUE;
	cfg = child ? child->get_config(child) : NULL;
	if (cfg && cfg->get_mode(cfg) == MODE_TUNNEL &&
	    exact_selectors(cfg, TRUE, local) && exact_selectors(cfg, FALSE, remote)) {
		DBG1(DBG_IKE, "OpenConnect verified negotiated gateway selectors");
		return TRUE;
	}
	/* An empty set aborts installation. Never add, rewrite or restore
	 * selectors the peer did not authorize. TRUE retains the listener. */
	while (remote->remove_first(remote, (void **)&ts) == SUCCESS)
		ts->destroy(ts);
	DBG1(DBG_IKE, "OpenConnect rejected incomplete gateway selectors");
	return TRUE;
}

static listener_t gateway_listener = { .narrow = check_negotiated, .message = application_info };

/* A redirect changes the destination address, never the trusted identity.
 * Require a completed public-key authentication round for that identity. */
static bool authenticated_server(ike_sa_t *sa, identification_t *server)
{
	enumerator_t *rounds = sa->create_auth_cfg_enumerator(sa, FALSE);
	auth_cfg_t *cfg;
	bool ok = FALSE;

	while (rounds->enumerate(rounds, &cfg)) {
		identification_t *id = cfg->get(cfg, AUTH_RULE_IDENTITY);
		if (id && server->equals(server, id) &&
		    (uintptr_t)cfg->get(cfg, AUTH_RULE_AUTH_CLASS) == AUTH_CLASS_PUBKEY &&
		    cfg->get(cfg, AUTH_RULE_SUBJECT_CERT)) {
			ok = TRUE;
			break;
		}
	}
	rounds->destroy(rounds);
	return ok;
}

/* The IKE identity of the gateway may be a DN while the profile names an
 * FQDN. Accept that pair only when the authenticated server certificate
 * carries the profile host in its subjectAltName list. */
static bool cert_covers_host(ike_sa_t *sa, identification_t *server,
			     const char *host)
{
	enumerator_t *rounds = sa->create_auth_cfg_enumerator(sa, FALSE);
	identification_t *fqdn = identification_create_from_string((char *)host);
	auth_cfg_t *cfg;
	bool ok = FALSE;

	while (rounds->enumerate(rounds, &cfg)) {
		identification_t *id = cfg->get(cfg, AUTH_RULE_IDENTITY);
		certificate_t *cert = cfg->get(cfg, AUTH_RULE_SUBJECT_CERT);

		if (id && server->equals(server, id) && cert &&
		    (uintptr_t)cfg->get(cfg, AUTH_RULE_AUTH_CLASS) == AUTH_CLASS_PUBKEY &&
		    cert->has_subject(cert, fqdn) == ID_MATCH_PERFECT) {
			ok = TRUE;
			break;
		}
	}
	rounds->destroy(rounds);
	fqdn->destroy(fqdn);
	return ok;
}

/* Bind the local profile once, before replying to hello. Never derive the
 * profile name or the server identity from the EAP challenge. */
static bool bind_profile(struct method *m, ike_sa_t *sa)
{
	identification_t *server = sa->get_other_id(sa), *identity;
	auth_cfg_t *local;
	struct ikev2_profile_info info;
	char *name, *host = NULL, *auth_host;
	chunk_t fqdn;
	bool match;

	if (!server || (server->get_type(server) != ID_FQDN &&
			server->get_type(server) != ID_DER_ASN1_DN) ||
	    !authenticated_server(sa, server)) {
		DBG1(DBG_IKE, "OpenConnect requires authenticated IKE server identity");
		return FALSE;
	}
	name = lib->settings->get_str(lib->settings, "%s.plugins.eap-oc.profile",
				      NULL, lib->ns);
	time_monotonic(&m->deadline);
	if (!name || !*name || ikev2_profile_load(OC_IKE_PROFILE, name, &host,
						  &m->filter, &info) != 1)
		return FALSE;
	if (info.has_group || info.has_pins) {
		DBG1(DBG_IKE, "OpenConnect unsupported profile group or certificate pins");
		free(host);
		return FALSE;
	}
	timeval_add_ms(&m->deadline, info.auth_seconds * 1000);
	if (server->get_type(server) == ID_FQDN) {
		fqdn = server->get_encoding(server);
		match = fqdn.len && strlen(host) == fqdn.len && !memchr(fqdn.ptr, 0, fqdn.len) &&
			!strncasecmp(host, (char *)fqdn.ptr, fqdn.len);
	} else {
		match = cert_covers_host(sa, server, host);
	}
	/* Разрешение на проверку входа относится только к имени из локального
	 * профиля. REDIRECT не меняет его. Стендовые режимы несовместимы. */
	auth_host = lib->settings->get_str(lib->settings, "%s.plugins.eap-oc.auth_host",
					  NULL, lib->ns);
	if (auth_host) {
		const char *mode = lib->settings->get_str(lib->settings,
					"%s.plugins.eap-oc.mode", "host", lib->ns);
		if (!match || !*auth_host || strcasecmp(auth_host, host) ||
		    (strcmp(mode, "host") && strcmp(mode, "vti")) ||
		    lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.lab_proof", FALSE, lib->ns) ||
		    lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.lab_login", FALSE, lib->ns) ||
		    lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.lab_static", FALSE, lib->ns)) {
			free(host);
			DBG1(DBG_IKE, "OpenConnect refused profile authentication settings");
			return FALSE;
		}
		m->profile_auth = TRUE;
	}
	free(host);
	if (!match) {
		DBG1(DBG_IKE, "OpenConnect profile does not match IKE server identity");
		return FALSE;
	}
	m->sa_id = sa->get_unique_id(sa);
	/* IDi may select a connection profile shared by several users. Bind
	 * both credentials to the local EAP identity, even if the responder
	 * starts the expanded method without an EAP-Identity request. */
	local = sa->get_auth_cfg(sa, TRUE);
	if (!local)
		return FALSE;
	identity = local->get(local, AUTH_RULE_EAP_IDENTITY);
	if (!identity)
		identity = sa->get_my_id(sa);
	/* A shared group marker must never select a personal credential,
	 * even if explicitly repeated in the EAP configuration. */
	if (identity && chunk_equals(identity->get_encoding(identity),
				     chunk_from_str("*$AnyConnectClient$*"))) {
		DBG1(DBG_IKE, "OpenConnect requires a separate EAP identity for the group marker");
		return FALSE;
	}
	if (!identity || identity->get_type(identity) == ID_ANY ||
	    !identity->get_encoding(identity).len || identity->contains_wildcards(identity))
		return FALSE;
	m->credential_id = identity->clone(identity);
	m->server = server->clone(server);
	if (sa->get_redirected_from(sa))
		DBG1(DBG_IKE, "OpenConnect verified profile identity after IKE redirect");
	return m->server != NULL;
}

/* Use strongSwan's standard EAP-Identity method only for an explicit
 * local identity on a verified connection. The generic charon default
 * would otherwise send IDi even when it represents a shared group. */
static eap_method_t *identity_peer(identification_t *server, identification_t *peer)
{
	ike_sa_t *sa = charon->bus->get_sa(charon->bus);
	struct method check = { 0 };
	eap_identity_t *method = NULL;
	auth_cfg_t *cfg;
	identification_t *id;

	if (!server || !peer || !our_method(sa))
		return NULL;
	cfg = sa->get_auth_cfg(sa, TRUE);
	id = cfg ? cfg->get(cfg, AUTH_RULE_EAP_IDENTITY) : NULL;
	if (id && id->equals(id, peer) && peer->get_encoding(peer).len <= 253 &&
	    network_policy(sa) && bind_profile(&check, sa) &&
	    check.server->equals(check.server, server) &&
	    check.credential_id->equals(check.credential_id, peer))
		method = eap_identity_create_peer(server, peer);
	DESTROY_IF(check.credential_id);
	DESTROY_IF(check.server);
	ikev2_filter_clear(&check.filter);
	if (!method)
		DBG1(DBG_IKE, "OpenConnect refused EAP identity disclosure");
	return method ? &method->eap_method : NULL;
}

static certificate_t *select_leaf(identification_t *client, const struct ikev2_cert_filter *filter)
{
	certificate_t *cert, *leaf = NULL;
	enumerator_t *certs;

	if (!client || client->get_type(client) == ID_ANY)
		return NULL;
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
		rc = ikev2_cert_der(der.ptr, der.len, filter);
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
	return leaf;
}

/* Look up only the selected key, after releasing the credential enumerator.
 * The key identifier is a lookup hint. Confirm the actual key pair too. */
static private_key_t *matching_key(certificate_t *leaf)
{
	x509_t *x509 = (x509_t *)leaf;
	chunk_t ski = x509->get_subjectKeyIdentifier(x509);
	public_key_t *pub;
	private_key_t *key = NULL;
	identification_t *id;

	if (!ski.len)
		return NULL;
	pub = leaf->get_public_key(leaf);
	if (!pub)
		return NULL;
	id = identification_create_from_encoding(ID_KEY_ID, ski);
	if (id) {
		key = lib->credmgr->get_private(lib->credmgr, pub->get_type(pub), id, NULL);
		id->destroy(id);
		if (key && !key->belongs_to(key, pub)) {
			key->destroy(key);
			key = NULL;
		}
	}
	pub->destroy(pub);
	return key;
}

static bool prepare_bundle(struct method *m)
{
	chunk_t der = chunk_empty;
	int rc;

	if (!m->leaf->get_encoding(m->leaf, CERT_ASN1_DER, &der))
		return FALSE;
	rc = ikev2_cert_bundle(der.ptr, der.len, &m->filter, &m->bundle);
	chunk_free(&der);
	return rc == 0;
}

static status_t certificate_response(struct method *m, eap_payload_t **out)
{
	chunk_t signature = chunk_empty;
	private_key_t *key;
	uint8_t *wire = NULL;
	int len;
	status_t result = FAILED;

	if (!m->signed_octets.len || m->proof_sent || m->login_sent ||
	    (!m->profile_auth && !lib->settings->get_bool(lib->settings,
					"%s.plugins.eap-oc.lab_proof", FALSE, lib->ns))) {
		DBG1(DBG_IKE, "OpenConnect certificate proof unavailable");
		return FAILED;
	}
	key = matching_key(m->leaf);
	if (!key) {
		DBG1(DBG_IKE, "OpenConnect matching private key unavailable");
		return FAILED;
	}
	if (key->get_type(key) != KEY_RSA || key->get_keysize(key) < 2048 ||
	    !prepare_bundle(m))
		goto done;
	DBG1(DBG_IKE, "OpenConnect matched client certificate and key, prepared PKCS7");
	if (!key->sign(key, SIGN_RSA_EMSA_PKCS1_SHA2_256, NULL, m->signed_octets, &signature))
		goto done;
	wire = malloc(UINT16_MAX);
	if (!wire)
		goto done;
	len = oc_eap_ac_certificate(&m->exchange, m->bundle.data, m->bundle.size,
				    signature.ptr, signature.len, wire, UINT16_MAX);
	if (len <= 0 || auth_expired(m))
		goto done;
	*out = eap_payload_create_data(chunk_create(wire, len));
	if (*out) {
		m->proof_sent = TRUE;
		result = NEED_MORE;
	}
done:
	key->destroy(key);
	chunk_clear(&m->signed_octets);
	chunk_clear(&signature);
	free(wire);
	return result;
}

/* A normal get_shared lookup can also return a wildcard or a key matching
 * just one identity. Require a unique exact pair for the lab exchange. */
static shared_key_t *login_key(identification_t *client, identification_t *server)
{
	shared_key_t *key, *found = NULL;
	id_match_t local, remote;
	enumerator_t *keys = lib->credmgr->create_shared_enumerator(lib->credmgr,
						SHARED_EAP, client, server);

	if (!keys)
		return NULL;
	while (keys->enumerate(keys, &key, &local, &remote)) {
		if (local != ID_MATCH_PERFECT || remote != ID_MATCH_PERFECT)
			continue;
		if (found) {
			found->destroy(found);
			found = NULL;
			break;
		}
		found = key->get_ref(key);
	}
	keys->destroy(keys);
	return found;
}

static status_t login_response(struct method *m, ike_sa_t *sa, eap_payload_t **out)
{
	shared_key_t *key;
	chunk_t user = chunk_empty, password, wire;
	int len;

	if (!m->proof_sent || m->login_sent || !m->credential_id || !authenticated_server(sa, m->server) ||
	    (!m->profile_auth && !lib->settings->get_bool(lib->settings,
					"%s.plugins.eap-oc.lab_login", FALSE, lib->ns))) {
		DBG1(DBG_IKE, "OpenConnect stopped at password form");
		return FAILED;
	}
	m->proof_sent = FALSE;
	if (m->exchange.agg.group[0]) {
		char *group = lib->settings->get_str(lib->settings,
					"%s.plugins.eap-oc.tunnel_group", NULL, lib->ns);
		if (!group || strcmp(group, m->exchange.agg.group)) {
			DBG1(DBG_IKE, "OpenConnect refused unexpected EAP tunnel group");
			return FAILED;
		}
	}
	if (m->exchange.agg.username_requested || m->exchange.agg.v2_main) {
		char *name = lib->settings->get_str(lib->settings,
					"%s.plugins.eap-oc.username", NULL, lib->ns);
		if (!name || !*name)
			return FAILED;
		user = chunk_create((uint8_t *)name, strlen(name));
	}
	key = login_key(m->credential_id, m->server);
	if (!key) {
		DBG1(DBG_IKE, "OpenConnect requires a unique EAP key for both identities");
		return FAILED;
	}
	password = key->get_key(key);
	wire = chunk_alloc(UINT16_MAX);
	if (!wire.ptr) {
		key->destroy(key);
		return FAILED;
	}
	len = oc_eap_ac_login(&m->exchange, user.ptr, user.len, password.ptr,
			      password.len, wire.ptr, wire.len);
	key->destroy(key);
	if (len > 0 && !auth_expired(m))
		*out = eap_payload_create_data(chunk_create(wire.ptr, len));
	chunk_clear(&wire);
	m->login_sent = *out != NULL;
	return *out ? NEED_MORE : FAILED;
}

static status_t initiate(eap_method_t *method, eap_payload_t **out)
{
	return FAILED;
}

static status_t process_request(eap_method_t *method, eap_payload_t *in,
				eap_payload_t **out)
{
	struct method *m = (struct method *)method;
	ike_sa_t *sa = charon->bus->get_sa(charon->bus);
	chunk_t data = in->get_data(in);
	uint8_t payload[2048];
	int len;

	/* A new request after ACK invalidates that completion. */
	m->completion_ready = FALSE;
	DBG1(DBG_IKE, "OC plugin processing EAP request");
	*out = NULL;
	if (!sa || !network_policy(sa)) {
		DBG1(DBG_IKE, "OpenConnect network policy refused");
		return FAILED;
	}
	if ((!m->server && !bind_profile(m, sa)) ||
	    m->sa_id != sa->get_unique_id(sa) ||
	    !m->server->equals(m->server, sa->get_other_id(sa)))
		return FAILED;
	if (auth_expired(m))
		return FAILED;
	len = oc_eap_ac_request(&m->exchange, data.ptr, data.len);
	if (len) {
		DBG1(DBG_IKE, "OpenConnect rejected EAP request (code %d)", len);
		return FAILED;
	}
	m->id = m->exchange.id;
	if (m->profile_auth &&
	    (m->exchange.agg.event == OC_AGG_COMPLETE ||
	     m->exchange.agg.event == OC_AGG_CONFIG_REQUIRED)) {
		/* Манифесты из XML-конфигурации не устанавливаем: подтверждаем сеанс,
		 * а сетевые параметры и маршруты приходят штатно через IKEv2 CP. */
		if (!m->login_sent || !authenticated_server(sa, m->server) ||
		    (len = oc_eap_ac_session_ack(&m->exchange, payload, sizeof(payload))) < 0) {
			DBG1(DBG_IKE, "OpenConnect refused profile session completion");
			return FAILED;
		}
		*out = eap_payload_create_data(chunk_create(payload, len));
		m->completion_ready = *out != NULL;
		DBG1(DBG_IKE, "OpenConnect sending profile session ACK");
		return *out ? NEED_MORE : FAILED;
	}
	if (m->exchange.agg.event == OC_AGG_COMPLETE) {
		/* Restrict this experimental completion profile to the test domain.
		 * No negotiation or fallback from a key-generating method. The DN
		 * form names only the lab gateway from the eap-dn-static scenario. */
		chunk_t fqdn = m->server->get_encoding(m->server);
		identification_t *lab_dn =
			identification_create_from_string("CN=gateway.example");
		bool lab_peer = chunk_equals(fqdn, chunk_from_str("server.example")) ||
			(lab_dn && m->server->equals(m->server, lab_dn));

		if (lab_dn)
			lab_dn->destroy(lab_dn);
		if (!m->login_sent || !authenticated_server(sa, m->server) ||
		    !lab_peer ||
		    !lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.lab_static",
					     FALSE, lib->ns))
			return FAILED;
		len = oc_eap_ac_ack(&m->exchange, payload, sizeof(payload));
		if (len < 0)
			return FAILED;
		*out = eap_payload_create_data(chunk_create(payload, len));
		m->completion_ready = *out != NULL;
		return *out ? NEED_MORE : FAILED;
	}
	if (m->exchange.agg.event != OC_AGG_HELLO) {
		if (m->exchange.agg.event == OC_AGG_PASSWORD)
			return login_response(m, sa, out);
		if (m->exchange.agg.event == OC_AGG_CONFIG_REQUIRED)
			DBG1(DBG_IKE, "OpenConnect stopped at unprocessed configuration");
		if (m->exchange.agg.event == OC_AGG_CERTIFICATE) {
			DBG1(DBG_IKE, "OpenConnect received certificate challenge");
			m->leaf = select_leaf(m->credential_id, &m->filter);
			if (!m->leaf)
				DBG1(DBG_IKE, "OpenConnect certificate selection refused");
			else
				return certificate_response(m, out);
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
#ifdef OC_TEST_RESPONDER
	if (lib->settings->get_bool(lib->settings, "%s.plugins.eap-oc.test_personal_id",
				    FALSE, lib->ns)) {
		if (!peer || !chunk_equals(peer->get_encoding(peer), chunk_from_str("client.example"))) {
			DBG1(DBG_IKE, "Test peer refused group ID as user identity");
			return NULL;
		}
		DBG1(DBG_IKE, "Test peer verified separate user identity");
	}
#endif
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

/* The patched daemon computes these locally from its own IKE transcript.
 * There is no API for signing input supplied by the XML peer. */
static bool bind_octets(eap_method_t *method, chunk_t octets)
{
	struct method *m = (struct method *)method;

	if (method->process != process_request || m->signed_octets.ptr || !octets.len)
		return FALSE;
	m->signed_octets = chunk_clone(octets);
	return m->signed_octets.ptr != NULL;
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
		PLUGIN_CALLBACK(eap_method_register, eap_identity_create_server),
		PLUGIN_PROVIDE(EAP_SERVER, EAP_IDENTITY),
		PLUGIN_CALLBACK(register_redirect, NULL),
		PLUGIN_PROVIDE(CUSTOM, "oc-test-redirect"),
#else
		PLUGIN_PROVIDE(EAP_PEER_VENDOR, OC_AC_METHOD, OC_AC_PEN),
		PLUGIN_CALLBACK(eap_method_register, identity_peer),
		PLUGIN_PROVIDE(EAP_PEER, EAP_IDENTITY),
#endif
	};
	*out = list;
	return countof(list);
}

static void close_plugin(plugin_t *plugin)
{
#ifndef OC_TEST_RESPONDER
	charon->bus->remove_listener(charon->bus, &gateway_listener);
#else
	charon->bus->remove_listener(charon->bus, &test_listener);
#endif
	lib->set(lib, "oc-eap-bind-v1", NULL);
	free(plugin);
}

PLUGIN_DEFINE(eap_oc)
{
	plugin_t *plugin = calloc(1, sizeof(*plugin));
	if (plugin && !lib->set(lib, "oc-eap-bind-v1", bind_octets)) {
		free(plugin);
		return NULL;
	}
	if (plugin) {
#ifndef OC_TEST_RESPONDER
		charon->bus->add_listener(charon->bus, &gateway_listener);
#else
		charon->bus->add_listener(charon->bus, &test_listener);
#endif
		plugin->get_name = plugin_name;
		plugin->get_features = features;
		plugin->destroy = close_plugin;
	}
	return plugin;
}
