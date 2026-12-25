/* SPDX-License-Identifier: LGPL-2.1-only */
#include <config.h>
#include "openconnect-internal.h"
#include "ikev2.h"
#include <libvici.h>
#include <string.h>

static int valid_config_name(const char *name)
{
	return !strncmp(name, "oc-", 3) && name[3] && strlen(name) <= 63 &&
		!name[strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")];
}

/* Control events arrive on a libvici thread. Keep no shared state, and
 * never copy log lines, peer-supplied values or credentials into CLI output.
 * These hints do not determine the result of the operation. */
static void negotiation_hint(void *user, char *event, vici_res_t *msg)
{
	char group[] = "group", message[] = "msg", empty[] = "";
	const char *tag = vici_find_str(msg, empty, group);
	const char *line = vici_find_str(msg, empty, message);

	if (!strcmp(tag, "ENC") &&
	    !strcmp(line, "parsed IKE_AUTH response 1 [ N(AUTH_FAILED) ]"))
		fputs(_("First IKE_AUTH reply contained only AUTH_FAILED. No EAP challenge received.\n"), stderr);
	else if (!strcmp(tag, "IKE") &&
		 !strcmp(line, "OpenConnect profile authentication timeout expired"))
		fputs(_("EAP authentication exceeded the profile time limit.\n"), stderr);
	else if (!strcmp(tag, "IKE") &&
		 !strcmp(line, "OpenConnect unsupported profile group or certificate pins"))
		fputs(_("Native EAP cannot apply this profile's group or certificate pins.\n"), stderr);
	else if (!strcmp(tag, "IKE") &&
		 !strcmp(line, "OpenConnect network policy refused"))
		fputs(_("Local forwarding policy or IPsec selectors rejected the connection.\n"), stderr);
	else if (!strcmp(tag, "IKE") &&
		 !strcmp(line, "OpenConnect rejected incomplete gateway selectors"))
		fputs(_("Negotiated IPsec selectors do not cover the configured gateway services.\n"), stderr);
	else if (!strcmp(tag, "IKE") &&
		 !strcmp(line, "OpenConnect stopped at unprocessed configuration"))
		fputs(_("Server configuration requires processing before tunnel setup.\n"), stderr);
	else if (!strcmp(tag, "IKE") &&
		 !strcmp(line, "closing IKE_SA due CHILD_SA setup failure"))
		fputs(_("IPsec setup failed after IKE authentication. Closing the IKE session.\n"), stderr);
}

/* Never submit requests to the system-wide charon socket. A separate
 * daemon owns credentials, allowed peers, authentication and policy. */
int ikev2_vici(const char *name, const char *child, int initiate)
{
	vici_conn_t *conn;
	vici_req_t *req;
	vici_res_t *res;
	/* libvici 5.9 takes mutable string arguments. */
	char uri[] = "unix:///run/openconnect/charon.vici";
	char start[] = "initiate", stop[] = "terminate";
	char child_key[] = "child", log_event[] = "control-log";
	char ike[] = "ike", fmt[] = "%s", timeout[] = "timeout", ms_format[] = "%u";
	unsigned wait_ms = 15000;
	char empty[] = "", success[] = "success";
	int rc = 1;

	if (!valid_config_name(name) || (child && (!initiate || !valid_config_name(child)))) {
		fprintf(stderr, _("Expected a dedicated IKE configuration named oc-<name>\n"));
		return 1;
	}

	/* Allow the existing IKE setup budget in addition to the time the
	 * dedicated daemon may spend waiting for EAP authentication. */
	if (child) {
		int seconds = ikev2_profile_timeout(OC_IKE_PROFILE);
		if (seconds < 0) {
			fprintf(stderr, _("Cannot read authentication timeout from the IKE profile.\n"));
			return 1;
		}
		wait_ms += (unsigned)seconds * 1000;
	}
	vici_init();
	conn = vici_connect(uri);
	if (!conn) {
		perror("VICI /run/openconnect/charon.vici");
		goto done;
	}

	/* Older daemons may not offer this optional event. */
	if (initiate)
		vici_register(conn, log_event, negotiation_hint, NULL);
	req = vici_begin(initiate ? start : stop);
	vici_add_key_valuef(req, ike, fmt, name);
	if (child)
		vici_add_key_valuef(req, child_key, fmt, child);
	vici_add_key_valuef(req, timeout, ms_format, wait_ms);
	res = vici_submit(req, conn);
	if (!res) {
		perror("VICI");
	} else {
		if (!strcmp(vici_find_str(res, empty, success), "yes")) {
			if (child)
				puts(_("IPsec CHILD SA established."));
			else if (initiate)
				puts(_("IKE SA established. No IPsec tunnel requested."));
			else
				puts(_("IKE SA terminated."));
			rc = 0;
		} else {
			fprintf(stderr, _("IKE request failed. Check the dedicated charon log.\n"));
		}
		vici_free_res(res);
	}
	vici_disconnect(conn);
done:
	vici_deinit();
	return rc;
}
