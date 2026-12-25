/* SPDX-License-Identifier: LGPL-2.1-only */
#include <config.h>
#include "openconnect-internal.h"
#include "ikev2.h"
#include <libvici.h>
#include <string.h>

/* Never submit requests to the system-wide charon socket. A separate
 * daemon owns credentials, allowed peers, authentication and policy. */
int ikev2_vici(const char *name, int initiate)
{
	vici_conn_t *conn;
	vici_req_t *req;
	vici_res_t *res;
	/* libvici 5.9 takes mutable string arguments. */
	char uri[] = "unix:///run/openconnect/charon.vici";
	char start[] = "initiate", stop[] = "terminate";
	char ike[] = "ike", fmt[] = "%s", timeout[] = "timeout", ms[] = "15000";
	char empty[] = "", success[] = "success";
	int rc = 1;

	if (strncmp(name, "oc-", 3) || !name[3] || strlen(name) > 63 ||
	    name[strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")]) {
		fprintf(stderr, _("Expected a dedicated IKE configuration named oc-<name>\n"));
		return 1;
	}

	vici_init();
	conn = vici_connect(uri);
	if (!conn) {
		perror("VICI /run/openconnect/charon.vici");
		goto done;
	}

	req = vici_begin(initiate ? start : stop);
	vici_add_key_valuef(req, ike, fmt, name);
	vici_add_key_valuef(req, timeout, ms);
	res = vici_submit(req, conn);
	if (!res) {
		perror("VICI");
	} else {
		if (!strcmp(vici_find_str(res, empty, success), "yes")) {
			puts(initiate ? _("IKE SA established. No IPsec tunnel requested.") :
					_("IKE SA terminated."));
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
