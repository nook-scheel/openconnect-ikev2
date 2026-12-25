/* SPDX-License-Identifier: LGPL-2.1-only */
#include <config.h>
#include <errno.h>
#include "eap-anyconnect.h"

/* Experimental wire format, documented in IKEV2.md. */
#define CISCO_PEN 9
#define AC_METHOD 0x44425250

int oc_eap_ac_request(struct oc_eap_ac *state, const uint8_t *data, size_t len)
{
	struct oc_eap_ac next = *state;
	enum oc_agg_event previous = next.agg.event;
	struct oc_eap_packet p;
	const uint8_t *xml;
	size_t xml_len;
	int rc;

	*state = (struct oc_eap_ac){ .agg.event = OC_AGG_STOP };
	if (oc_eap_read(&p, data, len))
		return -EINVAL;
	if (p.code == OC_EAP_FAILURE)
		return -EACCES;
	if (p.code != OC_EAP_REQUEST || p.type != 254 ||
	    p.vendor != CISCO_PEN || p.method != AC_METHOD)
		return -EINVAL;
	if (next.agg.event != OC_AGG_START && p.id == next.id)
		return -EINVAL;

	/* Accept exactly one XML TLV. Never silently discard additional
	 * signature, certificate or unknown fields. */
	if (p.len < 4 || p.data[0] || p.data[1])
		return -EINVAL;
	xml_len = (p.data[2] << 8) | p.data[3];
	if (!xml_len || xml_len != p.len - 4)
		return -EINVAL;
	xml = p.data + 4;
	rc = oc_agg_consume(&next.agg, (const char *)xml, xml_len);
	if (rc)
		return rc;
	if (previous == OC_AGG_START && next.agg.event != OC_AGG_HELLO)
		return -EINVAL;
	next.id = p.id;
	*state = next;
	return 0;
}
