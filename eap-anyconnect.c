/* SPDX-License-Identifier: LGPL-2.1-only */
#include <config.h>
#include <errno.h>
#include <string.h>
#include "eap-anyconnect.h"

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
	    p.vendor != OC_AC_PEN || p.method != OC_AC_METHOD)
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

int oc_eap_ac_init(const struct oc_eap_ac *state, uint8_t *out, size_t capacity)
{
	static const char xml[] =
		"<config-auth client=\"vpn\" type=\"init\" aggregate-auth-version=\"2\">"
		"<version who=\"vpn\">OpenConnect</version></config-auth>";
	const size_t size = sizeof(xml) - 1;
	uint8_t tlv[4 + sizeof(xml) - 1] = { 0, 0, size >> 8, size & 255 };
	uint8_t payload[16 + sizeof(tlv)];
	struct oc_eap_packet request = {
		.code = OC_EAP_REQUEST, .type = 254, .vendor = OC_AC_PEN,
		.method = OC_AC_METHOD,
	};
	int len;

	if (!state || !out || state->agg.event != OC_AGG_HELLO)
		return -EINVAL;
	request.id = state->id;
	memcpy(tlv + 4, xml, size);
	len = oc_ike_eap_reply(&request, tlv, sizeof(tlv), payload, sizeof(payload));
	if (len < 0)
		return len;
	/* libcharon supplies its own generic payload header. */
	if (capacity < (size_t)len - 4)
		return -ENOSPC;
	memcpy(out, payload + 4, len - 4);
	return len - 4;
}
