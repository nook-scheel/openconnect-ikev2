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

static int init_frame(uint8_t id, uint8_t *out, size_t capacity)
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

	request.id = id;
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

int oc_eap_ac_init(const struct oc_eap_ac *state, uint8_t *out, size_t capacity)
{
	if (!state || !out || state->agg.event != OC_AGG_HELLO)
		return -EINVAL;
	return init_frame(state->id, out, capacity);
}

static void append_field(uint8_t *out, uint8_t type, const uint8_t *data, size_t len)
{
	out[0] = 0;
	out[1] = type;
	out[2] = len >> 8;
	out[3] = len;
	memcpy(out + 4, data, len);
}

int oc_eap_ac_certificate(const struct oc_eap_ac *state,
			  const uint8_t *bundle, size_t bundle_len,
			  const uint8_t *proof, size_t proof_len,
			  uint8_t *out, size_t capacity)
{
	uint8_t prefix[256];
	size_t total;
	int len;

	if (!state || state->agg.event != OC_AGG_CERTIFICATE || !bundle || !bundle_len ||
	    !proof || !proof_len || !out)
		return -EINVAL;
	if (bundle_len > UINT16_MAX || proof_len > UINT16_MAX)
		return -ENOSPC;
	len = init_frame(state->id, prefix, sizeof(prefix));
	if (len < 0)
		return len;
	total = len + 8 + bundle_len + proof_len;
	/* Reserve space for the generic IKE payload header. */
	if (total > UINT16_MAX - 4 || total > capacity)
		return -ENOSPC;
	memcpy(out, prefix, len);
	out[2] = total >> 8;
	out[3] = total;
	append_field(out + len, 3, bundle, bundle_len);
	append_field(out + len + 4 + bundle_len, 1, proof, proof_len);
	return (int)total;
}
