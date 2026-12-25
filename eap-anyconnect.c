/* SPDX-License-Identifier: LGPL-2.1-only */
#include <config.h>
#include <errno.h>
#include <libxml/chvalid.h>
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

/* libcharon supplies the four-byte generic IKE payload header. */
#define XML_OFFSET 16
static void xml_header(uint8_t *out, uint8_t id, size_t total)
{
	size_t len = total - XML_OFFSET;
	const uint8_t header[XML_OFFSET] = {
		OC_EAP_RESPONSE, id, total >> 8, total & 255, 254,
		OC_AC_PEN >> 16, (OC_AC_PEN >> 8) & 255, OC_AC_PEN & 255,
		OC_AC_METHOD >> 24, (OC_AC_METHOD >> 16) & 255,
		(OC_AC_METHOD >> 8) & 255, OC_AC_METHOD & 255,
		0, 0, len >> 8, len & 255
	};
	memcpy(out, header, sizeof(header));
}

static int init_frame(uint8_t id, uint8_t *out, size_t capacity)
{
	static const char xml[] =
		"<config-auth client=\"vpn\" type=\"init\" aggregate-auth-version=\"2\">"
		"<version who=\"vpn\">OpenConnect</version></config-auth>";
	const size_t total = XML_OFFSET + sizeof(xml) - 1;

	if (capacity < total)
		return -ENOSPC;
	xml_header(out, id, total);
	memcpy(out + XML_OFFSET, xml, sizeof(xml) - 1);
	return (int)total;
}

int oc_eap_ac_init(const struct oc_eap_ac *state, uint8_t *out, size_t capacity)
{
	if (!state || !out || state->agg.event != OC_AGG_HELLO)
		return -EINVAL;
	return init_frame(state->id, out, capacity);
}

int oc_eap_ac_ack(const struct oc_eap_ac *state, uint8_t *out, size_t capacity)
{
	static const char xml[] =
		"<config-auth client=\"vpn\" type=\"ack\" aggregate-auth-version=\"2\">"
		"<version who=\"vpn\">OpenConnect</version></config-auth>";
	const size_t total = XML_OFFSET + sizeof(xml) - 1;

	if (!state || !out || state->agg.event != OC_AGG_COMPLETE || !state->agg.bare_completion)
		return -EINVAL;
	if (capacity < total)
		return -ENOSPC;
	xml_header(out, state->id, total);
	memcpy(out + XML_OFFSET, xml, sizeof(xml) - 1);
	return (int)total;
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

/* Two passes so an invalid string or short buffer never leaves a partial
 * credential in the output. Inputs must be stable and separate from out. */
static int escaped_text(const uint8_t *data, size_t len, uint8_t *out)
{
	size_t i = 0, pos = 0;

	if (!data || !len || len > UINT16_MAX)
		return -EINVAL;
	while (i < len) {
		int width = len - i > 4 ? 4 : (int)(len - i);
		int cp = xmlGetUTF8Char(data + i, &width);
		const char *entity = NULL;
		size_t count;

		if (cp < 0 || !xmlIsChar(cp) || width <= 0 || (size_t)width > len - i ||
		    (width == 2 && cp < 128) || (width == 3 && cp < 2048) ||
		    (width == 4 && cp < 65536))
			return -EINVAL;
		switch (cp) {
		case '&': entity = "&amp;"; break;
		case '<': entity = "&lt;"; break;
		case '>': entity = "&gt;"; break;
		case '\r': entity = "&#13;"; break;
		}
		count = entity ? strlen(entity) : (size_t)width;
		if (out)
			memcpy(out + pos, entity ? (const uint8_t *)entity : data + i, count);
		pos += count;
		i += width;
	}
	return (int)pos;
}

int oc_eap_ac_login(const struct oc_eap_ac *state,
		    const uint8_t *user, size_t user_len,
		    const uint8_t *password, size_t password_len,
		    uint8_t *out, size_t capacity)
{
	static const char start[] =
		"<config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\">"
		"<version who=\"vpn\">OpenConnect</version><auth>";
	static const char username[] = "<username>", enduser[] = "</username>";
	static const char pass[] = "<password>", end[] = "</password></auth></config-auth>";
	size_t total = XML_OFFSET + sizeof(start) + sizeof(pass) + sizeof(end) - 3;
	int u = 0, p;
	uint8_t *dest;

	if (!state || state->agg.event != OC_AGG_PASSWORD || !out)
		return -EINVAL;
	if (state->agg.username_requested) {
		u = escaped_text(user, user_len, NULL);
		if (u < 0)
			return u;
		total += sizeof(username) + sizeof(enduser) - 2 + u;
	} else if (user || user_len)
		return -EINVAL;
	p = escaped_text(password, password_len, NULL);
	if (p < 0)
		return p;
	total += p;
	if (total > UINT16_MAX - 4 || total > capacity)
		return -ENOSPC;
	xml_header(out, state->id, total);
	dest = out + XML_OFFSET;
	memcpy(dest, start, sizeof(start) - 1);
	dest += sizeof(start) - 1;
	if (u) {
		memcpy(dest, username, sizeof(username) - 1);
		dest += sizeof(username) - 1;
		escaped_text(user, user_len, dest);
		dest += u;
		memcpy(dest, enduser, sizeof(enduser) - 1);
		dest += sizeof(enduser) - 1;
	}
	memcpy(dest, pass, sizeof(pass) - 1);
	dest += sizeof(pass) - 1;
	escaped_text(password, password_len, dest);
	memcpy(dest + p, end, sizeof(end) - 1);
	return (int)total;
}
