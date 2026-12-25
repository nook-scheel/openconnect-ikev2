/* SPDX-License-Identifier: LGPL-2.1-only */
#include <config.h>
#include <errno.h>
#include <string.h>
#include "ike-eap.h"

/* RFC 7296 section 3.16 and RFC 3748 section 5.7. */
#define EAP_EXPANDED 254

static unsigned read16(const uint8_t *p)
{
	return (p[0] << 8) | p[1];
}

static void write16(uint8_t *p, unsigned value)
{
	p[0] = value >> 8;
	p[1] = value;
}

int oc_eap_read(struct oc_eap_packet *out, const uint8_t *buf, size_t len)
{
	struct oc_eap_packet p = { 0 };
	size_t offset = 5;

	*out = p;
	if (!buf || len < 4 || len > UINT16_MAX || read16(buf + 2) != len)
		return -EINVAL;
	p.code = buf[0];
	p.id = buf[1];
	switch (p.code) {
	case OC_EAP_SUCCESS:
	case OC_EAP_FAILURE:
		if (len != 4)
			return -EINVAL;
		break;
	case OC_EAP_REQUEST:
	case OC_EAP_RESPONSE:
		if (len < offset || !buf[4])
			return -EINVAL;
		p.type = buf[4];
		if (p.type == EAP_EXPANDED) {
			offset = 12;
			if (len < offset)
				return -EINVAL;
			p.vendor = (buf[5] << 16) | read16(buf + 6);
			p.method = ((uint32_t)read16(buf + 8) << 16) | read16(buf + 10);
		}
		p.data = buf + offset;
		p.len = len - offset;
		break;
	default:
		return -EINVAL;
	}
	*out = p;
	return 0;
}

int oc_ike_eap_read(struct oc_eap_packet *out, const uint8_t *buf, size_t len)
{
	if (!buf || len < 8 || len > UINT16_MAX || read16(buf + 2) != len) {
		*out = (struct oc_eap_packet){ 0 };
		return -EINVAL;
	}
	if (oc_eap_read(out, buf + 4, len - 4))
		return -EINVAL;
	out->next = buf[0];
	return 0;
}

int oc_ike_eap_reply(const struct oc_eap_packet *request, const uint8_t *data,
		     size_t len, uint8_t *out, size_t capacity)
{
	size_t offset, total;

	if (!request || request->code != OC_EAP_REQUEST || !request->type ||
	    request->vendor > 0xffffff || (!data && len) || !out)
		return -EINVAL;
	offset = request->type == EAP_EXPANDED ? 16 : 9;
	if (len > UINT16_MAX - offset || capacity < offset + len)
		return -ENOSPC;
	total = offset + len;
	out[0] = out[1] = 0; /* Last payload */
	write16(out + 2, total);
	out[4] = OC_EAP_RESPONSE;
	out[5] = request->id;
	write16(out + 6, total - 4);
	out[8] = request->type;
	if (request->type == EAP_EXPANDED) {
		out[9] = request->vendor >> 16;
		write16(out + 10, request->vendor);
		write16(out + 12, request->method >> 16);
		write16(out + 14, request->method);
	}
	if (len)
		memcpy(out + offset, data, len);
	return (int)total;
}
