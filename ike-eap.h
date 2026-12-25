/* SPDX-License-Identifier: LGPL-2.1-only */
#ifndef OC_IKE_EAP_H
#define OC_IKE_EAP_H
#include <stddef.h>
#include <stdint.h>

enum oc_eap_code {
	OC_EAP_REQUEST = 1, OC_EAP_RESPONSE, OC_EAP_SUCCESS, OC_EAP_FAILURE
};

struct oc_eap_packet {
	uint8_t next, code, id, type;
	uint32_t vendor, method; /* Expanded Type only */
	const uint8_t *data; /* borrowed from the input buffer */
	size_t len;
};

/* Raw EAP message supplied by an IKE implementation, without the IKE header. */
int oc_eap_read(struct oc_eap_packet *out, const uint8_t *buf, size_t len);

/* One isolated payload of type 48, including its generic IKE header.
 * Call only after the IKE layer has verified integrity and peer identity.
 * Success here is syntactic only. The caller checks method, ID and state. */
int oc_ike_eap_read(struct oc_eap_packet *out, const uint8_t *buf, size_t len);
/* Return the number of bytes written. Input and output must not overlap. */
int oc_ike_eap_reply(const struct oc_eap_packet *request, const uint8_t *data,
		     size_t len, uint8_t *out, size_t capacity);
#endif
