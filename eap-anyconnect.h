/* SPDX-License-Identifier: LGPL-2.1-only */
#ifndef OC_EAP_ANYCONNECT_H
#define OC_EAP_ANYCONNECT_H
#include "agg-auth.h"
#include "ike-eap.h"

/* Experimental wire identifiers, documented in IKEV2.md. */
#define OC_AC_PEN 9
#define OC_AC_METHOD 0x44425250

struct oc_eap_ac {
	struct oc_agg_exchange agg;
	uint8_t id;
};

/* Parse a request from an authenticated IKE peer after retransmission
 * handling. A zero return only identifies the next XML challenge. The peer
 * is responsible for handling policy data before releasing the input. */
int oc_eap_ac_request(struct oc_eap_ac *state, const uint8_t *data, size_t len);
/* Minimal client introduction in raw EAP format. No credentials. */
int oc_eap_ac_init(const struct oc_eap_ac *state, uint8_t *out, size_t capacity);
/* Only for explicitly configured static peers with no pushed state. */
int oc_eap_ac_ack(const struct oc_eap_ac *state, uint8_t *out, size_t capacity);
int oc_eap_ac_session_ack(const struct oc_eap_ac *state, uint8_t *out, size_t capacity);
/* Certificate response for the experimental IKE proof exchange. */
int oc_eap_ac_certificate(const struct oc_eap_ac *state,
			  const uint8_t *bundle, size_t bundle_len,
			  const uint8_t *proof, size_t proof_len,
			  uint8_t *out, size_t capacity);
/* Raw EAP response. Inputs are separate, immutable UTF-8 byte strings.
 * Omit user unless requested. Caller clears the resulting sensitive buffer. */
int oc_eap_ac_login(const struct oc_eap_ac *state,
		    const uint8_t *user, size_t user_len,
		    const uint8_t *password, size_t password_len,
		    uint8_t *out, size_t capacity);
#endif
