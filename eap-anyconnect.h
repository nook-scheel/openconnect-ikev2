/* SPDX-License-Identifier: LGPL-2.1-only */
#ifndef OC_EAP_ANYCONNECT_H
#define OC_EAP_ANYCONNECT_H
#include "agg-auth.h"
#include "ike-eap.h"

struct oc_eap_ac {
	struct oc_agg_exchange agg;
	uint8_t id;
};

/* Parse a request from an authenticated IKE peer after retransmission
 * handling. A zero return only identifies the next XML challenge. The peer
 * is responsible for handling policy data before releasing the input. */
int oc_eap_ac_request(struct oc_eap_ac *state, const uint8_t *data, size_t len);
#endif
