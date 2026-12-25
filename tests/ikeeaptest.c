/* SPDX-License-Identifier: LGPL-2.1-only */
#include <config.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include "../ike-eap.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)

int main(void)
{
	uint8_t identity[] = { 0,0,0,9, 1,255,0,5, 1 };
	uint8_t expected[] = { 0,0,0,12, 2,255,0,8, 1,'a','b','c' };
	uint8_t expanded[] = { 41,128,0,18, 1,17,0,14, 254,1,2,3, 255,0,0,1, 0,42 };
	uint8_t result[] = { 0,0,0,8, 3,17,0,4 };
	uint8_t buf[32];
	struct oc_eap_packet p, q;
	size_t i;

	CHECK(!oc_ike_eap_read(&p, identity, sizeof(identity)));
	CHECK(oc_ike_eap_reply(&p, (const uint8_t *)"abc", 3, buf, 12) == 12);
	CHECK(!memcmp(expected, buf, 12));
	CHECK(!oc_ike_eap_read(&p, expanded, sizeof(expanded)));
	CHECK(p.next == 41 && p.id == 17 && p.vendor == 0x010203 && p.method == 0xff000001);
	CHECK(p.len == 2 && !p.data[0] && p.data[1] == 42);
	CHECK(oc_ike_eap_reply(&p, p.data, p.len, buf, 17) == -ENOSPC);
	CHECK(oc_ike_eap_reply(&p, p.data, SIZE_MAX, buf, SIZE_MAX) == -ENOSPC);
	CHECK(oc_ike_eap_reply(&p, p.data, p.len, buf, sizeof(buf)) == 18);
	CHECK(!oc_ike_eap_read(&q, buf, 18));
	CHECK(!q.next && q.code == OC_EAP_RESPONSE && q.id == p.id);
	CHECK(!memcmp(buf + 8, expanded + 8, 10));
	CHECK(oc_ike_eap_reply(&q, NULL, 0, buf, sizeof(buf)) < 0);
	for (i = 0; i < 16; i++) {
		expanded[3] = i;
		expanded[7] = i - 4;
		CHECK(oc_ike_eap_read(&q, expanded, i) < 0 && !q.data);
	}
	for (i = 3; i <= 4; i++) {
		result[4] = i;
		CHECK(!oc_ike_eap_read(&p, result, sizeof(result)) && p.code == i && !p.data);
		CHECK(oc_ike_eap_reply(&p, NULL, 0, buf, sizeof(buf)) < 0);
		identity[4] = i;
		CHECK(oc_ike_eap_read(&p, identity, sizeof(identity)) < 0);
	}
	result[4] = 5;
	CHECK(oc_ike_eap_read(&p, result, sizeof(result)) < 0);
	identity[4] = 1;
	identity[7] = 4;
	CHECK(oc_ike_eap_read(&p, identity, sizeof(identity)) < 0);
	identity[7] = 5;
	identity[3] = 8;
	CHECK(oc_ike_eap_read(&p, identity, sizeof(identity)) < 0);
	return 0;
}
