/* SPDX-License-Identifier: LGPL-2.1-only */
#ifndef OC_AGG_AUTH_H
#define OC_AGG_AUTH_H

#include <stddef.h>
#include <libxml/tree.h>

/* The SSL transport also sees legacy documents without a config-auth root. */
enum oc_agg_format {
	OC_AGG_SSL,
	OC_AGG_IKE
};

struct oc_agg_message {
	xmlDoc *doc;
	xmlNode *first;
};

int oc_agg_read(struct oc_agg_message *msg, const char *data, size_t len,
		enum oc_agg_format format);
void oc_agg_release(struct oc_agg_message *msg);

/* Local progress, never proof that the peer authenticated us. The IKE
 * transport must separately establish trust and verify the final result. */
enum oc_agg_event {
	OC_AGG_START,
	OC_AGG_HELLO,
	OC_AGG_CERTIFICATE,
	OC_AGG_PASSWORD,
	OC_AGG_COMPLETE,
	OC_AGG_CONFIG_REQUIRED,
	OC_AGG_STOP
};

struct oc_agg_exchange {
	enum oc_agg_event event;
	int username_requested;
	char group[65], config_hash[33];
	/* Версия 2: форма main с opaque, csport 0 и без поля имени в форме. */
	int v2_main;
	/* Only a bare completion, without session data or pushed policy. */
	int bare_completion;
};

/* Consume one length-delimited XML challenge for a certificate + password
 * profile. After a negative return the caller must discard this exchange.
 * The caller resolves transport retransmissions before passing messages in. */
int oc_agg_consume(struct oc_agg_exchange *exchange, const char *data, size_t len);
#endif
