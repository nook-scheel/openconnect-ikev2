/* SPDX-License-Identifier: LGPL-2.1-only */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include "../ikev2.h"

int main(void)
{
	struct ikev2_cert_filter filter = { "Example Inc", "VPN Users", "1.2.3.4" };
	struct ikev2_bundle bundle;
	unsigned char buf[65536];
	size_t len = fread(buf, 1, sizeof(buf), stdin);
	int rc;

	if (ferror(stdin))
		return 2;
	if (ikev2_cert_bundle(buf, len, &filter, &bundle))
		return bundle.data || bundle.size ? 2 : 1;
	rc = fwrite(bundle.data, 1, bundle.size, stdout) == bundle.size ? 0 : 2;
	free(bundle.data);
	return rc;
}
