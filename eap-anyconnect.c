/* SPDX-License-Identifier: LGPL-2.1-only */
#include <config.h>
#include <errno.h>
#include <stdio.h>
#include <ctype.h>
#include <dirent.h>
#include <unistd.h>
#include <sys/utsname.h>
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
#define EAP_HEADER_LEN 12
#define XML_OFFSET (EAP_HEADER_LEN + 4)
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

static void read_trimmed(const char *path, char *out, size_t cap)
{
	FILE *f = fopen(path, "re");
	size_t n;

	if (!f)
		return;
	n = fread(out, 1, cap - 1, f);
	fclose(f);
	while (n && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' '))
		n--;
	out[n] = 0;
}

/* Keep XML attribute values well-formed even from unexpected local input. */
static void sanitize(char *s)
{
	for (; *s; s++)
		if (*s == '"' || *s == '&' || *s == '<' || *s == '>' || !isprint((unsigned char)*s))
			*s = '.';
}

static void client_identity(char *computer, size_t computer_cap,
			    char *devtype, size_t devtype_cap,
			    char *platform, size_t platform_cap,
			    char *mac, size_t mac_cap)
{
	struct utsname uts;
	struct dirent *de;
	DIR *dir;

	if (!gethostname(computer, computer_cap - 1))
		computer[computer_cap - 1] = 0;
	sanitize(computer);
	read_trimmed("/sys/class/dmi/id/product_name", devtype, devtype_cap);
	if (!*devtype)
		snprintf(devtype, devtype_cap, "unknown");
	sanitize(devtype);
	if (!uname(&uts)) {
		snprintf(platform, platform_cap, "%s %s %s %s",
			 uts.sysname, uts.release, uts.version, uts.machine);
		sanitize(platform);
	}
	dir = opendir("/sys/class/net");
	if (dir) {
		while ((de = readdir(dir))) {
			char path[128];

			if (!strcmp(de->d_name, "lo") || de->d_name[0] == '.')
				continue;
			snprintf(path, sizeof(path), "/sys/class/net/%.100s/address", de->d_name);
			read_trimmed(path, mac, mac_cap);
			if (strlen(mac) == 17) {
				for (char *p = mac; *p; p++)
					if (*p == ':')
						*p = '-';
				break;
			}
			*mac = 0;
		}
		closedir(dir);
	}
	if (!*mac)
		snprintf(mac, mac_cap, "00-00-00-00-00-00");
}

static int device_fields(char *out, size_t capacity)
{
	char computer[64] = "unknown", devtype[64] = "unknown";
	char platform[512] = "unknown", mac[18] = "00-00-00-00-00-00";
	int len;

	client_identity(computer, sizeof(computer), devtype, sizeof(devtype),
			platform, sizeof(platform), mac, sizeof(mac));
	/* Единственный идентификатор, как у контейнерного клиента без него. */
	len = snprintf(out, capacity,
		"<device-id computer-name=\"%s\" device-type=\"%s\" "
		"platform-version=\"%s\" unique-id=\"%s\">linux-64</device-id>"
		"<mac-address-list><mac-address public-interface=\"true\">%s</mac-address>"
		"</mac-address-list>",
		computer, devtype, platform,
		"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
		mac);
	if (len < 0 || (size_t)len >= capacity)
		return -ENOSPC;
	return len;
}

static int init_frame(uint8_t id, uint8_t *out, size_t capacity)
{
	char dev[1024];
	const char *head = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		"<config-auth client=\"vpn\" type=\"init\" aggregate-auth-version=\"2\">"
		"<version who=\"vpn\">OpenConnect</version>";
	const char *caps = "<capabilities><auth-method>multiple-cert</auth-method>"
		"<auth-method>single-sign-on</auth-method>"
		"<auth-method>single-sign-on-v2</auth-method></capabilities></config-auth>";
	int dl, xml_len;

	if (capacity <= XML_OFFSET)
		return -ENOSPC;
	dl = device_fields(dev, sizeof(dev));
	if (dl < 0)
		return dl;
	xml_len = snprintf((char *)out + XML_OFFSET, capacity - XML_OFFSET,
		"%s%s%s", head, dev, caps);
	if (xml_len <= 0 || (size_t)xml_len >= capacity - XML_OFFSET)
		return -ENOSPC;
	xml_header(out, id, XML_OFFSET + xml_len);
	return XML_OFFSET + xml_len;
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

/* Подтверждение сеанса с сетевой конфигурацией: структура как у AnyConnect 4.6. */
int oc_eap_ac_session_ack(const struct oc_eap_ac *state, uint8_t *out, size_t capacity)
{
	static const char head[] = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		"<config-auth client=\"vpn\" type=\"ack\" aggregate-auth-version=\"2\">"
		"<version who=\"vpn\">4.6.03049</version>";
	static const char tail[] = "</config-auth>";
	char dev[1024];
	size_t total;
	int dl;

	if (!state || !out || (state->agg.event != OC_AGG_CONFIG_REQUIRED &&
			       state->agg.event != OC_AGG_COMPLETE))
		return -EINVAL;
	dl = device_fields(dev, sizeof(dev));
	if (dl < 0)
		return dl;
	total = XML_OFFSET + sizeof(head) - 1 + dl + sizeof(tail) - 1;
	if (total > UINT16_MAX - 4 || total > capacity)
		return -ENOSPC;
	xml_header(out, state->id, total);
	uint8_t *d = out + XML_OFFSET;
	memcpy(d, head, sizeof(head) - 1); d += sizeof(head) - 1;
	memcpy(d, dev, dl); d += dl;
	memcpy(d, tail, sizeof(tail) - 1);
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
	uint8_t init[2048];
	uint8_t *p;
	size_t total;
	int len;

	if (!state || state->agg.event != OC_AGG_CERTIFICATE || !bundle || !bundle_len ||
	    !proof || !proof_len || !out)
		return -EINVAL;
	if (bundle_len > UINT16_MAX || proof_len > UINT16_MAX)
		return -ENOSPC;
	len = init_frame(state->id, init, sizeof(init));
	if (len < 0)
		return len;
	total = len + 8 + bundle_len + proof_len;
	/* Reserve space for the generic IKE payload header. */
	if (total > UINT16_MAX - 4 || total > capacity)
		return -ENOSPC;
	/* В ответе на запрос сертификата поле XML идёт после PKCS#7 и подписи. */
	memcpy(out, init, EAP_HEADER_LEN);
	out[2] = total >> 8;
	out[3] = total;
	p = out + EAP_HEADER_LEN;
	append_field(p, 3, bundle, bundle_len);
	p += 4 + bundle_len;
	append_field(p, 1, proof, proof_len);
	p += 4 + proof_len;
	memcpy(p, init + EAP_HEADER_LEN, len - EAP_HEADER_LEN);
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
	char main_start[384];
	const char *prefix = start;
	size_t total, prefix_len = sizeof(start) - 1;
	int u = 0, p;
	uint8_t *dest;

	if (!state || state->agg.event != OC_AGG_PASSWORD || !out)
		return -EINVAL;
	if (state->agg.v2_main) {
		static const char s0[] = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
			"<config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\">"
			"<version who=\"vpn\">4.6.03049</version>";
		static const char s2[] = "<session-token></session-token><session-id></session-id>"
			"<opaque is-for=\"sg\"><tunnel-group>";
		static const char s3[] = "</tunnel-group><auth-method>single-sign-on-v2</auth-method><config-hash>";
		static const char s4[] = "</config-hash></opaque><auth><password>";
		static const char s5[] = "</password><username>";
		static const char s6[] = "</username></auth></config-auth>";
		const char *a = state->agg.group, *b = state->agg.config_hash;
		char dev[1024];
		uint8_t *d;
		int dl;
		size_t size;

		if (!user || !user_len || !password || !password_len ||
		    !a[0] || strspn(a, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != strlen(a) ||
		    !b[0] || strspn(b, "0123456789") != strlen(b))
			return -EINVAL;
		dl = device_fields(dev, sizeof(dev));
		if (dl < 0)
			return dl;
		u = escaped_text(user, user_len, NULL);
		p = escaped_text(password, password_len, NULL);
		if (u < 0 || p < 0)
			return -EINVAL;
		size = XML_OFFSET + sizeof(s0) - 1 + dl + sizeof(s2) - 1 + strlen(a) +
			sizeof(s3) - 1 + strlen(b) + sizeof(s4) - 1 + p +
			sizeof(s5) - 1 + u + sizeof(s6) - 1;
		if (size > UINT16_MAX - 4 || size > capacity)
			return -ENOSPC;
		xml_header(out, state->id, size);
		d = out + XML_OFFSET;
		memcpy(d, s0, sizeof(s0) - 1); d += sizeof(s0) - 1;
		memcpy(d, dev, dl); d += dl;
		memcpy(d, s2, sizeof(s2) - 1); d += sizeof(s2) - 1;
		memcpy(d, a, strlen(a)); d += strlen(a);
		memcpy(d, s3, sizeof(s3) - 1); d += sizeof(s3) - 1;
		memcpy(d, b, strlen(b)); d += strlen(b);
		memcpy(d, s4, sizeof(s4) - 1); d += sizeof(s4) - 1;
		escaped_text(password, password_len, d); d += p;
		memcpy(d, s5, sizeof(s5) - 1); d += sizeof(s5) - 1;
		escaped_text(user, user_len, d); d += u;
		memcpy(d, s6, sizeof(s6) - 1);
		return (int)size;
	}
	if (state->agg.group[0] || state->agg.config_hash[0]) {
		const struct oc_agg_exchange *a = &state->agg;
		int n;

		if (!a->username_requested || !a->group[0] || !a->config_hash[0] ||
		    !memchr(a->group, 0, sizeof(a->group)) ||
		    !memchr(a->config_hash, 0, sizeof(a->config_hash)) ||
		    a->group[strspn(a->group, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")] ||
		    a->config_hash[strspn(a->config_hash, "0123456789")])
			return -EINVAL;
		n = snprintf(main_start, sizeof(main_start),
			"<config-auth client=\"vpn\" type=\"auth-reply\">"
			"<version who=\"vpn\">OpenConnect</version>"
			"<session-token/><session-id/><opaque is-for=\"sg\">"
			"<tunnel-group>%s</tunnel-group><config-hash>%s</config-hash>"
			"</opaque><auth>", a->group, a->config_hash);
		if (n < 0 || (size_t)n >= sizeof(main_start))
			return -EINVAL;
		prefix = main_start;
		prefix_len = n;
	}
	total = XML_OFFSET + prefix_len + sizeof(pass) + sizeof(end) - 2;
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
	memcpy(dest, prefix, prefix_len);
	dest += prefix_len;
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
