/* SPDX-License-Identifier: LGPL-2.1-only */
#include <config.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include "../eap-anyconnect.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)
#define XML(t, body) "<config-auth client='vpn' type='" t "' aggregate-auth-version='2'>" body "</config-auth>"
#define HELLO "<config-auth client='vpn' type='hello' aggregate-auth-version='2'/>"
#define CERT XML("auth-request", "<client-cert-request/>")
#define CERT_ZERO XML("auth-request", "\n<csport>0</csport>\n<client-cert-request></client-cert-request>\n")
#define FORM XML("auth-request", "<auth id='login'><form><input type='text' name='username'/>" \
	"<input type='password' name='password'/></form></auth>")
#define DONE XML("complete", "<auth id='success'/><config/>")

static size_t packet(uint8_t buf[1024], uint8_t id, const char *xml)
{
	const uint8_t header[16] = { 1, id, 0, 0, 254, 0, 0, 9, 0x44, 0x42, 0x52, 0x50 };
	size_t len = strlen(xml);

	if (len > 1024 - sizeof(header) - 4)
		return 0;
	memcpy(buf, header, sizeof(header));
	memcpy(buf + sizeof(header), xml, len);
	buf[14] = len >> 8;
	buf[15] = len;
	len += sizeof(header);
	buf[2] = len >> 8;
	buf[3] = len;
	return len;
}

static int rejected(const uint8_t *buf, size_t len)
{
	struct oc_eap_ac s = { 0 };
	uint8_t retry[1024];
	size_t n = packet(retry, 1, HELLO);
	CHECK(oc_eap_ac_request(&s, buf, len) < 0);
	CHECK(s.agg.event == OC_AGG_STOP && !s.agg.username_requested);
	CHECK(oc_eap_ac_request(&s, retry, n) < 0);
	return 0;
}

static int login_test(struct oc_eap_ac s)
{
	static const uint8_t user[] = "тест<&";
	static const uint8_t pass[] = "a>\r&<😺";
	static const char expected[] =
		"<auth><username>тест&lt;&amp;</username>"
		"<password>a&gt;&#13;&amp;&lt;😺</password></auth></config-auth>";
	static const uint8_t invalid[][4] = {
		{0}, {1}, {0xc0, 0x80}, {0xed, 0xa0, 0x80}, {0xf4, 0x90, 0x80, 0x80},
		{0xf0, 0x90, 0x80, 'a'}, {0xef, 0xbf, 0xbe, 'b'}, {'a', 0, 'b', 'c'}
	};
	uint8_t buf[1024], untouched[1024];
	struct oc_eap_packet reply;
	size_t u = sizeof(user) - 1, p = sizeof(pass) - 1;
	int n;

	n = oc_eap_ac_login(&s, user, u, pass, p, buf, sizeof(buf));
	CHECK(n > (int)sizeof(expected) && !oc_eap_read(&reply, buf, n));
	CHECK(reply.id == s.id && reply.code == OC_EAP_RESPONSE && reply.type == 254);
	CHECK(reply.vendor == OC_AC_PEN && reply.method == OC_AC_METHOD);
	CHECK(reply.len > 4 && !reply.data[0] && !reply.data[1] &&
	      reply.data[2] * 256U + reply.data[3] == reply.len - 4);
	CHECK(!memcmp(buf + n - (sizeof(expected) - 1), expected, sizeof(expected) - 1));
	memset(buf, 0xa5, sizeof(buf));
	memcpy(untouched, buf, sizeof(buf));
	CHECK(oc_eap_ac_login(&s, user, u, pass, p, buf, n - 1) == -ENOSPC);
	CHECK(oc_eap_ac_login(&s, user, u, NULL, 0, buf, sizeof(buf)) == -EINVAL);
	CHECK(oc_eap_ac_login(&s, NULL, 0, pass, p, buf, sizeof(buf)) == -EINVAL);
	CHECK(oc_eap_ac_login(&s, user, SIZE_MAX, pass, p, buf, sizeof(buf)) == -EINVAL);
	CHECK(oc_eap_ac_login(&s, user, u, pass, p - 1, buf, sizeof(buf)) == -EINVAL);
	for (size_t i = 0; i < sizeof(invalid)/sizeof(*invalid); i++)
		CHECK(oc_eap_ac_login(&s, user, u, invalid[i], 4, buf, sizeof(buf)) == -EINVAL);
	CHECK(!memcmp(buf, untouched, sizeof(buf)));
	CHECK(oc_eap_ac_login(&s, user, u, pass, p, buf, n) == n);
	s.agg.username_requested = 0;
	CHECK(oc_eap_ac_login(&s, user, u, pass, p, buf, sizeof(buf)) == -EINVAL);
	CHECK(oc_eap_ac_login(&s, NULL, 0, pass, p, buf, sizeof(buf)) > 0);
	s.agg.event = OC_AGG_CERTIFICATE;
	CHECK(oc_eap_ac_login(&s, NULL, 0, pass, p, buf, sizeof(buf)) == -EINVAL);
	return 0;
}

/* Размеры из записи стенда. Содержимое сертификата и подписи синтетическое. */
static int certificate_test(void)
{
	struct oc_eap_ac s = { 0 };
	uint8_t buf[4096], bundle[1441], proof[256];
	struct oc_eap_packet reply;
	const uint8_t *p;
	size_t n, xml_len;
	int len;

	n = packet(buf, 1, HELLO);
	CHECK(!oc_eap_ac_request(&s, buf, n));
	n = packet(buf, 2, CERT_ZERO);
	CHECK(!oc_eap_ac_request(&s, buf, n) && s.agg.event == OC_AGG_CERTIFICATE);
	memset(bundle, 0x55, sizeof(bundle));
	memset(proof, 0xaa, sizeof(proof));
	len = oc_eap_ac_certificate(&s, bundle, sizeof(bundle), proof, sizeof(proof),
				    buf, sizeof(buf));
	CHECK(len > 0 && !oc_eap_read(&reply, buf, len));
	CHECK(reply.code == OC_EAP_RESPONSE && reply.id == 2 && reply.type == 254);
	CHECK(reply.vendor == 9 && reply.method == 0x44425250);
	CHECK(reply.len > sizeof(bundle) + sizeof(proof) + 12);
	p = reply.data;
	CHECK(!memcmp(p, "\x00\x03\x05\xa1", 4) && !memcmp(p + 4, bundle, sizeof(bundle)));
	p += 4 + sizeof(bundle);
	CHECK(!memcmp(p, "\x00\x01\x01\x00", 4) && !memcmp(p + 4, proof, sizeof(proof)));
	p += 4 + sizeof(proof);
	xml_len = p[2] * 256U + p[3];
	CHECK(!p[0] && !p[1] && xml_len == reply.len - sizeof(bundle) - sizeof(proof) - 12);
	CHECK(xml_len >= 5 && !memcmp(p + 4, "<?xml", 5));
	CHECK(!memchr(p + 4, 0, xml_len));
	return 0;
}

static const char ASA_PW_FORM[] =
	"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
	"<config-auth client=\"vpn\" type=\"auth-request\" aggregate-auth-version=\"2\">\n"
	"<opaque is-for=\"sg\">\n<tunnel-group>example-group</tunnel-group>\n"
	"<auth-method>single-sign-on-v2</auth-method>\n<config-hash>1700000000000</config-hash>\n"
	"</opaque>\n<csport>0</csport>\n<auth id=\"main\">\n<title>Login</title>\n"
	"<message>Please enter your username and password.</message>\n<banner></banner>\n"
	"<form>\n<input type=\"password\" name=\"password\" label=\"Password:\"></input>\n"
	"</form>\n</auth>\n</config-auth>\n";

static int v2_main_test(void)
{
	struct oc_eap_ac s = { 0 }, bad = { 0 };
	const char *expected =
		"<config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\">"
		"<version who=\"vpn\">OpenConnect</version><session-token></session-token>"
		"<session-id></session-id><opaque is-for=\"sg\"><tunnel-group>example-group</tunnel-group>"
		"<auth-method>single-sign-on-v2</auth-method><config-hash>1700000000000</config-hash></opaque>"
		"<auth><password>pa&amp;&lt;ss</password><username>testuser</username></auth></config-auth>";
	uint8_t buf[1024];
	struct oc_eap_packet reply;
	const char *xml;
	size_t n;

	n = packet(buf, 1, HELLO);
	CHECK(!oc_eap_ac_request(&s, buf, n));
	n = packet(buf, 2, CERT_ZERO);
	CHECK(!oc_eap_ac_request(&s, buf, n) && s.agg.event == OC_AGG_CERTIFICATE);
	n = packet(buf, 3, ASA_PW_FORM);
	CHECK(!oc_eap_ac_request(&s, buf, n) && s.agg.event == OC_AGG_PASSWORD &&
	      s.agg.v2_main && !s.agg.username_requested && s.agg.group[0]);
	n = oc_eap_ac_login(&s, (const uint8_t *)"testuser", strlen("testuser"),
			    (const uint8_t *)"pa&<ss", 6, buf, sizeof(buf));
	CHECK(n > 0 && !oc_eap_read(&reply, buf, n));
	xml = (const char *)reply.data + 4;
	const char *tail = strstr(xml, "<session-token>");
	const char *want_tail = strstr(expected, "<session-token>");
	CHECK(tail && want_tail && strlen(tail) == strlen(want_tail) &&
	      !memcmp(tail, want_tail, strlen(want_tail)));
	CHECK(strstr(xml, "<device-id ") && strstr(xml, "</mac-address-list>") &&
	      strstr(xml, "<version who=\"vpn\">4.6.03049</version>"));
	CHECK(oc_eap_ac_login(&s, NULL, 0, (const uint8_t *)"p", 1, buf, sizeof(buf)) == -EINVAL);
	n = packet(buf, 1, HELLO);
	CHECK(!oc_eap_ac_request(&bad, buf, n));
	n = packet(buf, 2, CERT_ZERO);
	CHECK(!oc_eap_ac_request(&bad, buf, n));
	n = packet(buf, 3, XML("auth-request",
		"<opaque is-for='sg'><tunnel-group>example-group</tunnel-group>"
		"<auth-method>other</auth-method><config-hash>123</config-hash></opaque>"
		"<csport>0</csport><auth id='main'><form><input type='password' name='password'/></form></auth>"));
	CHECK(oc_eap_ac_request(&bad, buf, n) < 0 && bad.agg.event == OC_AGG_STOP);
	return 0;
}

int main(void)
{
	struct oc_eap_ac s = { 0 }, stale;
	uint8_t buf[2048];
	const uint8_t failure[] = {4, 0, 0, 4};
	const uint8_t success[] = {3, 0, 0, 4};
	size_t i, n;
	struct oc_eap_packet reply;
	int len;
	CHECK(oc_eap_ac_init(&s, buf, sizeof(buf)) == -EINVAL);

	n = packet(buf, 255, HELLO);
	for (i = 0; i < n; i++)
		CHECK(!rejected(buf, i));
	for (i = 0; i < 16; i++) {
		if (i == 1)
			continue;
		buf[i] ^= 1;
		CHECK(!rejected(buf, n));
		buf[i] ^= 1;
	}
	CHECK(!oc_eap_ac_request(&s, buf, n));
	CHECK(s.agg.event == OC_AGG_HELLO && s.id == 255);
	len = oc_eap_ac_init(&s, buf, sizeof(buf));
	CHECK(len > 16 && !oc_eap_read(&reply, buf, len));
	CHECK(reply.code == OC_EAP_RESPONSE && reply.id == 255 && reply.type == 254);
	CHECK(reply.vendor == 9 && reply.method == 0x44425250 && reply.len == len - 12U);
	CHECK(!reply.data[0] && !reply.data[1] && reply.data[2] * 256 + reply.data[3] == len - 16);
	CHECK(oc_eap_ac_init(&s, buf, len - 1) == -ENOSPC);
	const uint8_t fields[] = {0, 3, 0, 2, 4, 0, 0, 1, 0, 1, 9};
	CHECK(oc_eap_ac_certificate(&s, failure, 2, fields + 10, 1, buf, sizeof(buf)) == -EINVAL);
	stale = s;
	n = packet(buf, 255, CERT);
	CHECK(oc_eap_ac_request(&stale, buf, n) < 0 && stale.agg.event == OC_AGG_STOP);
	CHECK(!rejected(buf, n));
	n = packet(buf, 0, CERT);
	CHECK(!oc_eap_ac_request(&s, buf, n) && s.agg.event == OC_AGG_CERTIFICATE);
	CHECK(oc_eap_ac_certificate(&s, failure, 2, NULL, 0, buf, sizeof(buf)) == -EINVAL);
	CHECK(oc_eap_ac_certificate(&s, failure, SIZE_MAX, fields, 1, buf, sizeof(buf)) == -ENOSPC);
	CHECK(oc_eap_ac_certificate(&s, failure, 2, fields, UINT16_MAX, buf, sizeof(buf)) == -ENOSPC);
	n = len + sizeof(fields);
	CHECK(oc_eap_ac_certificate(&s, failure, 2, fields + 10, 1, buf, n - 1) == -ENOSPC);
	CHECK(oc_eap_ac_certificate(&s, failure, 2, fields + 10, 1, buf, n) == (int)n);
	CHECK(!oc_eap_read(&reply, buf, n) && reply.id == 0 && reply.code == OC_EAP_RESPONSE);
	CHECK(!memcmp(reply.data, fields, sizeof(fields)));
	CHECK(!certificate_test());
	CHECK(!v2_main_test());
	n = packet(buf, 7, FORM);
	CHECK(!oc_eap_ac_request(&s, buf, n) && s.agg.event == OC_AGG_PASSWORD);
	CHECK(s.agg.username_requested);
	CHECK(!login_test(s));
	stale = s;
	CHECK(oc_eap_ac_request(&stale, failure, sizeof(failure)) == -EACCES);
	CHECK(stale.agg.event == OC_AGG_STOP && !stale.agg.username_requested);
	CHECK(oc_eap_ac_ack(&s, buf, sizeof(buf)) == -EINVAL);
	stale = s;
	n = packet(buf, 8, XML("complete", "<auth id='success'/>"));
	CHECK(!oc_eap_ac_request(&stale, buf, n) && stale.agg.bare_completion);
	len = oc_eap_ac_ack(&stale, buf, sizeof(buf));
	CHECK(len > 16 && !oc_eap_read(&reply, buf, len));
	CHECK(reply.code == OC_EAP_RESPONSE && reply.id == 8 && reply.method == OC_AC_METHOD);
	CHECK(reply.data[3] == len - 16 && !reply.data[0] && !reply.data[1] && !reply.data[2]);
	CHECK(oc_eap_ac_ack(&stale, buf, len - 1) == -ENOSPC);
	stale = s;
	n = packet(buf, 8, XML("complete", "<auth id='success'/><session-id>1</session-id>"));
	CHECK(!oc_eap_ac_request(&stale, buf, n) && !stale.agg.bare_completion);
	CHECK(oc_eap_ac_ack(&stale, buf, sizeof(buf)) == -EINVAL);
	n = packet(buf, 8, DONE);
	CHECK(!oc_eap_ac_request(&s, buf, n) && s.agg.event == OC_AGG_CONFIG_REQUIRED);
	CHECK(oc_eap_ac_ack(&s, buf, sizeof(buf)) == -EINVAL);
	CHECK(oc_eap_ac_request(&s, success, sizeof(success)) < 0);
	CHECK(!rejected(success, sizeof(success)));
	n = packet(buf, 1, XML("hello", "<error/>"));
	CHECK(!rejected(buf, n));
	n = packet(buf, 1, HELLO);
	memcpy(buf + n, buf + 12, n - 12);
	n += n - 12;
	buf[3] = n;
	CHECK(!rejected(buf, n));
	n = packet(buf, 1, HELLO);
	buf[3] += 5;
	memcpy(buf + n, "\0\1\0\1X", 5);
	CHECK(!rejected(buf, n + 5));
	return 0;
}
