/* SPDX-License-Identifier: LGPL-2.1-only */
#include <config.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include "../agg-auth.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)
#define WRAP(t, body) "<config-auth client='vpn' type='" t "' aggregate-auth-version='2'>" body "</config-auth>"
#define REQUEST(body) WRAP("auth-request", body)
#define CERT REQUEST("<client-cert-request/>")
#define PORT_ZERO "<csport>0</csport>"
#define PORT_CERT REQUEST(PORT_ZERO "<client-cert-request/>")
#define USER "<input type='text' name='username'/>"
#define PASSWORD "<input type='password' name='password'/>"
#define FORM(fields) "<auth id='login'><form method='POST'>" fields "</form></auth>"
#define GROUP "<tunnel-group>Example</tunnel-group>"
#define HASH "<config-hash>00123</config-hash>"
#define MAIN(data, more) "<config-auth client='vpn' type='auth-request'><version who='sg'>test</version>" \
	"<opaque is-for='sg'>" data "</opaque><csport>443</csport>" more \
	"<auth id='main'><form>" USER PASSWORD "</form></auth></config-auth>"
#define DONE WRAP("complete", "<auth id='success'/>")
#define STEP(s, xml) oc_agg_consume(&(s), xml, sizeof(xml)-1)

static int bad(const char *data, size_t len, enum oc_agg_event start)
{
	struct oc_agg_exchange x = { .event = start };
	CHECK(oc_agg_consume(&x, data, len) < 0);
	CHECK(x.event == OC_AGG_STOP && !x.username_requested);
	CHECK(STEP(x, CERT) < 0);
	return 0;
}

int main(void)
{
	struct oc_agg_message msg;
	struct oc_agg_exchange x = { 0 }, y = { 0 };
	static const char *invalid[] = {
		MAIN(GROUP, ""), MAIN(HASH, ""), MAIN(GROUP HASH HASH, ""),
		MAIN(GROUP GROUP HASH, ""), MAIN(GROUP HASH "<extra/>", ""),
		MAIN(GROUP HASH, "<csport>443</csport>"), MAIN(GROUP HASH, "<error/>"),
		MAIN(GROUP "<config-hash>1a</config-hash>", ""),
		MAIN("<tunnel-group>bad&amp;more</tunnel-group>" HASH, ""),
		MAIN("<tunnel-group><group/></tunnel-group>" HASH, ""),
		CERT, DONE, REQUEST(FORM(USER)), REQUEST(FORM(PASSWORD PASSWORD)),
		REQUEST("<auth id='change-password'><form>" PASSWORD "</form></auth>"),
		REQUEST("<auth id='login'><form action='/other'>" PASSWORD "</form></auth>"),
		REQUEST("<opaque>state</opaque>" FORM(PASSWORD)),
		REQUEST(FORM(USER USER PASSWORD)), REQUEST(FORM(PASSWORD) FORM(PASSWORD)),
		REQUEST(FORM("<input type='password' name='new_password'/>")),
		REQUEST(FORM("<input type='password' name='password' second-auth='1'/>")),
		REQUEST("<client-cert-request/>" FORM(PASSWORD)),
		REQUEST("<host-scan/>" FORM(PASSWORD)),
		REQUEST("<multiple-client-cert-request/>"),
		REQUEST("<auth><error>Login error</error>" FORM(PASSWORD) "</auth>"),
		REQUEST("<auth><form method='GET'>" PASSWORD "</form></auth>"),
		REQUEST(FORM(PASSWORD) "<session-token/>"),
		REQUEST("<config-auth>" FORM(PASSWORD) "</config-auth>"),
		"<auth/>", "<config-auth/>", "<broken", "<!DOCTYPE config-auth>" REQUEST(FORM(PASSWORD)),
		"<config-auth client='vpn' type='auth-request' aggregate-auth-version='3'>" FORM(PASSWORD) "</config-auth>"
	};
	size_t i;
	static const char *invalid_cert[] = {
		REQUEST(PORT_ZERO),
		REQUEST(PORT_ZERO PORT_ZERO "<client-cert-request/>"),
		REQUEST("<csport>443</csport><client-cert-request/>"),
		REQUEST("<csport>00</csport><client-cert-request/>"),
		REQUEST("<csport/><client-cert-request/>"),
		REQUEST("<csport x='1'>0</csport><client-cert-request/>"),
		REQUEST("<csport><v>0</v></csport><client-cert-request/>"),
		REQUEST("<csport xmlns='urn:test'>0</csport><client-cert-request/>"),
		REQUEST(PORT_ZERO "<client-cert-request/><unknown/>"),
	};
	for (i = 0; i < sizeof(invalid_cert)/sizeof(*invalid_cert); i++)
		CHECK(!bad(invalid_cert[i], strlen(invalid_cert[i]), OC_AGG_HELLO));
	CHECK(!bad(PORT_CERT, sizeof(PORT_CERT)-1, OC_AGG_START));
	CHECK(!bad(PORT_CERT, sizeof(PORT_CERT)-1, OC_AGG_CERTIFICATE));
	CHECK(!bad(REQUEST(PORT_ZERO FORM(PASSWORD)),
		   sizeof(REQUEST(PORT_ZERO FORM(PASSWORD)))-1, OC_AGG_CERTIFICATE));
	CHECK(!bad(WRAP("complete", PORT_ZERO "<auth id='success'/>"),
		   sizeof(WRAP("complete", PORT_ZERO "<auth id='success'/>"))-1, OC_AGG_PASSWORD));
	struct oc_agg_exchange challenge = { .event = OC_AGG_HELLO };
	CHECK(!STEP(challenge, PORT_CERT) && challenge.event == OC_AGG_CERTIFICATE);
	const char legacy[] = "<auth id='legacy'/>";
	const char incomplete[] = REQUEST(FORM(PASSWORD));
	CHECK(!oc_agg_read(&msg, legacy, sizeof(legacy)-1, OC_AGG_SSL));
	CHECK(xmlStrEqual(msg.first->name, BAD_CAST "auth"));
	oc_agg_release(&msg);
	CHECK(!msg.doc && !msg.first);
	CHECK(!oc_agg_read(&msg, DONE, sizeof(DONE)-1, OC_AGG_SSL));
	CHECK(xmlStrEqual(msg.first->name, BAD_CAST "auth"));
	oc_agg_release(&msg);
	CHECK(!bad(MAIN(GROUP HASH, ""), sizeof(MAIN(GROUP HASH, ""))-1, OC_AGG_HELLO));
	CHECK(!STEP(x, CERT));
	CHECK(!STEP(x, MAIN(GROUP HASH, "")) && x.event == OC_AGG_PASSWORD);
	CHECK(!strcmp(x.group, "Example") && !strcmp(x.config_hash, "00123") && x.username_requested);
	CHECK(STEP(x, MAIN(GROUP HASH, "")) < 0 && !x.group[0] && !x.config_hash[0]);
	x = (struct oc_agg_exchange){ 0 };
	CHECK(!STEP(x, CERT) && x.event == OC_AGG_CERTIFICATE);
	CHECK(!STEP(x, REQUEST("<cert-authenticated/><opaque/>" FORM(PASSWORD))));
	CHECK(x.event == OC_AGG_PASSWORD && !x.username_requested);
	CHECK(!STEP(x, DONE) && x.event == OC_AGG_COMPLETE);
	CHECK(x.bare_completion);
	CHECK(STEP(x, DONE) < 0 && !x.bare_completion);
	const char *extended[] = {
		WRAP("complete", "<auth id='success' extra='1'/>"),
		WRAP("complete", "<auth id='success'><message>terms</message></auth>"),
		WRAP("complete", "<opaque/><auth id='success'/>"),
		WRAP("complete", "<auth id='success'/><capabilities/>"),
		"<config-auth client='vpn' aggregate-auth-version='2' type='complete' other='1'>"
		"<auth id='success'/></config-auth>"
	};
	for (i = 0; i < sizeof(extended)/sizeof(*extended); i++) {
		x = (struct oc_agg_exchange){ .event = OC_AGG_PASSWORD };
		CHECK(!oc_agg_consume(&x, extended[i], strlen(extended[i])) && !x.bare_completion);
	}
	CHECK(!STEP(y, CERT));
	CHECK(!STEP(y, REQUEST(FORM(USER PASSWORD))));
	CHECK(y.event == OC_AGG_PASSWORD && y.username_requested);
	CHECK(STEP(y, REQUEST("<error>Denied</error>")) == -EACCES);
	CHECK(y.event == OC_AGG_STOP && !y.username_requested);
	y = (struct oc_agg_exchange){ .event = OC_AGG_PASSWORD };
	CHECK(!STEP(y, WRAP("complete", "<session-id>test</session-id>"
		"<session-token>example</session-token><auth id='success'><message/></auth>"
		"<capabilities/><config vpn='private'/>")));
	CHECK(y.event == OC_AGG_CONFIG_REQUIRED);
	CHECK(STEP(y, DONE) < 0);
	y = (struct oc_agg_exchange){ .event = OC_AGG_PASSWORD };
	CHECK(STEP(y, WRAP("complete", "<auth id='success'><error>Denied</error></auth>")) < 0);
	CHECK(!bad(DONE, sizeof(DONE)-1, OC_AGG_START));
	CHECK(!bad(incomplete, sizeof(incomplete)-1, OC_AGG_PASSWORD));
	CHECK(!bad(incomplete, sizeof(incomplete)-1, OC_AGG_START));
	CHECK(!bad(incomplete, sizeof(incomplete)-2, OC_AGG_CERTIFICATE));
	CHECK(!bad(incomplete, sizeof(incomplete), OC_AGG_CERTIFICATE));
	CHECK(!bad(NULL, 0, OC_AGG_START));
	CHECK(!bad(CERT, 65536, OC_AGG_START));
	for (i = 0; i < sizeof(invalid)/sizeof(*invalid); i++)
		CHECK(!bad(invalid[i], strlen(invalid[i]), OC_AGG_CERTIFICATE));
	return 0;
}
