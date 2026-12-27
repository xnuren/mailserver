package main

import (
	"fmt"
	"slices"
	"strings"
)

// Provider identification from header signatures.
//
// Every email service stamps its infrastructure into the headers it
// touches: DKIM `d=` domains, Return-Path domains, the sending
// hostnames in the Received chain, Message-ID domains, X-Mailer
// values, and the PTR of the connecting IP. providerRules maps those
// stamps to provider names (118 providers). Matching runs in strict
// signal priority — most-specific first:
//
//	dkim → return_path → received → message_id → x_mailer → ptr
//
// and, within a signal, in table order, so specific patterns (e.g.
// azurecomm.net) win over generic suffixes (e.g. azure.com). The
// winning rule is stored on the message for audit.
type ProviderRule struct {
	Provider string
	Signal   string // dkim | return_path | received | message_id | x_mailer | ptr
	Pattern  string // domain suffix (or substring for x_mailer), lowercased
}

var signalPriority = []string{"dkim", "return_path", "received", "message_id", "x_mailer", "ptr"}

var providerRules = []ProviderRule{
	// ── DKIM d= domains ──────────────────────────────────────────────
	{"Amazon SES (AWS)", "dkim", "amazonses.com"},
	{"SendGrid", "dkim", "sendgrid.net"},
	{"Mailgun", "dkim", "mailgun.org"},
	{"Postmark", "dkim", "postmarkapp.com"},
	{"Brevo", "dkim", "sendinblue.com"},
	{"Brevo", "dkim", "brevo.com"},
	{"Alibaba Cloud DirectMail", "dkim", "aliyun.com"},
	{"Azure Communication Services", "dkim", "azurecomm.net"},
	{"Google Workspace", "dkim", "google.com"},
	{"Microsoft 365", "dkim", "onmicrosoft.com"},
	{"Mailjet", "dkim", "mailjet.com"},
	{"SparkPost", "dkim", "sparkpostmail.com"},
	{"Mandrill (Mailchimp Transactional)", "dkim", "mandrillapp.com"},
	{"Mailchimp", "dkim", "mcsv.net"},
	{"Campaign Monitor", "dkim", "createsend.com"},
	{"Salesforce Marketing Cloud", "dkim", "exacttarget.com"},
	{"Marketo", "dkim", "mktomail.com"},
	{"Oracle Eloqua", "dkim", "en25.com"},
	{"Acoustic", "dkim", "silverpop.com"},
	{"Klaviyo", "dkim", "klaviyo.com"},
	{"HubSpot", "dkim", "hubspot.com"},
	{"Yahoo", "dkim", "yahoo.com"},

	// ── Return-Path domains ──────────────────────────────────────────
	{"Amazon SES (AWS)", "return_path", "amazonses.com"},
	{"SendGrid", "return_path", "sendgrid.net"},
	{"Mailgun", "return_path", "mailgun.org"},
	{"Resend", "return_path", "resend.com"},
	{"Brevo", "return_path", "sendinblue.com"},
	{"Constant Contact", "return_path", "rs6.net"},
	{"Salesforce Marketing Cloud", "return_path", "exacttarget.com"},

	// ── Received: from-hostname suffixes (specific → generic) ───────
	{"Amazon SES (AWS)", "received", "amazonses.com"},
	{"SendGrid", "received", "sendgrid.net"},
	{"Mailgun", "received", "mailgun.org"},
	{"Postmark", "received", "postmarkapp.com"},
	{"Resend", "received", "resend.com"},
	{"Brevo", "received", "sendinblue.com"},
	{"Brevo", "received", "brevo.com"},
	{"Alibaba Cloud DirectMail", "received", "aliyundm.com"},
	{"Azure Communication Services", "received", "azurecomm.net"},
	{"Scaleway", "received", "scaleway.com"},
	{"Tencent Cloud SES", "received", "tencentcloud.com"},
	{"Mailjet", "received", "mailjet.com"},
	{"SparkPost", "received", "sparkpostmail.com"},
	{"Mandrill (Mailchimp Transactional)", "received", "mandrillapp.com"},
	{"Mailchimp", "received", "mcsv.net"},
	{"Campaign Monitor", "received", "createsend.com"},
	{"Constant Contact", "received", "ccsend.com"},
	{"HubSpot", "received", "hubspot.com"},
	{"Salesforce Marketing Cloud", "received", "exacttarget.com"},
	{"Salesforce Marketing Cloud", "received", "sfmc-content.com"},
	{"Marketo", "received", "mktomail.com"},
	{"Oracle Eloqua", "received", "en25.com"},
	{"Acoustic", "received", "acrmail.com"},
	{"SAP Emarsys", "received", "emarsys.com"},
	{"SAP Emarsys", "received", "emarsys.net"},
	{"Braze", "received", "braze.com"},
	{"Iterable", "received", "iterable.com"},
	{"Customer.io", "received", "customer.io"},
	{"Klaviyo", "received", "klaviyo.com"},
	{"Omnisend", "received", "omnisend.com"},
	{"CleverTap", "received", "clevertap.com"},
	{"OneSignal", "received", "onesignal.com"},
	{"Airship", "received", "airship.com"},
	{"Blueshift", "received", "blueshift.com"},
	{"Sailthru", "received", "sailthru.com"},
	{"Cordial", "received", "cordial.io"},
	{"SendPulse", "received", "sendpulse.com"},
	{"MailerLite", "received", "mailerlite.com"},
	{"Sender", "received", "sender.net"},
	{"Flodesk", "received", "flodesk.com"},
	{"ConvertKit", "received", "convertkit.com"},
	{"Loops", "received", "loops.so"},
	{"Beehiiv", "received", "beehiiv.com"},
	{"Substack", "received", "substack.com"},
	{"Buttondown", "received", "buttondown.email"},
	{"Elastic Email", "received", "elasticemail.com"},
	{"SocketLabs", "received", "socketlabs.com"},
	{"MailerSend", "received", "mailer-send.com"},
	{"Intercom", "received", "intercom-mail.com"},
	{"Intercom", "received", "intercom.io"},
	{"Zendesk", "received", "zendesk.com"},
	{"Freshworks", "received", "freshworks.com"},
	{"Benchmark Email", "received", "benchmarkemail.com"},
	{"GetResponse", "received", "getresponse.com"},
	{"AWeber", "received", "aweber.com"},
	{"ActiveCampaign", "received", "activehosted.com"},
	{"Drip", "received", "getdrip.com"},
	{"Keap", "received", "keap.com"},
	{"WebEngage", "received", "webengage.com"},
	{"Netcore Cloud", "received", "netcorein.com"},
	{"Bluecore", "received", "bluecore.com"},
	{"Listrak", "received", "listrak.com"},
	{"Cheetah Digital", "received", "cheetahdigital.com"},
	{"Rapidmail", "received", "rapidmail.de"},
	{"CleverReach", "received", "cleverreach.com"},
	{"Optivo", "received", "optivo.com"},
	{"Selligent", "received", "selligent.com"},
	{"Movable Ink", "received", "movableink.com"},
	{"Courier", "received", "courier.com"},
	{"Knock", "received", "knock.app"},
	{"LiveIntent", "received", "liveintent.com"},
	{"TurboSMTP", "received", "turbosmtp.com"},
	{"OVHcloud", "received", "ovh.com"},
	{"Hetzner", "received", "hetzner.com"},
	{"Vultr", "received", "vultr.com"},
	{"DigitalOcean", "received", "digitalocean.com"},
	{"Linode", "received", "linode.com"},
	{"Oracle Cloud", "received", "oracle.com"},
	{"Leaseweb", "received", "leaseweb.com"},
	{"Microsoft 365", "received", "protection.outlook.com"},
	{"Yahoo", "received", "yahoo.com"},
	{"iCloud", "received", "icloud.com"},
	{"Proton", "received", "protonmail.com"},
	{"Proton", "received", "proton.me"},
	{"Zoho", "received", "zoho.com"},
	{"Zoho", "received", "zohomail.com"},
	{"Yandex", "received", "yandex.ru"},
	{"Yandex", "received", "ya.ru"},
	{"Mail.ru", "received", "mail.ru"},
	{"Mail.ru", "received", "bk.ru"},
	{"GMX", "received", "gmx.net"},
	{"GMX", "received", "gmx.com"},
	{"Web.de", "received", "web.de"},
	{"Tuta", "received", "tuta.com"},
	{"FastMail", "received", "fastmail.com"},
	{"FastMail", "received", "messagingengine.com"},
	{"AOL", "received", "aol.com"},
	{"Orange", "received", "orange.fr"},
	{"Comcast", "received", "comcast.net"},
	{"AT&T", "received", "att.net"},
	{"Charter Spectrum", "received", "charter.net"},
	{"Cox", "received", "cox.net"},
	{"Verizon", "received", "verizon.net"},
	{"Freenet", "received", "freenet.de"},
	{"Alice (TIM)", "received", "alice.it"},
	{"Libero", "received", "libero.it"},
	{"Seznam", "received", "seznam.cz"},
	{"Poczta WP", "received", "wp.pl"},
	{"Onet", "received", "onet.pl"},
	{"Naver", "received", "naver.com"},
	{"Kakao (Daum)", "received", "daum.net"},
	{"QQ Mail", "received", "qq.com"},
	{"NetEase (163)", "received", "163.com"},
	{"NetEase (163)", "received", "126.com"},
	{"Sina", "received", "sina.com"},
	{"Rediffmail", "received", "rediffmail.com"},
	{"Terra", "received", "terra.com"},
	{"UOL", "received", "uol.com.br"},
	{"Globo", "received", "globo.com"},
	{"Lycos", "received", "lycos.com"},
	{"Telstra", "received", "telstra.com"},
	{"Optus", "received", "optusnet.com.au"},
	{"Google Workspace", "received", "google.com"},
	{"Microsoft Azure", "received", "azure.com"},

	// ── Message-ID domains ──────────────────────────────────────────
	{"Amazon SES (AWS)", "message_id", "amazonses.com"},
	{"SendGrid", "message_id", "sendgrid.net"},
	{"Mailgun", "message_id", "mailgun.org"},
	{"Postmark", "message_id", "postmarkapp.com"},
	{"Resend", "message_id", "resend.com"},
	{"Brevo", "message_id", "sendinblue.com"},
	{"Alibaba Cloud DirectMail", "message_id", "aliyundm.com"},
	{"Azure Communication Services", "message_id", "azurecomm.net"},
	{"Scaleway", "message_id", "scaleway.com"},
	{"Tencent Cloud SES", "message_id", "tencent.com"},
	{"Mailjet", "message_id", "mailjet.com"},
	{"SparkPost", "message_id", "sparkpostmail.com"},
	{"Mandrill (Mailchimp Transactional)", "message_id", "mandrillapp.com"},
	{"Mailchimp", "message_id", "mcsv.net"},
	{"Campaign Monitor", "message_id", "createsend.com"},
	{"Constant Contact", "message_id", "rs6.net"},
	{"Constant Contact", "message_id", "ccsend.com"},
	{"HubSpot", "message_id", "hubspot.com"},
	{"Salesforce Marketing Cloud", "message_id", "exacttarget.com"},
	{"Marketo", "message_id", "mktomail.com"},
	{"Oracle Eloqua", "message_id", "en25.com"},
	{"Acoustic", "message_id", "acrmail.com"},
	{"SAP Emarsys", "message_id", "emarsys.com"},
	{"Braze", "message_id", "braze.com"},
	{"Iterable", "message_id", "iterable.com"},
	{"Customer.io", "message_id", "customer.io"},
	{"Klaviyo", "message_id", "klaviyo.com"},
	{"Omnisend", "message_id", "omnisend.com"},
	{"CleverTap", "message_id", "clevertap.com"},
	{"OneSignal", "message_id", "onesignal.com"},
	{"Airship", "message_id", "airship.com"},
	{"Blueshift", "message_id", "blueshift.com"},
	{"Sailthru", "message_id", "sailthru.com"},
	{"Cordial", "message_id", "cordial.io"},
	{"SendPulse", "message_id", "sendpulse.com"},
	{"MailerLite", "message_id", "mailerlite.com"},
	{"Sender", "message_id", "sender.net"},
	{"Flodesk", "message_id", "flodesk.com"},
	{"ConvertKit", "message_id", "convertkit.com"},
	{"Loops", "message_id", "loops.so"},
	{"Beehiiv", "message_id", "beehiiv.com"},
	{"Substack", "message_id", "substack.com"},
	{"Buttondown", "message_id", "buttondown.email"},
	{"Elastic Email", "message_id", "elasticemail.com"},
	{"SocketLabs", "message_id", "socketlabs.com"},
	{"MailerSend", "message_id", "mailer-send.com"},
	{"Intercom", "message_id", "intercom.io"},
	{"Zendesk", "message_id", "zendesk.com"},
	{"Freshworks", "message_id", "freshworks.com"},
	{"Benchmark Email", "message_id", "benchmarkemail.com"},
	{"GetResponse", "message_id", "getresponse.com"},
	{"AWeber", "message_id", "aweber.com"},
	{"ActiveCampaign", "message_id", "activehosted.com"},
	{"Drip", "message_id", "getdrip.com"},
	{"Keap", "message_id", "keap.com"},
	{"WebEngage", "message_id", "webengage.com"},
	{"Netcore Cloud", "message_id", "netcorein.com"},
	{"Bluecore", "message_id", "bluecore.com"},
	{"Listrak", "message_id", "listrak.com"},
	{"Cheetah Digital", "message_id", "cheetahdigital.com"},
	{"Rapidmail", "message_id", "rapidmail.de"},
	{"CleverReach", "message_id", "cleverreach.com"},
	{"Optivo", "message_id", "optivo.com"},
	{"Selligent", "message_id", "selligent.com"},
	{"Movable Ink", "message_id", "movableink.com"},
	{"Courier", "message_id", "courier.com"},
	{"Knock", "message_id", "knock.app"},
	{"LiveIntent", "message_id", "liveintent.com"},
	{"TurboSMTP", "message_id", "turbosmtp.com"},
	{"Yahoo", "message_id", "yahoo.com"},
	{"iCloud", "message_id", "icloud.com"},
	{"Proton", "message_id", "proton.me"},
	{"Zoho", "message_id", "zohomail.com"},
	{"Yandex", "message_id", "yandex.ru"},
	{"Mail.ru", "message_id", "mail.ru"},
	{"GMX", "message_id", "gmx.net"},
	{"Web.de", "message_id", "web.de"},
	{"Tuta", "message_id", "tuta.com"},
	{"FastMail", "message_id", "messagingengine.com"},
	{"AOL", "message_id", "aol.com"},
	{"Orange", "message_id", "orange.fr"},
	{"Comcast", "message_id", "comcast.net"},
	{"AT&T", "message_id", "att.net"},
	{"Charter Spectrum", "message_id", "charter.net"},
	{"Cox", "message_id", "cox.net"},
	{"Verizon", "message_id", "verizon.net"},
	{"Freenet", "message_id", "freenet.de"},
	{"Alice (TIM)", "message_id", "alice.it"},
	{"Libero", "message_id", "libero.it"},
	{"Seznam", "message_id", "seznam.cz"},
	{"Poczta WP", "message_id", "wp.pl"},
	{"Onet", "message_id", "onet.pl"},
	{"Naver", "message_id", "naver.com"},
	{"Kakao (Daum)", "message_id", "daum.net"},
	{"QQ Mail", "message_id", "qq.com"},
	{"NetEase (163)", "message_id", "163.com"},
	{"Sina", "message_id", "sina.com"},
	{"Rediffmail", "message_id", "rediffmail.com"},
	{"Terra", "message_id", "terra.com"},
	{"UOL", "message_id", "uol.com.br"},
	{"Globo", "message_id", "globo.com"},
	{"Lycos", "message_id", "lycos.com"},
	{"Telstra", "message_id", "telstra.com"},
	{"Optus", "message_id", "optus.com.au"},
	{"Microsoft 365", "message_id", "outlook.com"},
	{"Google Workspace", "message_id", "google.com"},

	// ── X-Mailer / User-Agent (sender clients hosted by a provider) ─
	{"Microsoft 365", "x_mailer", "microsoft outlook"},
	{"Microsoft 365", "x_mailer", "microsoft office outlook"},
	{"Google Workspace", "x_mailer", "gmail webmail"},
	{"Yahoo", "x_mailer", "yahoo! mail"},

	// ── Sender-IP PTR suffixes (weakest signal) ─────────────────────
	{"Scaleway", "ptr", "scaleway.com"},
	{"OVHcloud", "ptr", "ovh.com"},
	{"Hetzner", "ptr", "hetzner.com"},
	{"Hetzner", "ptr", "hetzner-online.de"},
	{"Vultr", "ptr", "vultr.com"},
	{"DigitalOcean", "ptr", "digitalocean.com"},
	{"Linode", "ptr", "linode.com"},
	{"Oracle Cloud", "ptr", "oracle.com"},
	{"Kamatera", "ptr", "kamatera.com"},
	{"UpCloud", "ptr", "upcloud.com"},
	{"Leaseweb", "ptr", "leaseweb.com"},
	{"Contabo", "ptr", "contabo.com"},
	{"IBM Cloud", "ptr", "ibm.com"},
	{"Epsilon", "ptr", "epsilon.com"},
	{"Google Workspace", "ptr", "google.com"},
	{"Microsoft Azure", "ptr", "azure.com"},
}

// Classify identifies the sending provider for a parsed message and
// stamps Provider/ProviderRule/ProviderSignal onto it. Unmatched
// mail stays "unknown" with empty rule/signal.
func Classify(msg *ParsedMessage) {
	// DKIM only counts once cryptographically verified (auth.go) — an
	// unverified d= header is sender-controlled decoration anyone can
	// forge. Return-Path/envelope domains only count when SPF passed
	// for the envelope sender — otherwise both are attacker-chosen
	// strings. The PTR name only counts when forward-confirmed.
	var returnPathCandidates []string
	if msg.SPFResult == "pass" {
		returnPathCandidates = nonEmpty(msg.returnPathDomain())
		if envDomain := domainOfAddress(msg.MailFrom); envDomain != "" && !slices.Contains(returnPathCandidates, envDomain) {
			returnPathCandidates = append(returnPathCandidates, envDomain)
		}
	}
	var ptrCandidates []string
	if msg.PTRConfirmed {
		ptrCandidates = nonEmpty(msg.SenderIPPtr)
	}
	candidates := map[string][]string{
		"dkim":        msg.DKIMVerifiedDomains,
		"return_path": returnPathCandidates,
		"received":    msg.receivedHosts(),
		"message_id":  nonEmpty(msg.messageIDDomain()),
		"x_mailer":    mailerValues(msg),
		"ptr":         ptrCandidates,
	}

	applyRule := func(rule ProviderRule, signal string) {
		msg.Provider = rule.Provider
		msg.ProviderRule = fmt.Sprintf("%s:%s", signal, rule.Pattern)
		msg.ProviderSignal = signal
	}

	for _, signal := range signalPriority {
		values := candidates[signal]
		if len(values) == 0 {
			continue
		}
		if signal == "received" {
			// Hop order beats rule-table order: the newest hop is
			// first in the Received list, and an older (possibly
			// forged) hop must not outrank it. Rules only break
			// ties within the same hop.
			for _, host := range values {
				for _, rule := range providerRules {
					if rule.Signal != signal {
						continue
					}
					if ruleMatches(signal, host, rule.Pattern) {
						applyRule(rule, signal)
						return
					}
				}
			}
			continue
		}
		for _, rule := range providerRules {
			if rule.Signal != signal {
				continue
			}
			for _, value := range values {
				if ruleMatches(signal, value, rule.Pattern) {
					applyRule(rule, signal)
					return
				}
			}
		}
	}
	msg.Provider = "unknown"
	msg.ProviderRule = ""
	msg.ProviderSignal = ""
}

func mailerValues(msg *ParsedMessage) []string {
	var out []string
	for _, name := range []string{"X-Mailer", "User-Agent", "X-Mailer-Version"} {
		for _, v := range msg.headerValues(name) {
			out = append(out, strings.ToLower(v))
		}
	}
	return out
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func ruleMatches(signal, value, pattern string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	pattern = strings.ToLower(pattern)
	if signal == "x_mailer" {
		return strings.Contains(value, pattern)
	}
	// Domain-suffix match: "mail.outlook.com" matches "outlook.com";
	// bare "outlook.com" does not match "eviloutlook.com".
	return value == pattern || strings.HasSuffix(value, "."+pattern)
}
