package main

import (
	"bufio"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestProviderRuleCount(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range providerRules {
		seen[r.Provider] = true
	}
	if len(seen) < 100 {
		t.Fatalf("distinct providers = %d, want >= 100", len(seen))
	}
	named := []string{
		"Alibaba Cloud DirectMail", "Amazon SES (AWS)", "Azure Communication Services",
		"Scaleway", "Brevo", "Mailgun", "Google Workspace", "Microsoft 365",
		"Tencent Cloud SES", "SendGrid", "Resend", "Postmark",
	}
	for _, n := range named {
		if !seen[n] {
			t.Errorf("missing named provider %q", n)
		}
	}
}

func TestClassifySignals(t *testing.T) {
	cases := []struct {
		name     string
		msg      *ParsedMessage
		provider string
		signal   string
	}{
		{
			name: "verified dkim ses",
			msg: &ParsedMessage{
				Headers:             map[string][]string{"DKIM-Signature": {"v=1; a=rsa-sha256; d=amazonses.com; s=6"}},
				DKIMVerifiedDomains: []string{"amazonses.com"},
			},
			provider: "Amazon SES (AWS)", signal: "dkim",
		},
		{
			name: "unverified dkim header ignored",
			msg: &ParsedMessage{
				Headers:  map[string][]string{"DKIM-Signature": {"v=1; a=rsa-sha256; d=amazonses.com; s=6"}},
				Received: []string{"from mail-oo1-f20.google.com by mx.reru.sh"},
			},
			provider: "Google Workspace", signal: "received",
		},
		{
			name: "return-path resend (spf pass)",
			msg: &ParsedMessage{
				SPFResult: "pass",
				Headers: map[string][]string{
					"Return-Path": {"<bounce@bounces.resend.com>"},
				},
			},
			provider: "Resend", signal: "return_path",
		},
		{
			name: "envelope sender fallback (spf pass)",
			msg: &ParsedMessage{
				MailFrom:  "bounce@bounces.resend.com",
				SPFResult: "pass",
				Headers:   map[string][]string{},
			},
			provider: "Resend", signal: "return_path",
		},
		{
			name: "envelope sender ignored without spf pass",
			msg: &ParsedMessage{
				MailFrom:  "bounce@bounces.resend.com",
				SPFResult: "fail",
				Headers:   map[string][]string{},
			},
			provider: "unknown", signal: "",
		},
		{
			name: "received sendgrid",
			msg: &ParsedMessage{Received: []string{
				"from o3.sendgrid.net (o3.sendgrid.net [168.245.1.1]) by mx.reru.sh",
			}},
			provider: "SendGrid", signal: "received",
		},
		{
			name: "received hop order: newest hop wins",
			msg: &ParsedMessage{Received: []string{
				"from mail-oo1-f20.google.com by mx.reru.sh",
				"from o3.sendgrid.net by mail-oo1-f20.google.com",
			}},
			provider: "Google Workspace", signal: "received",
		},
		{
			name:     "message-id mailgun",
			msg:      &ParsedMessage{MessageID: "abc123@mx.mailgun.org"},
			provider: "Mailgun", signal: "message_id",
		},
		{
			name: "x-mailer outlook",
			msg: &ParsedMessage{Headers: map[string][]string{
				"X-Mailer": {"Microsoft Outlook 16.0"},
			}},
			provider: "Microsoft 365", signal: "x_mailer",
		},
		{
			name:     "ptr scaleway (forward-confirmed)",
			msg:      &ParsedMessage{SenderIPPtr: "mail123.scw.cloud.scaleway.com", PTRConfirmed: true},
			provider: "Scaleway", signal: "ptr",
		},
		{
			name:     "unconfirmed ptr ignored",
			msg:      &ParsedMessage{SenderIPPtr: "mail123.scw.cloud.scaleway.com"},
			provider: "unknown", signal: "",
		},
		{
			name: "verified dkim beats received",
			msg: &ParsedMessage{
				DKIMVerifiedDomains: []string{"sendgrid.net"},
				Received:            []string{"from mail-oo1-f20.google.com by mx.reru.sh"},
			},
			provider: "SendGrid", signal: "dkim",
		},
		{
			name:     "unknown",
			msg:      &ParsedMessage{Received: []string{"from mail.example.org by mx.reru.sh"}},
			provider: "unknown", signal: "",
		},
	}
	for _, c := range cases {
		Classify(c.msg)
		if c.msg.Provider != c.provider || c.msg.ProviderSignal != c.signal {
			t.Errorf("%s: got provider=%q signal=%q rule=%q, want %q/%q",
				c.name, c.msg.Provider, c.msg.ProviderSignal, c.msg.ProviderRule, c.provider, c.signal)
		}
	}
}

const fixtureMail = `From: Alice Sender <alice@shop.example>
To: spam-test123@reru.sh
Subject: =?UTF-8?Q?Your_receipt?=
Message-ID: <fixture1@o3.sendgrid.net>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUND"

--BOUND
Content-Type: multipart/alternative; boundary="ALT"

--ALT
Content-Type: text/plain; charset=utf-8

Plain hello.
--ALT
Content-Type: text/html; charset=utf-8

<p><b>HTML hello</b></p>
--ALT--

--BOUND
Content-Type: text/plain; name="note.txt"
Content-Disposition: attachment; filename="note.txt"
Content-Transfer-Encoding: base64

aGVsbG8gd29ybGQ=
--BOUND--
`

func TestParseMessageFixture(t *testing.T) {
	msg := ParseMessage([]byte(fixtureMail), "203.0.113.7", "mail.shop.example",
		"alice@shop.example", []string{"spam-test123@reru.sh"}, time.Now().UTC())
	if msg.FromName != "Alice Sender" || msg.FromEmail != "alice@shop.example" {
		t.Errorf("from = %q <%q>", msg.FromName, msg.FromEmail)
	}
	if msg.Subject != "Your receipt" {
		t.Errorf("subject = %q, want decoded 'Your receipt'", msg.Subject)
	}
	if !strings.Contains(msg.BodyText, "Plain hello.") {
		t.Errorf("body_text missing, got %q", msg.BodyText[:min(40, len(msg.BodyText))])
	}
	if !strings.Contains(msg.BodyHTML, "<b>HTML hello</b>") {
		t.Errorf("body_html missing, got %q", msg.BodyHTML[:min(40, len(msg.BodyHTML))])
	}
	if len(msg.Attachments) != 1 || msg.Attachments[0].Filename != "note.txt" || string(msg.Attachments[0].Data) != "hello world" {
		t.Fatalf("attachments = %+v", msg.Attachments)
	}
	if msg.Attachments[0].SHA256 == "" {
		t.Error("attachment sha256 empty")
	}
}

func TestParseCharsetISO8859AndSanitize(t *testing.T) {
	// café encoded as latin1 byte 0xE9, plus hostile HTML.
	raw := "From: Bob <bob@example.com>\r\n" +
		"To: x@reru.sh\r\n" +
		"Subject: test\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/alternative; boundary=\"B\"\r\n\r\n" +
		"--B\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\n" +
		"caf\xe9 au lait\r\n" +
		"--B\r\nContent-Type: text/html; charset=iso-8859-1\r\n\r\n" +
		"<script>alert(1)</script><p onclick=\"evil()\">caf\xe9</p><a href=\"javascript:alert(1)\">x</a>\r\n" +
		"--B--\r\n"
	msg := ParseMessage([]byte(raw), "127.0.0.1", "mx.example", "bob@example.com", []string{"x@reru.sh"}, time.Now().UTC())
	if !strings.Contains(msg.BodyText, "café au lait") {
		t.Errorf("charset decode failed, body_text=%q", msg.BodyText)
	}
	if strings.Contains(msg.BodyHTML, "<script") || strings.Contains(msg.BodyHTML, "onclick") || strings.Contains(msg.BodyHTML, "javascript:") {
		t.Errorf("html not sanitized: %q", msg.BodyHTML)
	}
	if !strings.Contains(msg.BodyHTML, "café") {
		t.Errorf("html body missing café: %q", msg.BodyHTML)
	}
}

func TestMIMEDepthLimit(t *testing.T) {
	// 30 nested multiparts around a text leaf: walk must stop at the
	// depth budget instead of recursing (and blowing up) unboundedly.
	inner := "Content-Type: text/plain\r\n\r\ndeep body"
	for i := 0; i < 30; i++ {
		inner = "Content-Type: multipart/mixed; boundary=\"N" + fmt.Sprint(i) + "\"\r\n\r\n" +
			"--N" + fmt.Sprint(i) + "\r\n" + inner + "\r\n--N" + fmt.Sprint(i) + "--"
	}
	raw := "From: a@b.example\r\nTo: x@reru.sh\r\nSubject: deep\r\nMIME-Version: 1.0\r\n" + inner + "\r\n"
	msg := ParseMessage([]byte(raw), "127.0.0.1", "mx.example", "a@b.example", []string{"x@reru.sh"}, time.Now().UTC())
	if msg.BodyText == "deep body" {
		t.Errorf("depth limit not enforced (leaf at depth 30 was reached)")
	}
	if len(msg.Attachments) > maxMIMEParts {
		t.Errorf("attachments unbounded: %d", len(msg.Attachments))
	}
}

// signRawDKIM builds a DKIM-signed raw message (relaxed/relaxed)
// over the given headers/body with the given h= list.
func signRawDKIM(t *testing.T, priv *rsa.PrivateKey, headers []string, body, hList string) string {
	t.Helper()
	bh := sha256.Sum256(canonicalizeBody([]byte(body), true))
	sigTemplate := "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=test; " +
		"h=" + hList + "; bh=" + base64.StdEncoding.EncodeToString(bh[:]) + "; b="

	fields, _ := splitRawMessage([]byte(strings.Join(headers, "\r\n") + "\r\n" + sigTemplate + "\r\n\r\n" + body))
	var canon strings.Builder
	for _, name := range strings.Split(hList, ":") {
		name = strings.TrimSpace(name)
		for _, f := range fields {
			if strings.EqualFold(f.Name, name) {
				canon.WriteString(canonicalizeHeader(f, true) + "\r\n")
				break
			}
		}
	}
	for _, f := range fields {
		if strings.EqualFold(f.Name, "DKIM-Signature") {
			canon.WriteString(canonicalizeHeader(f, true))
		}
	}
	digest := sha256.Sum256([]byte(canon.String()))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(headers, "\r\n") + "\r\n" +
		strings.Replace(sigTemplate, "b=", "b="+base64.StdEncoding.EncodeToString(sig), 1) +
		"\r\n\r\n" + body
}

func installDKIMDNS(t *testing.T, priv *rsa.PrivateKey) {
	t.Helper()
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	prevTXT := dnsLookupTXT
	dnsLookupTXT = func(_ context.Context, name string) ([]string, error) {
		if name == "test._domainkey.example.com" {
			return []string{"v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pubDER)}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	t.Cleanup(func() { dnsLookupTXT = prevTXT })
}

var dkimTestHeaders = []string{
	"From: Alice <alice@shop.example>",
	"To: Bob <bob@reru.sh>",
	"Subject: signed",
	"Date: Fri, 27 Dec 2026 01:00:00 +0000",
}

func TestDKIMVerificationRoundTrip(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	installDKIMDNS(t, priv)
	rawGood := signRawDKIM(t, priv, dkimTestHeaders, "hello dkim\r\n", "from:to:subject:date")

	ctx := context.Background()
	got := verifyDKIMDomains(ctx, []byte(rawGood))
	if len(got) != 1 || got[0] != "example.com" {
		t.Fatalf("verified = %v, want [example.com]", got)
	}
	tampered := strings.Replace(rawGood, "hello dkim", "HELLO DKIM", 1)
	if got := verifyDKIMDomains(ctx, []byte(tampered)); len(got) != 0 {
		t.Fatalf("tampered body verified: %v", got)
	}
}

func TestDKIMRequiresFromAndHandlesFoldedB(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	installDKIMDNS(t, priv)
	ctx := context.Background()

	// Signature that does not cover From must be rejected even
	// though the crypto is valid.
	noFrom := signRawDKIM(t, priv, dkimTestHeaders, "hello dkim\r\n", "to:subject:date")
	if got := verifyDKIMDomains(ctx, []byte(noFrom)); len(got) != 0 {
		t.Fatalf("no-from signature verified: %v", got)
	}

	// Folded b= value (split mid-base64 with CRLF+WSP) must verify.
	good := signRawDKIM(t, priv, dkimTestHeaders, "hello dkim\r\n", "from:to:subject:date")
	bPos := strings.Index(good, "; b=")
	if bPos < 0 {
		t.Fatal("b= not found in signed fixture")
	}
	folded := good[:bPos+len("; b=")+20] + "\r\n\t" + good[bPos+len("; b=")+20:]
	if got := verifyDKIMDomains(ctx, []byte(folded)); len(got) != 1 {
		t.Fatalf("folded signature failed to verify: %v", got)
	}

	// A second From header invalidates trust in every signature.
	doubleFrom := strings.Replace(good, "To: Bob", "From: ceo@bank.example\r\nTo: Bob", 1)
	if got := verifyDKIMDomains(ctx, []byte(doubleFrom)); len(got) != 0 {
		t.Fatalf("multiple-From message verified: %v", got)
	}
}

func TestSPFBasicPolicies(t *testing.T) {
	prevTXT := dnsLookupTXT
	dnsLookupTXT = func(_ context.Context, name string) ([]string, error) {
		if name == "example.com" {
			return []string{"v=spf1 ip4:203.0.113.7 -all"}, nil
		}
		return nil, fmt.Errorf("nxdomain")
	}
	t.Cleanup(func() { dnsLookupTXT = prevTXT })

	if got := evaluateSPF(context.Background(), "203.0.113.7", "example.com"); got != "pass" {
		t.Errorf("matching ip4: got %q want pass", got)
	}
	if got := evaluateSPF(context.Background(), "198.51.100.9", "example.com"); got != "fail" {
		t.Errorf("non-matching ip4 with -all: got %q want fail", got)
	}
	if got := parseDMARCPolicy("v=DMARC1; p=reject; rua=mailto:x@y.example"); got != "reject" {
		t.Errorf("dmarc policy = %q", got)
	}
}

type fakeSaver struct {
	msgs []*ParsedMessage
}

func (f *fakeSaver) SaveMessage(_ context.Context, msg *ParsedMessage) error {
	f.msgs = append(f.msgs, msg)
	return nil
}

// installNotFoundDNS makes all auth DNS lookups fail fast as
// NXDOMAIN so integration tests never depend on real DNS latency.
func installNotFoundDNS(t *testing.T) {
	t.Helper()
	prevTXT, prevIP, prevMX := dnsLookupTXT, dnsLookupIP, dnsLookupMX
	notFound := func(name string) error {
		return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	dnsLookupTXT = func(_ context.Context, name string) ([]string, error) { return nil, notFound(name) }
	dnsLookupIP = func(_ context.Context, _, host string) ([]net.IP, error) { return nil, notFound(host) }
	dnsLookupMX = func(_ context.Context, name string) ([]*net.MX, error) { return nil, notFound(name) }
	t.Cleanup(func() { dnsLookupTXT, dnsLookupIP, dnsLookupMX = prevTXT, prevIP, prevMX })
}

func startTestServer(t *testing.T, saver messageSaver) (addr string, closeFn func()) {
	t.Helper()
	installNotFoundDNS(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr = ln.Addr().String()
	_ = ln.Close()

	cfg := &Config{
		ReceiveDomain:   "reru.sh",
		MailHostname:    "mx.reru.sh",
		SMTPAddr:        addr,
		SMTPTimeout:     10 * time.Second,
		MaxSession:      time.Minute,
		MaxMessageBytes: 1 << 20,
		MaxRecipients:   20,
		MaxConcurrent:   5,
		MaxPerIP:        5,
	}
	srv, err := NewSMTPServer(cfg, saver)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ListenAndServe() }()
	return addr, func() { _ = srv.Close() }
}

type smtpTestClient struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

func dialTestClient(t *testing.T, addr string) *smtpTestClient {
	t.Helper()
	var conn net.Conn
	var err error
	for i := 0; i < 50; i++ {
		conn, err = net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial server: %v", err)
	}
	c := &smtpTestClient{t: t, conn: conn, r: bufio.NewReader(conn)}
	c.expectPrefix("220")
	return c
}

func (c *smtpTestClient) readLine() string {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := c.r.ReadString('\n')
	if err != nil {
		c.t.Fatalf("read: %v (line %q)", err, line)
	}
	return strings.TrimRight(line, "\r\n")
}

func (c *smtpTestClient) expectPrefix(prefix string) string {
	c.t.Helper()
	line := c.readLine()
	for len(line) >= 4 && line[3] == '-' {
		line = c.readLine()
	}
	if !strings.HasPrefix(line, prefix) {
		c.t.Fatalf("got %q, want prefix %q", line, prefix)
	}
	return line
}

func (c *smtpTestClient) send(s string) {
	c.t.Helper()
	if _, err := fmt.Fprintf(c.conn, "%s\r\n", s); err != nil {
		c.t.Fatal(err)
	}
}

func (c *smtpTestClient) sendRaw(s string) {
	c.t.Helper()
	if _, err := io.WriteString(c.conn, s); err != nil {
		c.t.Fatal(err)
	}
}

func TestSMTPServerEndToEnd(t *testing.T) {
	saver := &fakeSaver{}
	addr, closeFn := startTestServer(t, saver)
	defer closeFn()

	c := dialTestClient(t, addr)
	defer c.conn.Close()

	c.send("EHLO tester.example")
	c.expectPrefix("250")
	c.send("MAIL FROM:<alice@shop.example>")
	c.expectPrefix("250")
	// Off-domain recipient must be rejected (not an open relay).
	c.send("RCPT TO:<someone@elsewhere.example>")
	c.expectPrefix("554")
	c.send("RCPT TO:<spam-test123@reru.sh>")
	c.expectPrefix("250")
	c.send("DATA")
	c.expectPrefix("354")
	for _, l := range strings.Split(strings.ReplaceAll(fixtureMail, "\r\n", "\n"), "\n") {
		c.send(l)
	}
	c.send(".")
	c.expectPrefix("250")
	c.send("QUIT")
	c.expectPrefix("221")

	if len(saver.msgs) != 1 {
		t.Fatalf("saved messages = %d, want 1", len(saver.msgs))
	}
	msg := saver.msgs[0]
	if msg.Provider != "SendGrid" {
		t.Errorf("provider = %q, want SendGrid (message-id signal)", msg.Provider)
	}
	if msg.SenderIP != "127.0.0.1" {
		t.Errorf("sender_ip = %q, want 127.0.0.1", msg.SenderIP)
	}
	if len(msg.Attachments) != 1 {
		t.Errorf("attachments = %d, want 1", len(msg.Attachments))
	}
}

func TestSMTPAddressingRules(t *testing.T) {
	saver := &fakeSaver{}
	addr, closeFn := startTestServer(t, saver)
	defer closeFn()

	c := dialTestClient(t, addr)
	defer c.conn.Close()

	c.send("EHLO tester.example")
	c.expectPrefix("250")
	// MAIL without FROM: is junk syntax, not a sender.
	c.send("MAIL junk")
	c.expectPrefix("501")
	// Null reverse-path (bounce) is valid.
	c.send("MAIL FROM:<>")
	c.expectPrefix("250")
	// Bare localpart postmaster expands to our domain.
	c.send("RCPT TO:<postmaster>")
	c.expectPrefix("250")
	// Duplicate recipient acknowledged but stored once.
	c.send("RCPT TO:<postmaster@reru.sh>")
	c.expectPrefix("250")
	// Empty localpart is invalid.
	c.send("RCPT TO:<@reru.sh>")
	c.expectPrefix("553")
	c.send("DATA")
	c.expectPrefix("354")
	c.send("Subject: bounce test")
	c.send("")
	c.send("body")
	c.send(".")
	c.expectPrefix("250")
	c.send("QUIT")
	c.expectPrefix("221")

	if len(saver.msgs) != 1 {
		t.Fatalf("saved = %d, want 1", len(saver.msgs))
	}
	msg := saver.msgs[0]
	if msg.MailFrom != "" {
		t.Errorf("mail_from = %q, want empty (bounce)", msg.MailFrom)
	}
	if len(msg.Recipients) != 1 || msg.Recipients[0] != "postmaster@reru.sh" {
		t.Errorf("recipients = %v, want [postmaster@reru.sh]", msg.Recipients)
	}
}

func TestBareLFSmuggleRejected(t *testing.T) {
	saver := &fakeSaver{}
	addr, closeFn := startTestServer(t, saver)
	defer closeFn()

	c := dialTestClient(t, addr)
	defer c.conn.Close()

	c.send("EHLO tester.example")
	c.expectPrefix("250")
	c.send("MAIL FROM:<alice@shop.example>")
	c.expectPrefix("250")
	c.send("RCPT TO:<spam-x@reru.sh>")
	c.expectPrefix("250")
	c.send("DATA")
	c.expectPrefix("354")
	c.sendRaw("Subject: smuggle test\r\n\r\nline1\r\n")
	c.sendRaw(".\n") // bare LF: smuggling ambiguity (and not a terminator)
	c.sendRaw("line2\r\n")
	c.sendRaw(".\r\n") // real terminator
	c.expectPrefix("554")
	c.send("QUIT")
	c.expectPrefix("221")

	if len(saver.msgs) != 0 {
		t.Fatalf("saved = %d, want 0 (bare-LF message rejected, not split)", len(saver.msgs))
	}
}

func TestMultipleFromRejected(t *testing.T) {
	saver := &fakeSaver{}
	addr, closeFn := startTestServer(t, saver)
	defer closeFn()

	c := dialTestClient(t, addr)
	defer c.conn.Close()

	c.send("EHLO tester.example")
	c.expectPrefix("250")
	c.send("MAIL FROM:<alice@shop.example>")
	c.expectPrefix("250")
	c.send("RCPT TO:<spam-x@reru.sh>")
	c.expectPrefix("250")
	c.send("DATA")
	c.expectPrefix("354")
	c.sendRaw("From: ceo@bank.example\r\nFrom: alice@shop.example\r\nSubject: forged?\r\n\r\nbody\r\n.\r\n")
	c.expectPrefix("554")
	c.send("QUIT")
	c.expectPrefix("221")

	if len(saver.msgs) != 0 {
		t.Fatalf("saved = %d, want 0 (multiple From rejected)", len(saver.msgs))
	}
}

func TestRelaxedBodyLeadingWSP(t *testing.T) {
	got := string(canonicalizeBody([]byte("  indented  \r\nnext\r\n"), true))
	want := " indented\r\nnext\r\n"
	if got != want {
		t.Fatalf("relaxed body = %q, want %q", got, want)
	}
}

func TestPoisonFieldsCleaned(t *testing.T) {
	raw := "From: B\xffob <bob@example.com>\r\n" +
		"To: x@reru.sh\r\n" +
		"Message-ID: <abc\x00def@example.com>\r\n" +
		"Subject: hi\x00there\r\n\r\n" +
		"body\x00text\r\n"
	msg := ParseMessage([]byte(raw), "127.0.0.1", "mx.example", "bob@example.com", []string{"x@reru.sh"}, time.Now().UTC())
	for name, field := range map[string]string{
		"messageID": msg.MessageID,
		"fromName":  msg.FromName,
		"fromEmail": msg.FromEmail,
		"subject":   msg.Subject,
		"bodyText":  msg.BodyText,
	} {
		if strings.ContainsRune(field, '\x00') {
			t.Errorf("%s contains NUL: %q", name, field)
		}
		if !utf8.ValidString(field) {
			t.Errorf("%s is not valid UTF-8: %q", name, field)
		}
	}
}

func TestSPFAndDMARCDNSTemperror(t *testing.T) {
	prevTXT := dnsLookupTXT
	dnsLookupTXT = func(_ context.Context, _ string) ([]string, error) {
		return nil, fmt.Errorf("server misbehaving")
	}
	t.Cleanup(func() { dnsLookupTXT = prevTXT })

	if got := evaluateSPF(context.Background(), "203.0.113.7", "example.com"); got != "temperror" {
		t.Errorf("spf on DNS failure = %q, want temperror", got)
	}
	if got, _ := evaluateDMARC(context.Background(), "example.com", "pass", "example.com", nil); got != "temperror" {
		t.Errorf("dmarc on DNS failure = %q, want temperror", got)
	}
}

func TestDMARCOrgDomainStrictAndSP(t *testing.T) {
	prevTXT := dnsLookupTXT
	dnsLookupTXT = func(_ context.Context, name string) ([]string, error) {
		switch name {
		case "_dmarc.mail.example.com":
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		case "_dmarc.example.com":
			return []string{"v=DMARC1; p=none; sp=reject; adkim=s; aspf=r"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	t.Cleanup(func() { dnsLookupTXT = prevTXT })

	ctx := context.Background()
	// SPF relaxed alignment (org domain) passes for the subdomain
	// From; policy comes from sp= because the record lives at the org.
	got, policy := evaluateDMARC(ctx, "mail.example.com", "pass", "mail.example.com", nil)
	if got != "pass" || policy != "reject" {
		t.Errorf("subdomain spf relaxed: got (%q,%q), want (pass,reject)", got, policy)
	}
	// DKIM strict alignment: d=example.com does NOT align with
	// From mail.example.com under adkim=s.
	got, _ = evaluateDMARC(ctx, "mail.example.com", "fail", "other.com", []string{"example.com"})
	if got != "fail" {
		t.Errorf("strict dkim alignment: got %q, want fail", got)
	}
	// Exact-domain DKIM passes strict alignment.
	got, _ = evaluateDMARC(ctx, "mail.example.com", "fail", "other.com", []string{"mail.example.com"})
	if got != "pass" {
		t.Errorf("strict dkim exact: got %q, want pass", got)
	}
}
