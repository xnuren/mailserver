package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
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
			name: "dkim ses",
			msg: &ParsedMessage{Headers: map[string][]string{
				"DKIM-Signature": {"v=1; a=rsa-sha256; d=amazonses.com; s=6"},
			}},
			provider: "Amazon SES (AWS)", signal: "dkim",
		},
		{
			name: "return-path resend",
			msg: &ParsedMessage{Headers: map[string][]string{
				"Return-Path": {"<bounce@bounces.resend.com>"},
			}},
			provider: "Resend", signal: "return_path",
		},
		{
			name: "received sendgrid",
			msg: &ParsedMessage{Received: []string{
				"from o3.sendgrid.net (o3.sendgrid.net [168.245.1.1]) by mx.reru.sh",
			}},
			provider: "SendGrid", signal: "received",
		},
		{
			name: "received google",
			msg: &ParsedMessage{Received: []string{
				"from mail-oo1-f20.google.com by mx.reru.sh",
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
			name:     "ptr scaleway",
			msg:      &ParsedMessage{SenderIPPtr: "mail123.scw.cloud.scaleway.com"},
			provider: "Scaleway", signal: "ptr",
		},
		{
			name: "dkim beats received",
			msg: &ParsedMessage{
				Headers:  map[string][]string{"DKIM-Signature": {"v=1; d=sendgrid.net; s=k"}},
				Received: []string{"from mail-oo1-f20.google.com by mx.reru.sh"},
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

type fakeSaver struct {
	msgs []*ParsedMessage
}

func (f *fakeSaver) SaveMessage(_ context.Context, msg *ParsedMessage) error {
	f.msgs = append(f.msgs, msg)
	return nil
}

func TestSMTPServerEndToEnd(t *testing.T) {
	// Pick a free port, then hand it to the server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	cfg := &Config{
		ReceiveDomain:   "reru.sh",
		MailHostname:    "mx.reru.sh",
		SMTPAddr:        addr,
		SMTPTimeout:     10 * time.Second,
		MaxMessageBytes: 1 << 20,
		MaxRecipients:   20,
		MaxConcurrent:   5,
	}
	saver := &fakeSaver{}
	srv := NewSMTPServer(cfg, saver)
	go func() { _ = srv.ListenAndServe() }()
	defer srv.Close()

	// Wait for listen.
	var conn net.Conn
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
	defer conn.Close()
	r := bufio.NewReader(conn)
	readLine := func() string {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read: %v (line %q)", err, line)
		}
		return strings.TrimRight(line, "\r\n")
	}
	expectPrefix := func(prefix string) string {
		line := readLine()
		// Multiline replies: consume until "250 " final line.
		for len(line) >= 4 && line[3] == '-' {
			line = readLine()
		}
		if !strings.HasPrefix(line, prefix) {
			t.Fatalf("got %q, want prefix %q", line, prefix)
		}
		return line
	}
	send := func(s string) {
		if _, err := fmt.Fprintf(conn, "%s\r\n", s); err != nil {
			t.Fatal(err)
		}
	}

	expectPrefix("220")
	send("EHLO tester.example")
	expectPrefix("250")
	send("MAIL FROM:<alice@shop.example>")
	expectPrefix("250")
	// Off-domain recipient must be rejected (not an open relay).
	send("RCPT TO:<someone@elsewhere.example>")
	expectPrefix("554")
	send("RCPT TO:<spam-test123@reru.sh>")
	expectPrefix("250")
	send("DATA")
	expectPrefix("354")
	for _, l := range strings.Split(strings.ReplaceAll(fixtureMail, "\r\n", "\n"), "\n") {
		send(l)
	}
	send(".")
	expectPrefix("250")
	send("QUIT")
	expectPrefix("221")

	if len(saver.msgs) != 1 {
		t.Fatalf("saved messages = %d, want 1", len(saver.msgs))
	}
	msg := saver.msgs[0]
	if msg.Provider != "SendGrid (AWS)" && msg.Provider != "SendGrid" {
		// Message-ID fixture domain o3.sendgrid.net classifies as SendGrid.
		t.Errorf("provider = %q, want SendGrid", msg.Provider)
	}
	if msg.SenderIP != "127.0.0.1" {
		t.Errorf("sender_ip = %q, want 127.0.0.1", msg.SenderIP)
	}
	if len(msg.Attachments) != 1 {
		t.Errorf("attachments = %d, want 1", len(msg.Attachments))
	}
}
