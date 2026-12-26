package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"regexp"
	"strings"
	"time"
)

// Attachment is one decoded MIME part stored as its own object.
type Attachment struct {
	Filename    string
	ContentType string
	Disposition string
	ContentID   string
	Data        []byte
	SHA256      string
}

// ParsedMessage is the divided, stored representation of one received
// message (raw bytes are kept verbatim for the .eml object).
type ParsedMessage struct {
	Raw         []byte
	MailFrom    string
	Recipients  []string
	SenderIP    string
	SenderIPPtr string
	HeloDomain  string
	ReceivedAt  time.Time

	Subject    string
	FromName   string
	FromEmail  string
	ToHeader   string
	CcHeader   string
	MessageID  string
	DateHeader *time.Time

	Headers  map[string][]string
	Received []string

	BodyText    string
	BodyHTML    string
	Attachments []Attachment

	// Filled by Classify (providers.go).
	Provider       string
	ProviderRule   string
	ProviderSignal string
}

// ParseMessage parses raw RFC822 bytes into the stored fields. It
// never fails hard: on a parse error it returns whatever could be
// salvaged from a crude header scan, so mail is never lost.
func ParseMessage(raw []byte, senderIP, helo, mailFrom string, recipients []string, receivedAt time.Time) *ParsedMessage {
	msg := &ParsedMessage{
		Raw:         raw,
		MailFrom:    mailFrom,
		Recipients:  recipients,
		SenderIP:    senderIP,
		HeloDomain:  helo,
		ReceivedAt:  receivedAt,
		Headers:     map[string][]string{},
		Provider:    "unknown",
		Attachments: []Attachment{},
	}

	reader, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		scanHeadersFallback(msg, raw)
		msg.lookupPTR()
		return msg
	}

	for k, vs := range reader.Header {
		msg.Headers[k] = append([]string(nil), vs...)
	}
	header := reader.Header

	msg.Subject = cleanText(decodeHeaderWord(header.Get("Subject")))
	if addrs, err := mail.ParseAddress(header.Get("From")); err == nil && addrs != nil {
		msg.FromName = cleanText(addrs.Name)
		msg.FromEmail = strings.ToLower(addrs.Address)
	} else {
		msg.FromEmail = strings.ToLower(strings.TrimSpace(header.Get("From")))
	}
	msg.ToHeader = cleanText(strings.TrimSpace(header.Get("To")))
	msg.CcHeader = cleanText(strings.TrimSpace(header.Get("Cc")))
	msg.MessageID = strings.Trim(strings.TrimSpace(header.Get("Message-Id")), "<>")
	if d, err := mail.ParseDate(header.Get("Date")); err == nil {
		msg.DateHeader = &d
	}
	msg.Received = append([]string(nil), header["Received"]...)

	walkPart(msg, header, reader.Body)
	msg.lookupPTR()
	return msg
}

// scanHeadersFallback pulls Message-ID and Received lines out of a
// message mail.ReadMessage rejected (unfolding continuation lines).
func scanHeadersFallback(msg *ParsedMessage, raw []byte) {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	var current string
	var value strings.Builder
	flush := func() {
		v := strings.TrimSpace(value.String())
		if current == "message-id" {
			msg.MessageID = strings.Trim(v, "<>")
		}
		if current == "received" && v != "" {
			msg.Received = append(msg.Received, v)
		}
		if current == "from" && msg.FromEmail == "" {
			msg.FromEmail = strings.ToLower(strings.Trim(v, "<>"))
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			break // end of headers
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			value.WriteString(" " + strings.TrimSpace(line))
			continue
		}
		flush()
		name, val, ok := strings.Cut(line, ":")
		current = strings.ToLower(strings.TrimSpace(name))
		value.Reset()
		if ok {
			value.WriteString(val)
		}
	}
	flush()
	for _, r := range msg.Received {
		msg.Headers["Received"] = append(msg.Headers["Received"], r)
	}
	if msg.MessageID != "" {
		msg.Headers["Message-Id"] = []string{"<" + msg.MessageID + ">"}
	}
}

// walkPart recursively decodes a MIME part: multipart containers are
// descended into; leaf parts become the text/html bodies (first of
// each wins) or attachments.
func walkPart(msg *ParsedMessage, header map[string][]string, body io.Reader) {
	get := func(key string) string {
		for k, vs := range header {
			if strings.EqualFold(k, key) && len(vs) > 0 {
				return vs[0]
			}
		}
		return ""
	}

	mediaType, params, _ := mime.ParseMediaType(get("Content-Type"))
	if mediaType == "" {
		mediaType = "text/plain"
	}
	mediaType = strings.ToLower(mediaType)

	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return
		}
		mr := multipart.NewReader(body, boundary)
		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				return
			}
			if err != nil {
				return
			}
			walkPart(msg, part.Header, part)
		}
	}

	decoded := decodeTransferEncoding(body, get("Content-Transfer-Encoding"))
	data, _ := io.ReadAll(decoded)

	disposition, dispParams, _ := mime.ParseMediaType(get("Content-Disposition"))
	disposition = strings.ToLower(disposition)
	filename := decodeHeaderWord(dispParams["filename"])
	if filename == "" {
		filename = decodeHeaderWord(params["name"])
	}
	contentID := strings.Trim(strings.TrimSpace(get("Content-Id")), "<>")

	isAttachment := disposition == "attachment" || filename != ""
	switch {
	case !isAttachment && mediaType == "text/plain" && msg.BodyText == "":
		msg.BodyText = cleanText(string(data))
	case !isAttachment && mediaType == "text/html" && msg.BodyHTML == "":
		msg.BodyHTML = cleanText(string(data))
	default:
		if filename == "" {
			filename = fmt.Sprintf("attachment-%d", len(msg.Attachments)+1)
		}
		sum := sha256.Sum256(data)
		msg.Attachments = append(msg.Attachments, Attachment{
			Filename:    cleanText(filename),
			ContentType: mediaType,
			Disposition: disposition,
			ContentID:   contentID,
			Data:        data,
			SHA256:      hex.EncodeToString(sum[:]),
		})
	}
}

func decodeTransferEncoding(r io.Reader, encoding string) io.Reader {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		// MIME base64 ignores whitespace; Go's decoder requires
		// correct padding — strip whitespace first via a reader that
		// drops it.
		return base64.NewDecoder(base64.StdEncoding, &whitespaceStripReader{r: r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	default:
		return r
	}
}

type whitespaceStripReader struct {
	r   io.Reader
	buf [512]byte
	pos int
	end int
}

func (w *whitespaceStripReader) Read(p []byte) (int, error) {
	out := 0
	for out < len(p) {
		if w.pos >= w.end {
			n, err := w.r.Read(w.buf[:])
			w.pos, w.end = 0, n
			if n == 0 {
				return out, err
			}
		}
		c := w.buf[w.pos]
		w.pos++
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		p[out] = c
		out++
	}
	return out, nil
}

var wordDecoder = &mime.WordDecoder{
	CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
		// Pass bytes through unchanged; text is sanitized to valid
		// UTF-8 afterwards. (utf-8/ascii — the common cases in
		// Received test mail — decode exactly.)
		return input, nil
	},
}

func decodeHeaderWord(s string) string {
	if s == "" {
		return ""
	}
	if decoded, err := wordDecoder.DecodeHeader(s); err == nil {
		return decoded
	}
	return s
}

func cleanText(s string) string {
	return strings.ToValidUTF8(s, "�")
}

func (m *ParsedMessage) lookupPTR() {
	if m.SenderIP == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, m.SenderIP)
	if err == nil && len(names) > 0 {
		m.SenderIPPtr = strings.TrimSuffix(strings.ToLower(names[0]), ".")
	}
}

// headerValues returns all values for a header name, case-insensitively.
func (m *ParsedMessage) headerValues(name string) []string {
	var out []string
	for k, vs := range m.Headers {
		if strings.EqualFold(k, name) {
			out = append(out, vs...)
		}
	}
	return out
}

var (
	receivedFromRe = regexp.MustCompile(`(?i)^from\s+([^\s]+)`)
	dkimDomainRe   = regexp.MustCompile(`(?i)(?:^|;)\s*d=([^;\s]+)`)
	receivedIPRe   = regexp.MustCompile(`\[(\d{1,3}(?:\.\d{1,3}){3})\]`)
)

// receivedHosts extracts the `from` hostname of each Received header
// in chain order (newest first, as stored).
func (m *ParsedMessage) receivedHosts() []string {
	var hosts []string
	for _, rv := range m.Received {
		if match := receivedFromRe.FindStringSubmatch(rv); match != nil {
			hosts = append(hosts, strings.TrimSuffix(strings.ToLower(match[1]), "."))
		}
	}
	return hosts
}

// dkimDomains extracts every DKIM `d=` domain present.
func (m *ParsedMessage) dkimDomains() []string {
	var domains []string
	for _, v := range m.headerValues("DKIM-Signature") {
		for _, match := range dkimDomainRe.FindAllStringSubmatch(v, -1) {
			domains = append(domains, strings.TrimSuffix(strings.ToLower(match[1]), "."))
		}
	}
	return domains
}

// returnPathDomain extracts the domain of the Return-Path address.
func (m *ParsedMessage) returnPathDomain() string {
	for _, v := range m.headerValues("Return-Path") {
		addr := v
		if lt := strings.Index(addr, "<"); lt >= 0 {
			if gt := strings.Index(addr[lt:], ">"); gt >= 0 {
				addr = addr[lt+1 : lt+gt]
			}
		}
		if at := strings.LastIndex(addr, "@"); at >= 0 {
			return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(addr[at+1:])), ".")
		}
	}
	return ""
}

// messageIDDomain extracts the domain part of the Message-ID.
func (m *ParsedMessage) messageIDDomain() string {
	id := strings.Trim(strings.TrimSpace(m.MessageID), "<>")
	if at := strings.LastIndex(id, "@"); at >= 0 {
		return strings.TrimSuffix(strings.ToLower(id[at+1:]), ".")
	}
	return ""
}

// firstReceivedIP finds an IPv4 in the first (topmost) Received header.
func (m *ParsedMessage) firstReceivedIP() string {
	if len(m.Received) > 0 {
		if match := receivedIPRe.FindStringSubmatch(m.Received[0]); match != nil {
			return match[1]
		}
	}
	return ""
}
