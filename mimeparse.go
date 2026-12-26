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

	"golang.org/x/net/html"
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

	// Filled by EvaluateAuth (auth.go): cryptographic/DNS checks.
	DKIMVerifiedDomains []string
	SPFResult           string
	SPFDomain           string
	DMARCResult         string
	PTRConfirmed        bool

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

	msg.HeloDomain = cleanText(helo)
	msg.MailFrom = cleanText(mailFrom)
	for i, r := range msg.Recipients {
		msg.Recipients[i] = cleanText(r)
	}

	reader, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		scanHeadersFallback(msg, raw)
		msg.applyReceivedIPFallback()
		msg.lookupPTR()
		return msg
	}

	for k, vs := range reader.Header {
		cleaned := make([]string, len(vs))
		for i, v := range vs {
			cleaned[i] = cleanText(v)
		}
		msg.Headers[k] = cleaned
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
	for _, rv := range header["Received"] {
		msg.Received = append(msg.Received, cleanText(rv))
	}
	msg.applyReceivedIPFallback()

	budget := maxMIMEParts
	walkPart(msg, header, reader.Body, 0, &budget)
	msg.lookupPTR()
	return msg
}

// applyReceivedIPFallback fills SenderIP from the topmost Received
// header when the TCP peer IP is unavailable (direct callers/tests).
func (m *ParsedMessage) applyReceivedIPFallback() {
	if m.SenderIP == "" {
		m.SenderIP = m.firstReceivedIP()
	}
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

const (
	maxMIMEDepth = 20
	maxMIMEParts = 100
)

// walkPart recursively decodes a MIME part: multipart containers are
// descended into; leaf parts become the text/html bodies (first of
// each wins) or attachments. Depth and total-part budgets bound the
// work a hostile nested message can cause.
func walkPart(msg *ParsedMessage, header map[string][]string, body io.Reader, depth int, budget *int) {
	if depth > maxMIMEDepth || *budget <= 0 {
		return
	}
	*budget--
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
			walkPart(msg, part.Header, part, depth+1, budget)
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
		msg.BodyText = cleanText(decodeCharset(data, params["charset"]))
	case !isAttachment && mediaType == "text/html" && msg.BodyHTML == "":
		msg.BodyHTML = sanitizeHTML(cleanText(decodeCharset(data, params["charset"])))
	default:
		if len(msg.Attachments) >= maxMIMEParts {
			return
		}
		if filename == "" {
			filename = fmt.Sprintf("attachment-%d", len(msg.Attachments)+1)
		}
		sum := sha256.Sum256(data)
		msg.Attachments = append(msg.Attachments, Attachment{
			Filename:    cleanText(filename),
			ContentType: mediaType,
			Disposition: disposition,
			ContentID:   cleanText(contentID),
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
		data, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		return strings.NewReader(decodeCharset(data, charset)), nil
	},
}

// decodeCharset converts bytes in the given charset to a UTF-8
// string for the common cases (utf-8/ascii passthrough, latin1 and
// windows-1252 mapping, unknown charsets sanitized downstream).
func decodeCharset(data []byte, charset string) string {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "", "utf-8", "utf8":
		return string(data)
	case "us-ascii", "ascii":
		var b strings.Builder
		for _, c := range data {
			if c < 128 {
				b.WriteByte(c)
			} else {
				b.WriteString("�")
			}
		}
		return b.String()
	case "iso-8859-1", "iso8859-1", "iso8859", "latin1", "iso-8859-15":
		var b strings.Builder
		for _, c := range data {
			b.WriteRune(rune(c))
		}
		return b.String()
	case "windows-1252", "cp1252":
		var b strings.Builder
		for _, c := range data {
			if mapped, ok := cp1252Special[c]; ok {
				b.WriteRune(mapped)
			} else {
				b.WriteRune(rune(c))
			}
		}
		return b.String()
	default:
		return string(data)
	}
}

// cp1252Special maps the bytes where windows-1252 differs from latin1.
var cp1252Special = map[byte]rune{
	0x80: '€', 0x82: '‚', 0x83: 'ƒ', 0x84: '„', 0x85: '…',
	0x86: '†', 0x87: '‡', 0x88: 'ˆ', 0x89: '‰', 0x8A: 'Š',
	0x8B: '‹', 0x8C: 'Œ', 0x8E: 'Ž', 0x91: '‘', 0x92: '’',
	0x93: '“', 0x94: '”', 0x95: '•', 0x96: '–', 0x97: '—',
	0x98: '˜', 0x99: '™', 0x9A: 'š', 0x9B: '›', 0x9C: 'œ',
	0x9E: 'ž', 0x9F: 'Ÿ',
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

// cleanText makes a string safe to store in Postgres text/jsonb:
// valid UTF-8 (invalid sequences replaced) and no NUL or other C0
// control characters (except tab/newline/carriage-return).
func cleanText(s string) string {
	s = strings.ToValidUTF8(s, "�")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\x00' || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (m *ParsedMessage) lookupPTR() {
	if m.SenderIP == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, m.SenderIP)
	if err != nil || len(names) == 0 {
		return
	}
	m.SenderIPPtr = strings.TrimSuffix(strings.ToLower(names[0]), ".")
	// Forward confirmation: the PTR name must resolve back to the
	// connecting IP, otherwise the PTR is unverified decoration.
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", m.SenderIPPtr)
	if err != nil {
		return
	}
	want := net.ParseIP(m.SenderIP)
	for _, ip := range ips {
		if ip.Equal(want) {
			m.PTRConfirmed = true
			return
		}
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

// sanitizeHTML strips active content from a received HTML body so it
// can be rendered by a dashboard without stored-XSS risk: dangerous
// elements (script/style/iframe/object/embed/form/svg/math/…) are
// dropped with their contents, form controls are dropped, on*
// event-handler attributes are removed, and URL attributes are
// limited to safe schemes. The raw .eml in object storage remains
// the untouched source of truth.
func sanitizeHTML(input string) string {
	if input == "" {
		return ""
	}
	dangerous := map[string]bool{
		"script": true, "style": true, "iframe": true, "object": true,
		"embed": true, "applet": true, "form": true, "svg": true,
		"math": true, "frame": true, "frameset": true, "title": true,
		"noscript": true, "template": true, "slot": true,
	}
	dropped := map[string]bool{
		"input": true, "button": true, "select": true, "textarea": true,
		"link": true, "base": true, "meta": true, "embed": true,
	}
	urlAttrs := map[string]bool{
		"href": true, "src": true, "action": true,
		"formaction": true, "cite": true, "poster": true, "background": true,
	}

	z := html.NewTokenizer(strings.NewReader(input))
	var b strings.Builder
	skipTag := ""
	skipDepth := 0
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			nameBytes, _ := z.TagName()
			tag := string(nameBytes)
			if skipDepth > 0 {
				if tt == html.StartTagToken && tag == skipTag {
					skipDepth++
				}
				continue
			}
			if dangerous[tag] {
				if tt == html.StartTagToken {
					skipTag = tag
					skipDepth = 1
				}
				continue
			}
			if dropped[tag] {
				continue
			}
			b.WriteString("<" + tag)
			for {
				key, val, more := z.TagAttr()
				if !more {
					break
				}
				attr := strings.ToLower(string(key))
				valStr := string(val)
				if strings.HasPrefix(attr, "on") {
					continue
				}
				if urlAttrs[attr] {
					lv := strings.ToLower(strings.TrimSpace(valStr))
					if strings.HasPrefix(lv, "javascript:") || strings.HasPrefix(lv, "vbscript:") || strings.HasPrefix(lv, "data:text/html") {
						continue
					}
				}
				b.WriteString(" " + attr + `="` + html.EscapeString(valStr) + `"`)
			}
			if tt == html.SelfClosingTagToken {
				b.WriteString("/>")
			} else {
				b.WriteString(">")
			}
		case html.EndTagToken:
			nameBytes, _ := z.TagName()
			tag := string(nameBytes)
			if skipDepth > 0 {
				if tag == skipTag {
					skipDepth--
					if skipDepth == 0 {
						skipTag = ""
					}
				}
				continue
			}
			if dangerous[tag] || dropped[tag] {
				continue
			}
			b.WriteString("</" + tag + ">")
		case html.TextToken:
			if skipDepth == 0 {
				b.WriteString(html.EscapeString(string(z.Text())))
			}
		default:
			// Comments, doctypes: dropped.
		}
	}
	return b.String()
}
