package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// messageSaver is the storage boundary the SMTP layer depends on
// (implemented by *Store; faked in tests).
type messageSaver interface {
	SaveMessage(ctx context.Context, msg *ParsedMessage) error
}

// SMTPServer is a receive-only SMTP server for one env-configured
// domain. It is deliberately not an open relay: RCPT TO is accepted
// only for the configured domain.
type SMTPServer struct {
	cfg     *Config
	saver   messageSaver
	sem     chan struct{}
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	ipCount map[string]int
	ln      net.Listener
	wg      sync.WaitGroup
	tlsConf *tls.Config // nil unless a cert pair is configured

	healthy   atomic.Bool
	healthErr atomic.Value // string
}

func NewSMTPServer(cfg *Config, saver messageSaver) (*SMTPServer, error) {
	// Normalize zero-value config (tests construct Config literals).
	if cfg.MaxSession <= 0 {
		cfg.MaxSession = 10 * time.Minute
	}
	if cfg.MaxPerIP <= 0 {
		cfg.MaxPerIP = 5
	}
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = 25 << 20
	}
	if cfg.MaxRecipients <= 0 {
		cfg.MaxRecipients = 20
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 50
	}
	if cfg.SMTPTimeout <= 0 {
		cfg.SMTPTimeout = 60 * time.Second
	}

	s := &SMTPServer{
		cfg:     cfg,
		saver:   saver,
		sem:     make(chan struct{}, cfg.MaxConcurrent),
		conns:   make(map[net.Conn]struct{}),
		ipCount: make(map[string]int),
	}
	s.healthErr.Store("not listening yet")
	if cfg.TLSCertPath != "" && cfg.TLSKeyPath != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertPath, cfg.TLSKeyPath)
		if err != nil {
			return nil, fmt.Errorf("load TLS cert pair: %w", err)
		}
		s.tlsConf = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	return s, nil
}

// Healthy reports whether the SMTP listener is accepting. The HTTP
// /health endpoint surfaces this so a bind failure isn't silent.
func (s *SMTPServer) Healthy() (bool, string) {
	if s.healthy.Load() {
		return true, ""
	}
	if v := s.healthErr.Load(); v != nil {
		return false, fmt.Sprintf("%v", v)
	}
	return false, "not listening"
}

func (s *SMTPServer) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.cfg.SMTPAddr)
	if err != nil {
		s.healthErr.Store(err.Error())
		return err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	s.healthy.Store(true)
	s.healthErr.Store("")
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.healthy.Store(false)
			s.healthErr.Store(err.Error())
			return err // listener closed (shutdown) or fatal accept error
		}
		ip := remoteIP(conn)
		if !s.acquireIP(ip) {
			_, _ = io.WriteString(conn, "421 4.7.0 too many concurrent sessions from your address\r\n")
			_ = conn.Close()
			continue
		}
		select {
		case s.sem <- struct{}{}:
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() { <-s.sem }()
				defer s.releaseIP(ip)
				s.handle(conn)
			}()
		default:
			s.releaseIP(ip)
			_, _ = io.WriteString(conn, "421 4.7.0 too many concurrent sessions, try again later\r\n")
			_ = conn.Close()
		}
	}
}

func (s *SMTPServer) acquireIP(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.MaxPerIP > 0 && s.ipCount[ip] >= s.cfg.MaxPerIP {
		return false
	}
	s.ipCount[ip]++
	return true
}

func (s *SMTPServer) releaseIP(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.ipCount[ip]; n <= 1 {
		delete(s.ipCount, ip)
	} else {
		s.ipCount[ip] = n - 1
	}
}

func remoteIP(conn net.Conn) string {
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return addr.IP.String()
	}
	if host, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
		return host
	}
	return ""
}

func (s *SMTPServer) Close() error {
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	var err error
	if ln != nil {
		err = ln.Close()
	}
	// Grace period: let in-flight sessions finish their save and
	// final 250 instead of cutting them off mid-write (a lost 250
	// makes senders retry and duplicates mail). Force-close only
	// after the grace expires (save ctx is 30s; grace is 35s).
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(35 * time.Second):
		s.mu.Lock()
		conns := make([]net.Conn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		s.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		<-done
	}
	s.healthy.Store(false)
	return err
}

func (s *SMTPServer) track(conn net.Conn, add bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		s.conns[conn] = struct{}{}
	} else {
		delete(s.conns, conn)
	}
}

type smtpSession struct {
	server      *SMTPServer
	conn        net.Conn
	reader      *bufio.Reader
	peerIP      string
	helo        string
	mailFrom    string
	mailSet     bool // MAIL FROM seen (empty string alone can't distinguish <> bounce path)
	recipients  []string
	maxDeadline time.Time
}

func (s *SMTPServer) handle(conn net.Conn) {
	defer conn.Close()
	// One bad session must never take the process down.
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[mailserver] panic in session from %s: %v", remoteIP(conn), rec)
		}
	}()
	s.track(conn, true)
	defer s.track(conn, false)

	sess := &smtpSession{
		server:      s,
		conn:        conn,
		reader:      bufio.NewReader(conn),
		peerIP:      remoteIP(conn),
		maxDeadline: time.Now().Add(s.cfg.MaxSession),
	}

	if !sess.writeLine(fmt.Sprintf("220 %s ESMTP ready", s.cfg.MailHostname)) {
		return
	}
	for {
		line, err := sess.readLine()
		if err != nil {
			return
		}
		if !sess.dispatch(line) {
			return
		}
	}
}

// dispatch handles one command line; false means close the connection.
func (s *smtpSession) dispatch(line string) bool {
	if strings.ContainsRune(line, '\x00') {
		return s.writeLine("501 Syntax error: NUL byte in command")
	}
	trimmed := strings.TrimRight(line, "\r\n")
	if strings.TrimSpace(trimmed) == "" {
		return s.writeLine("250 OK")
	}
	verb, arg, _ := strings.Cut(trimmed, " ")
	switch strings.ToUpper(verb) {
	case "EHLO":
		s.helo = sanitizeHelo(firstToken(arg))
		s.resetTxn()
		lines := []string{
			fmt.Sprintf("250-%s", s.server.cfg.MailHostname),
			fmt.Sprintf("250-SIZE %d", s.server.cfg.MaxMessageBytes),
		}
		if s.server.tlsConf != nil {
			lines = append(lines, "250-STARTTLS")
		}
		lines = append(lines, "250-8BITMIME", "250 HELP")
		return s.writeLines(lines...)
	case "HELO":
		s.helo = sanitizeHelo(firstToken(arg))
		s.resetTxn()
		return s.writeLine(fmt.Sprintf("250 %s", s.server.cfg.MailHostname))
	case "STARTTLS":
		return s.handleStartTLS()
	case "MAIL":
		return s.handleMail(arg)
	case "RCPT":
		return s.handleRcpt(arg)
	case "DATA":
		return s.handleData()
	case "RSET":
		s.resetTxn()
		return s.writeLine("250 OK")
	case "NOOP":
		return s.writeLine("250 OK")
	case "QUIT":
		s.writeLine("221 Bye")
		return false
	default:
		return s.writeLine("502 Command not implemented")
	}
}

func (s *smtpSession) handleStartTLS() bool {
	if s.server.tlsConf == nil {
		return s.writeLine("502 STARTTLS not available")
	}
	if !s.writeLine("220 Ready to start TLS") {
		return false
	}
	tlsConn := tls.Server(s.conn, s.server.tlsConf)
	ctx, cancel := context.WithTimeout(context.Background(), s.server.cfg.SMTPTimeout)
	defer cancel()
	s.touchDeadline()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		log.Printf("[mailserver] STARTTLS handshake from %s failed: %v", s.peerIP, err)
		return false
	}
	s.conn = tlsConn
	s.reader = bufio.NewReader(tlsConn)
	s.resetTxn()
	s.helo = ""
	return true
}

func (s *smtpSession) handleMail(arg string) bool {
	addr, isNull, ok := parsePath(arg, "FROM:")
	if !ok {
		return s.writeLine("501 Syntax error in parameters")
	}
	s.recipients = nil
	if isNull {
		// Bounce <> — valid empty reverse-path.
		s.mailFrom = ""
		s.mailSet = true
		return s.writeLine("250 OK")
	}
	if !strings.Contains(addr, "@") {
		// Bare localpart: domain implied by HELO (RFC 5321 §4.1.2).
		domain := s.helo
		if domain == "" {
			domain = s.server.cfg.ReceiveDomain
		}
		addr += "@" + domain
	}
	if !isValidMailbox(addr) {
		return s.writeLine("553 Sender address rejected")
	}
	s.mailFrom = addr
	s.mailSet = true
	return s.writeLine("250 OK")
}

func (s *smtpSession) handleRcpt(arg string) bool {
	if !s.mailSet {
		return s.writeLine("503 Bad sequence of commands: MAIL first")
	}
	addr, isNull, ok := parsePath(arg, "TO:")
	if !ok || isNull {
		return s.writeLine("501 Syntax error in parameters")
	}
	if !strings.Contains(addr, "@") {
		// Bare localpart (e.g. postmaster) implies our domain.
		addr += "@" + s.server.cfg.ReceiveDomain
	}
	if !isValidMailbox(addr) {
		return s.writeLine("553 Recipient address rejected")
	}
	domain := ""
	if at := strings.LastIndex(addr, "@"); at >= 0 {
		domain = strings.ToLower(addr[at+1:])
	}
	if domain != s.server.cfg.ReceiveDomain {
		return s.writeLine("554 Recipient address rejected: domain not accepted here")
	}
	lowered := strings.ToLower(addr)
	for _, existing := range s.recipients {
		if existing == lowered {
			return s.writeLine("250 OK") // duplicate: acknowledge, store once
		}
	}
	if len(s.recipients) >= s.server.cfg.MaxRecipients {
		return s.writeLine("452 Too many recipients")
	}
	s.recipients = append(s.recipients, lowered)
	return s.writeLine("250 OK")
}

func (s *smtpSession) handleData() bool {
	if len(s.recipients) == 0 {
		return s.writeLine("503 Bad sequence of commands: RCPT first")
	}
	if !s.writeLine("354 End data with <CR><LF>.<CR><LF>") {
		return false
	}

	var buf bytes.Buffer
	oversize := false
	smuggled := false
	for {
		rawLine, err := s.readLineRawBytes()
		if err != nil {
			return false // connection died mid-DATA; discard partial message
		}
		// Only a CRLF-terminated lone dot ends DATA. A bare-LF "."
		// is content, not a terminator (SMTP smuggling guard), and
		// every line is otherwise preserved byte-for-byte so the
		// stored .eml matches what was sent (DKIM-safe).
		if string(rawLine) == ".\r\n" {
			break
		}
		// Any bare LF (not CRLF) or bare CR inside a line is a
		// smuggling ambiguity: a lenient relay upstream might split
		// the stream differently. Reject the whole message.
		if !bytes.HasSuffix(rawLine, []byte("\r\n")) || bytes.ContainsRune(bytes.TrimRight(rawLine, "\r\n"), '\r') {
			smuggled = true
		}
		line := rawLine
		if len(line) > 0 && line[0] == '.' {
			line = line[1:] // dot-unstuffing
		}
		if !oversize {
			if buf.Len()+len(line) > s.server.cfg.MaxMessageBytes {
				oversize = true
				buf.Reset()
			} else {
				buf.Write(line)
			}
		}
	}

	// Processing (auth evaluation + storage) may outlive the session
	// cap; extend the absolute deadline so the final 250 can still be
	// sent — a lost 250 makes the sender retry and duplicate the mail.
	if ext := time.Now().Add(45 * time.Second); ext.After(s.maxDeadline) {
		s.maxDeadline = ext
	}

	mailFrom, recipients := s.mailFrom, s.recipients
	s.resetTxn()

	if smuggled {
		return s.writeLine("554 Message contains bare line endings")
	}
	if oversize {
		return s.writeLine("552 Message size exceeds limit")
	}
	if countFromHeaders(buf.Bytes()) > 1 {
		// Ambiguous identity: a signature may cover one From while
		// readers display another. Permanent rejection, no retry loop.
		return s.writeLine("554 Multiple From headers not accepted")
	}

	receivedAt := time.Now().UTC()
	parsed := ParseMessage(buf.Bytes(), s.peerIP, s.helo, mailFrom, recipients, receivedAt)
	EvaluateAuth(parsed)
	Classify(parsed)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.server.saver.SaveMessage(ctx, parsed); err != nil {
		log.Printf("[mailserver] store failed for %q from %q: %v", recipients, mailFrom, err)
		return s.writeLine("451 Requested action aborted: local error in processing")
	}
	// Acceptance log: one line per delivered message so operators can
	// confirm mail is actually being received (stderr → terminal,
	// journald under systemd, or the nohup/file redirect).
	log.Printf("[mailserver] delivered to=%q from=%q subject=%q provider=%s signal=%s senderIP=%s msgid=%q size=%d",
		recipients, mailFrom, parsed.Subject, parsed.Provider, parsed.ProviderSignal, s.peerIP, parsed.MessageID, len(buf.Bytes()))
	return s.writeLine("250 OK")
}

func (s *smtpSession) resetTxn() {
	s.mailFrom = ""
	s.mailSet = false
	s.recipients = nil
}

func (s *smtpSession) writeLine(line string) bool {
	return s.writeLines(line)
}

func (s *smtpSession) writeLines(lines ...string) bool {
	s.touchDeadline()
	for _, line := range lines {
		if _, err := io.WriteString(s.conn, line+"\r\n"); err != nil {
			return false
		}
	}
	return true
}

// readLine reads one command line (CRLF or LF terminated), capped.
func (s *smtpSession) readLine() (string, error) {
	b, err := s.readLineBytes(8192)
	return string(b), err
}

// readLineRawBytes reads one DATA line verbatim (including its
// terminator), capped at the message size limit.
func (s *smtpSession) readLineRawBytes() ([]byte, error) {
	return s.readLineBytes(s.server.cfg.MaxMessageBytes + 4096)
}

func (s *smtpSession) readLineBytes(max int) ([]byte, error) {
	s.touchDeadline()
	var buf []byte
	for {
		frag, err := s.reader.ReadSlice('\n')
		if len(frag) > 0 {
			buf = append(buf, frag...)
			if len(buf) > max {
				return nil, fmt.Errorf("line too long")
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return buf, err
	}
}

// touchDeadline applies min(idle-now, absolute session deadline): the
// idle timer resets on activity, but no session outlives MaxSession.
func (s *smtpSession) touchDeadline() {
	deadline := time.Now().Add(s.server.cfg.SMTPTimeout)
	if deadline.After(s.maxDeadline) {
		deadline = s.maxDeadline
	}
	_ = s.conn.SetDeadline(deadline)
}

// countFromHeaders counts From header fields in the raw header block.
func countFromHeaders(raw []byte) int {
	count := 0
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if line == "" {
			break
		}
		if len(line) >= 5 && strings.EqualFold(line[:5], "From:") {
			count++
		}
	}
	return count
}

func firstToken(s string) string {
	if fields := strings.Fields(s); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// sanitizeHelo keeps only printable ASCII domain characters; anything
// else (invalid UTF-8, controls, spaces) yields an empty HELO rather
// than poisoned data reaching storage.
func sanitizeHelo(token string) string {
	if token == "" || !utf8.ValidString(token) {
		return ""
	}
	for _, r := range token {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '.' {
			return ""
		}
	}
	return token
}

// parsePath extracts the path from `FROM:<a@b> SIZE=…`-style
// arguments. The keyword is required (junk like `MAIL junk` is
// rejected). Returns (addr, isNullPath, ok); <> is the null path.
func parsePath(arg, keyword string) (addr string, isNull bool, ok bool) {
	if len(arg) < len(keyword) || !strings.EqualFold(arg[:len(keyword)], keyword) {
		return "", false, false
	}
	rest := strings.TrimSpace(arg[len(keyword):])
	if !strings.HasPrefix(rest, "<") {
		token := firstToken(rest)
		return token, false, token != ""
	}
	end := strings.Index(rest, ">")
	if end < 0 {
		return "", false, false
	}
	inner := strings.TrimSpace(rest[1:end])
	if inner == "" {
		return "", true, true
	}
	return inner, false, true
}

// isValidMailbox applies the syntax checks a receiving server should
// enforce before an address can reach storage or logs.
func isValidMailbox(addr string) bool {
	if addr == "" || len(addr) > 320 {
		return false
	}
	if strings.ContainsAny(addr, " \t\r\n\x00<>") || !utf8.ValidString(addr) {
		return false
	}
	if strings.Count(addr, "@") != 1 {
		return false
	}
	local, domain, _ := strings.Cut(addr, "@")
	if local == "" || len(local) > 64 || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return false
	}
	for _, r := range local {
		if r < 33 || r > 126 {
			return false
		}
	}
	if domain == "" || len(domain) > 253 {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}
