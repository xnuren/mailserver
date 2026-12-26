package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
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
	cfg   *Config
	saver messageSaver
	sem   chan struct{}
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	ln    net.Listener
	wg    sync.WaitGroup
}

func NewSMTPServer(cfg *Config, saver messageSaver) *SMTPServer {
	return &SMTPServer{
		cfg:   cfg,
		saver: saver,
		sem:   make(chan struct{}, cfg.MaxConcurrent),
		conns: make(map[net.Conn]struct{}),
	}
}

func (s *SMTPServer) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.cfg.SMTPAddr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err // listener closed (shutdown) or fatal accept error
		}
		select {
		case s.sem <- struct{}{}:
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() { <-s.sem }()
				s.handle(conn)
			}()
		default:
			_, _ = io.WriteString(conn, "421 4.7.0 too many concurrent sessions, try again later\r\n")
			_ = conn.Close()
		}
	}
}

func (s *SMTPServer) Close() error {
	s.mu.Lock()
	ln := s.ln
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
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
	server     *SMTPServer
	conn       net.Conn
	reader     *bufio.Reader
	peerIP     string
	helo       string
	mailFrom   string
	recipients []string
}

func (s *SMTPServer) handle(conn net.Conn) {
	defer conn.Close()
	s.track(conn, true)
	defer s.track(conn, false)

	sess := &smtpSession{server: s, conn: conn, reader: bufio.NewReader(conn)}
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		sess.peerIP = addr.IP.String()
	} else if host, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
		sess.peerIP = host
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
	trimmed := strings.TrimRight(line, "\r\n")
	if strings.TrimSpace(trimmed) == "" {
		return s.writeLine("250 OK")
	}
	verb, arg, _ := strings.Cut(trimmed, " ")
	switch strings.ToUpper(verb) {
	case "EHLO":
		s.helo = firstToken(arg)
		s.resetTxn()
		return s.writeLines(
			fmt.Sprintf("250-%s", s.server.cfg.MailHostname),
			fmt.Sprintf("250-SIZE %d", s.server.cfg.MaxMessageBytes),
			"250-8BITMIME",
			"250 HELP",
		)
	case "HELO":
		s.helo = firstToken(arg)
		s.resetTxn()
		return s.writeLine(fmt.Sprintf("250 %s", s.server.cfg.MailHostname))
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

func (s *smtpSession) handleMail(arg string) bool {
	addr, ok := extractAddress(arg, "FROM:")
	if !ok {
		return s.writeLine("501 Syntax error in parameters")
	}
	s.mailFrom = addr
	s.recipients = nil
	return s.writeLine("250 OK")
}

func (s *smtpSession) handleRcpt(arg string) bool {
	if s.mailFrom == "" {
		return s.writeLine("503 Bad sequence of commands: MAIL first")
	}
	addr, ok := extractAddress(arg, "TO:")
	if !ok {
		return s.writeLine("501 Syntax error in parameters")
	}
	domain := ""
	if at := strings.LastIndex(addr, "@"); at >= 0 {
		domain = strings.ToLower(addr[at+1:])
	}
	if domain != s.server.cfg.ReceiveDomain {
		return s.writeLine(fmt.Sprintf("554 Recipient address rejected: domain not accepted here"))
	}
	if len(s.recipients) >= s.server.cfg.MaxRecipients {
		return s.writeLine("452 Too many recipients")
	}
	s.recipients = append(s.recipients, strings.ToLower(addr))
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
	for {
		line, err := s.readLineRaw()
		if err != nil {
			return false // connection died mid-DATA; discard partial message
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "." {
			break
		}
		// Dot-unstuffing: a leading ".." loses one dot.
		if strings.HasPrefix(trimmed, "..") {
			trimmed = trimmed[1:]
		}
		if !oversize {
			if buf.Len()+len(trimmed)+2 > s.server.cfg.MaxMessageBytes {
				oversize = true
				buf.Reset()
			} else {
				buf.WriteString(trimmed)
				buf.WriteString("\r\n")
			}
		}
	}

	mailFrom, recipients := s.mailFrom, s.recipients
	s.resetTxn()

	if oversize {
		return s.writeLine("552 Message size exceeds limit")
	}

	receivedAt := time.Now().UTC()
	parsed := ParseMessage(buf.Bytes(), s.peerIP, s.helo, mailFrom, recipients, receivedAt)
	Classify(parsed)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.server.saver.SaveMessage(ctx, parsed); err != nil {
		log.Printf("[mailserver] store failed for %v (from %s): %v", recipients, mailFrom, err)
		return s.writeLine("451 Requested action aborted: local error in processing")
	}
	return s.writeLine("250 OK")
}

func (s *smtpSession) resetTxn() {
	s.mailFrom = ""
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
	return s.readLineCapped(8192)
}

func (s *smtpSession) readLineRaw() (string, error) {
	// DATA lines can be long (base64 bodies); allow up to the message cap.
	return s.readLineCapped(s.server.cfg.MaxMessageBytes + 4096)
}

func (s *smtpSession) readLineCapped(max int) (string, error) {
	s.touchDeadline()
	var buf []byte
	for {
		frag, err := s.reader.ReadSlice('\n')
		if len(frag) > 0 {
			buf = append(buf, frag...)
			if len(buf) > max {
				return "", fmt.Errorf("line too long")
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return string(buf), err
	}
}

func (s *smtpSession) touchDeadline() {
	_ = s.conn.SetDeadline(time.Now().Add(s.server.cfg.SMTPTimeout))
}

func firstToken(s string) string {
	if fields := strings.Fields(s); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// extractAddress pulls the mailbox out of `FROM:<a@b> SIZE=123`-style
// arguments: the angle-addr if present, else the first token after
// the keyword.
func extractAddress(arg, keyword string) (string, bool) {
	rest := arg
	if len(rest) >= len(keyword) && strings.EqualFold(rest[:len(keyword)], keyword) {
		rest = rest[len(keyword):]
	}
	rest = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, "<") {
		if end := strings.Index(rest, ">"); end >= 0 {
			return strings.TrimSpace(rest[1:end]), rest[1:end] != ""
		}
		return "", false
	}
	addr := firstToken(rest)
	return addr, addr != ""
}
