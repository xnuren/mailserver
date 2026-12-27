// mailserver — inbound SMTP receiving server for an env-configured
// domain (default reru.sh), kept as a standalone project so it can be
// hosted separately from the validation (../goapi) and spam-test
// (../spamapi) services.
//
// It accepts mail on SMTP_ADDR for RECEIVE_DOMAIN only, stores the raw
// message (.eml) + attachments in Oracle Object Storage, stores the
// parsed fields (sender IP, subject, from name/email, HTML bodies,
// attachment metadata) in Postgres, and identifies the sending
// provider from header signatures. Placement/results computation is a
// later phase built on the stored rows (see README).
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	store, err := openStore(cfg)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer store.Close()

	if store.ociEnabled() {
		log.Printf("object storage: OCI bucket %q (region %s)", cfg.OCIBucket, cfg.OCIRegion)
	} else {
		log.Printf("object storage: OCI not configured — spooling to %s", cfg.SpoolDir)
	}
	if cfg.BatchKey == nil {
		log.Printf("warning: VALIDATION_BATCH_KEY unset — read API disabled")
	}

	smtpServer, err := NewSMTPServer(cfg, store)
	if err != nil {
		log.Fatalf("smtp server: %v", err)
	}

	limiter := newRateLimiter()

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		smtpOK, smtpErr := smtpServer.Healthy()
		if !smtpOK {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "domain": cfg.ReceiveDomain, "smtp": "down", "error": smtpErr,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "domain": cfg.ReceiveDomain, "smtp": "up"})
	})
	mux.HandleFunc("/messages", listMessagesHandler(cfg, store, limiter))
	mux.HandleFunc("/messages/", getMessageHandler(cfg, store, limiter))

	httpAddr := net.JoinHostPort(cfg.HTTPHost, cfg.HTTPPort)
	httpServer := &http.Server{
		Addr:              httpAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Retention sweeper (opt-in via RETENTION_DAYS): bounds storage
	// growth from inbound mail and attachment objects.
	if cfg.RetentionDays > 0 {
		go func() {
			ticker := time.NewTicker(time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					n, err := store.DeleteExpired(context.Background(), cfg.RetentionDays)
					if err != nil {
						log.Printf("[mailserver] retention sweep failed: %v", err)
					} else if n > 0 {
						log.Printf("[mailserver] retention: deleted %d expired messages", n)
					}
				}
			}
		}()
	}

	go func() {
		log.Printf("mailserver SMTP listening on %s (domain %s)", cfg.SMTPAddr, cfg.ReceiveDomain)
		if err := smtpServer.ListenAndServe(); err != nil {
			log.Printf("smtp server error: %v", err)
		}
	}()

	// Coordinated shutdown: HTTP drains first, then SMTP sessions are
	// closed and awaited (in-flight saves finish) before we return —
	// main must not exit while saves are still running.
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(sc)
		_ = smtpServer.Close()
	}()

	if cfg.HTTPHost == "127.0.0.1" || cfg.HTTPHost == "localhost" || cfg.HTTPHost == "::1" {
		log.Printf("warning: admin API bound to loopback only (%s) — a backend on another host needs HTTP_BIND set (behind a private network/TLS proxy) or it will get connection refused", httpAddr)
	}
	log.Printf("mailserver admin API listening on http://%s (/health, /messages)", httpAddr)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
	if ctx.Err() != nil {
		<-shutdownDone
	}
	log.Printf("server shut down")
}

// rateLimiter is a small per-IP sliding-window limiter for the read
// API (the SMTP listener has its own connection caps).
type rateLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{hits: make(map[string][]time.Time)}
}

func (l *rateLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-time.Minute)
	kept := l.hits[ip][:0]
	for _, t := range l.hits[ip] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= 60 {
		l.hits[ip] = kept
		return false
	}
	l.hits[ip] = append(kept, now)
	if len(l.hits) > 10000 { // bound memory; stale entries just reset
		l.hits = make(map[string][]time.Time)
		l.hits[ip] = []time.Time{now}
	}
	return true
}

func rateLimitOK(l *rateLimiter, w http.ResponseWriter, r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if !l.allow(host) {
		writeJSONErr(w, http.StatusTooManyRequests, "rate limit exceeded")
		return false
	}
	return true
}

// readTokenOK reports whether the request carries the shared
// X-SMTP-Check-Token (hex sha256 of VALIDATION_BATCH_KEY), writing the
// error response itself on failure. Same convention as spamapi.
func readTokenOK(cfg *Config, w http.ResponseWriter, r *http.Request) bool {
	if cfg.BatchKey == nil {
		writeJSONErr(w, http.StatusServiceUnavailable, "read API disabled: VALIDATION_BATCH_KEY is not configured")
		return false
	}
	sum := sha256.Sum256(cfg.BatchKey)
	expected := fmt.Sprintf("%x", sum)
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-SMTP-Check-Token")), []byte(expected)) != 1 {
		writeJSONErr(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	return true
}

func writeJSONErr(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg})
}

// listMessagesHandler: GET /messages?recipient=&provider=&since=&limit=
// Returns stored metadata rows (bodies/raw objects are referenced by
// key, not inlined) for the future results phase to consume.
func listMessagesHandler(cfg *Config, store *Store, limiter *rateLimiter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Rate-limit BEFORE the token check so unauthenticated
		// token guessing is throttled too.
		if !rateLimitOK(limiter, w, r) {
			return
		}
		if !readTokenOK(cfg, w, r) {
			return
		}
		q := r.URL.Query()
		limit := 50
		if v := q.Get("limit"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				limit = n
			}
		}
		if limit > 200 {
			limit = 200
		}
		var since time.Time
		if v := q.Get("since"); v != "" {
			parsed, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeJSONErr(w, http.StatusBadRequest, "since must be RFC3339")
				return
			}
			since = parsed
		}
		msgs, err := store.ListMessages(r.Context(), MessageFilter{
			Recipient: strings.ToLower(strings.TrimSpace(q.Get("recipient"))),
			Provider:  strings.TrimSpace(q.Get("provider")),
			Since:     since,
			Limit:     limit,
		})
		if err != nil {
			log.Printf("[mailserver] list messages failed: %v", err)
			writeJSONErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"messages": msgs})
	}
}

// getMessageHandler: GET /messages/{id} — one stored message incl.
// its attachment metadata.
func getMessageHandler(cfg *Config, store *Store, limiter *rateLimiter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !rateLimitOK(limiter, w, r) {
			return
		}
		if !readTokenOK(cfg, w, r) {
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/messages/")
		id = strings.Trim(id, "/")
		if id == "" || strings.Contains(id, "/") {
			writeJSONErr(w, http.StatusNotFound, "not found")
			return
		}
		msg, err := store.GetMessage(r.Context(), id)
		if err != nil {
			log.Printf("[mailserver] get message failed: %v", err)
			writeJSONErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		if msg == nil {
			writeJSONErr(w, http.StatusNotFound, "not found")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"message": msg})
	}
}
