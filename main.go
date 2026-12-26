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
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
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

	smtpServer := NewSMTPServer(cfg, store)

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "domain": cfg.ReceiveDomain})
	})
	mux.HandleFunc("/messages", listMessagesHandler(cfg, store))
	mux.HandleFunc("/messages/", getMessageHandler(cfg, store))

	httpServer := &http.Server{
		Addr:              ":" + cfg.HTTPPort,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("mailserver SMTP listening on %s (domain %s)", cfg.SMTPAddr, cfg.ReceiveDomain)
		if err := smtpServer.ListenAndServe(); err != nil {
			log.Printf("smtp server error: %v", err)
		}
	}()
	go func() {
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(sc)
		_ = smtpServer.Close()
	}()

	log.Printf("mailserver admin API listening on http://localhost:%s (/health, /messages)", cfg.HTTPPort)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
	log.Printf("server shut down")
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
func listMessagesHandler(cfg *Config, store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
			writeJSONErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"messages": msgs})
	}
}

// getMessageHandler: GET /messages/{id} — one stored message incl.
// its attachment metadata.
func getMessageHandler(cfg *Config, store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
			writeJSONErr(w, http.StatusInternalServerError, err.Error())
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
