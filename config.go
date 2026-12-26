package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func hexDecode32(h string) ([]byte, error) {
	raw, err := hex.DecodeString(h)
	if err != nil {
		return nil, err
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("got %d bytes, want 32", len(raw))
	}
	return raw, nil
}

// Config holds every runtime knob for the mailserver. All of it comes
// from the environment (optionally via a local .env file) — nothing
// environment-specific is compiled in. The domain being received for
// is data, not code.
type Config struct {
	// Receiving domain (e.g. reru.sh). Only RCPTs at this domain are
	// accepted — this server is never an open relay.
	ReceiveDomain string
	// Hostname announced in the SMTP greeting / EHLO response.
	MailHostname string
	// SMTP listen address, e.g. ":25" (production) or ":2525" (dev).
	SMTPAddr string
	// Admin/read HTTP listen port (health + /messages).
	HTTPPort string
	// Per-session I/O deadline.
	SMTPTimeout time.Duration
	// DATA size cap in bytes; larger messages get 552 and are dropped.
	MaxMessageBytes int
	// Max RCPTs per transaction.
	MaxRecipients int
	// Max concurrent SMTP sessions.
	MaxConcurrent int

	// Postgres connection string (required).
	DatabaseURL string

	// Oracle Object Storage (all-or-nothing; unconfigured => local spool).
	OCIRegion        string
	OCINamespace     string
	OCIBucket        string
	OCIUserOCID      string
	OCITenancy       string
	OCIFingerprint   string
	OCIPrivateKeyPEM string // resolved contents (from _PATH file or _PEM env)

	// Local spool directory used when OCI is not configured.
	SpoolDir string

	// Shared secret for the read API token (same convention as
	// spamapi: hex(sha256(key)) in X-SMTP-Check-Token). Optional —
	// read API is disabled (503) when unset.
	BatchKey []byte
}

func env(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func envInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func loadConfig() (*Config, error) {
	loadDotEnv()

	domain := strings.ToLower(strings.TrimSpace(env("RECEIVE_DOMAIN", "reru.sh")))
	domain = strings.TrimPrefix(domain, "@")
	if domain == "" || strings.ContainsAny(domain, " \r\n") {
		return nil, fmt.Errorf("RECEIVE_DOMAIN is required (e.g. reru.sh)")
	}

	cfg := &Config{
		ReceiveDomain:   domain,
		MailHostname:    env("MAIL_HOSTNAME", "mx."+domain),
		SMTPAddr:        env("SMTP_ADDR", ":25"),
		HTTPPort:        env("HTTP_PORT", "5836"),
		SMTPTimeout:     time.Duration(envInt("SMTP_TIMEOUT", 60)) * time.Second,
		MaxMessageBytes: envInt("MAX_MESSAGE_BYTES", 25<<20),
		MaxRecipients:   envInt("MAX_RECIPIENTS", 20),
		MaxConcurrent:   envInt("MAX_CONCURRENT", 50),
		DatabaseURL:     env("DATABASE_URL", env("POSTGRES_URI", "")),
		OCIRegion:       env("OCI_REGION", ""),
		OCINamespace:    env("OCI_NAMESPACE", ""),
		OCIBucket:       env("OCI_BUCKET_NAME", ""),
		OCIUserOCID:     env("OCI_USER_OCID", ""),
		OCITenancy:      env("OCI_TENANCY_OCID", ""),
		OCIFingerprint:  env("OCI_FINGERPRINT", ""),
		SpoolDir:        env("SPOOL_DIR", "./spool"),
	}
	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("DATABASE_URL (or POSTGRES_URI) is required")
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

	// OCI private key: file path wins over inline PEM (same as the
	// Node backend's object-storage.js).
	if path := env("OCI_PRIVATE_KEY_PATH", ""); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read OCI_PRIVATE_KEY_PATH: %w", err)
		}
		cfg.OCIPrivateKeyPEM = string(data)
	} else if pem := env("OCI_PRIVATE_KEY_PEM", ""); pem != "" {
		cfg.OCIPrivateKeyPEM = strings.ReplaceAll(pem, `\n`, "\n")
	}

	// Shared batch key (read-API token derivation). Optional.
	if h := strings.TrimSpace(os.Getenv("VALIDATION_BATCH_KEY")); h != "" {
		raw, err := hexDecode32(h)
		if err != nil {
			return nil, fmt.Errorf("VALIDATION_BATCH_KEY must be 64 hex characters (32-byte key): %w", err)
		}
		cfg.BatchKey = raw
	}

	return cfg, nil
}

func (c *Config) ociConfigured() bool {
	return c.OCIRegion != "" && c.OCINamespace != "" && c.OCIBucket != "" &&
		c.OCIUserOCID != "" && c.OCITenancy != "" && c.OCIFingerprint != "" &&
		c.OCIPrivateKeyPEM != ""
}

// loadDotEnv reads a local .env file (KEY=VALUE lines) into the
// environment for keys not already set — same minimal loader as the
// sibling services. Real environment variables always win.
func loadDotEnv() {
	data, err := os.ReadFile(".env")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if _, exists := os.LookupEnv(k); !exists {
			_ = os.Setenv(k, v)
		}
	}
}
