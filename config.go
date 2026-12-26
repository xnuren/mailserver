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
	// Admin/read HTTP listen host:port (health + /messages). Loopback
	// by default — expose publicly only behind a TLS-terminating proxy.
	HTTPHost string
	HTTPPort string
	// Per-read/write idle deadline; resets on activity.
	SMTPTimeout time.Duration
	// Absolute session lifetime cap (idle clients cannot hold slots).
	MaxSession time.Duration
	// DATA size cap in bytes; larger messages get 552 and are dropped.
	MaxMessageBytes int
	// Max RCPTs per transaction.
	MaxRecipients int
	// Max concurrent SMTP sessions overall / per source IP.
	MaxConcurrent int
	MaxPerIP      int
	// Days to retain stored mail (0 = keep forever, no sweeper).
	RetentionDays int
	// Optional STARTTLS certificate pair (both or neither).
	TLSCertPath string
	TLSKeyPath  string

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

// envIntE parses an integer env var strictly: a set-but-invalid value
// is a config error, never a silent default.
func envIntE(name string, def int) (int, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer, got %q", name, v)
	}
	return n, nil
}

func positive(name string, v int) error {
	if v <= 0 {
		return fmt.Errorf("%s must be > 0, got %d", name, v)
	}
	return nil
}

func loadConfig() (*Config, error) {
	loadDotEnv()

	domain := strings.ToLower(strings.TrimSpace(env("RECEIVE_DOMAIN", "reru.sh")))
	domain = strings.TrimPrefix(domain, "@")
	if domain == "" || strings.ContainsAny(domain, " \r\n") {
		return nil, fmt.Errorf("RECEIVE_DOMAIN is required (e.g. reru.sh)")
	}

	smtpTimeoutS, err := envIntE("SMTP_TIMEOUT", 60)
	if err != nil {
		return nil, err
	}
	maxSessionS, err := envIntE("SMTP_MAX_SESSION", 600)
	if err != nil {
		return nil, err
	}
	maxBytes, err := envIntE("MAX_MESSAGE_BYTES", 25<<20)
	if err != nil {
		return nil, err
	}
	maxRcpts, err := envIntE("MAX_RECIPIENTS", 20)
	if err != nil {
		return nil, err
	}
	maxConc, err := envIntE("MAX_CONCURRENT", 50)
	if err != nil {
		return nil, err
	}
	maxPerIP, err := envIntE("MAX_CONCURRENT_PER_IP", 5)
	if err != nil {
		return nil, err
	}
	retentionDays, err := envIntE("RETENTION_DAYS", 0)
	if err != nil {
		return nil, err
	}
	for name, v := range map[string]int{
		"SMTP_TIMEOUT": smtpTimeoutS, "SMTP_MAX_SESSION": maxSessionS,
		"MAX_MESSAGE_BYTES": maxBytes, "MAX_RECIPIENTS": maxRcpts,
		"MAX_CONCURRENT": maxConc, "MAX_CONCURRENT_PER_IP": maxPerIP,
	} {
		if err := positive(name, v); err != nil {
			return nil, err
		}
	}
	if retentionDays < 0 {
		return nil, fmt.Errorf("RETENTION_DAYS must be >= 0, got %d", retentionDays)
	}

	cfg := &Config{
		ReceiveDomain:   domain,
		MailHostname:    env("MAIL_HOSTNAME", "mx."+domain),
		SMTPAddr:        env("SMTP_ADDR", ":25"),
		HTTPHost:        env("HTTP_BIND", "127.0.0.1"),
		HTTPPort:        env("HTTP_PORT", "5836"),
		SMTPTimeout:     time.Duration(smtpTimeoutS) * time.Second,
		MaxSession:      time.Duration(maxSessionS) * time.Second,
		MaxMessageBytes: maxBytes,
		MaxRecipients:   maxRcpts,
		MaxConcurrent:   maxConc,
		MaxPerIP:        maxPerIP,
		RetentionDays:   retentionDays,
		TLSCertPath:     env("TLS_CERT_PATH", ""),
		TLSKeyPath:      env("TLS_KEY_PATH", ""),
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
	if (cfg.TLSCertPath == "") != (cfg.TLSKeyPath == "") {
		return nil, fmt.Errorf("TLS_CERT_PATH and TLS_KEY_PATH must be set together")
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

	// OCI is all-or-nothing: a partial setup is a config error, never
	// a silent fallback to local spool (which would mislead deploys).
	ociPresent := map[string]bool{
		"OCI_REGION":               cfg.OCIRegion != "",
		"OCI_NAMESPACE":            cfg.OCINamespace != "",
		"OCI_BUCKET_NAME":          cfg.OCIBucket != "",
		"OCI_USER_OCID":            cfg.OCIUserOCID != "",
		"OCI_TENANCY_OCID":         cfg.OCITenancy != "",
		"OCI_FINGERPRINT":          cfg.OCIFingerprint != "",
		"OCI_PRIVATE_KEY_PATH|PEM": cfg.OCIPrivateKeyPEM != "",
	}
	ociSet := 0
	var ociMissing []string
	for name, set := range ociPresent {
		if set {
			ociSet++
		} else {
			ociMissing = append(ociMissing, name)
		}
	}
	if ociSet > 0 && ociSet < len(ociPresent) {
		return nil, fmt.Errorf("OCI configuration incomplete: missing %s (set all OCI_* values or none to spool locally)", strings.Join(ociMissing, ", "))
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
