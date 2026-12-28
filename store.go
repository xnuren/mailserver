package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store persists parsed messages: raw .eml + attachment objects go to
// Oracle Object Storage (or the local spool when OCI is not
// configured) and the divided fields go to Postgres.
type Store struct {
	cfg      *Config
	pool     *pgxpool.Pool
	oci      *ociClient // nil when unconfigured (spool instead)
	spoolDir string
}

func openStore(cfg *Config) (*Store, error) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("connect database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	if _, err := pool.Exec(ctx, schemaSQL); err != nil {
		pool.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}

	store := &Store{cfg: cfg, pool: pool, spoolDir: cfg.SpoolDir}
	if cfg.ociConfigured() {
		client, err := newOCIClient(cfg)
		if err != nil {
			pool.Close()
			return nil, fmt.Errorf("init oci: %w", err)
		}
		store.oci = client
	} else if err := os.MkdirAll(cfg.SpoolDir, 0o700); err != nil {
		pool.Close()
		return nil, fmt.Errorf("create spool dir: %w", err)
	}
	return store, nil
}

func (s *Store) Close() {
	if s.pool != nil {
		s.pool.Close()
	}
}

func (s *Store) ociEnabled() bool { return s.oci != nil }

const schemaSQL = `
CREATE TABLE IF NOT EXISTS inbound_message (
  id uuid PRIMARY KEY,
  recipient text NOT NULL,
  recipient_localpart text NOT NULL DEFAULT '',
  mail_from text NOT NULL DEFAULT '',
  sender_ip text NOT NULL DEFAULT '',
  sender_ip_ptr text NOT NULL DEFAULT '',
  helo_domain text NOT NULL DEFAULT '',
  subject text NOT NULL DEFAULT '',
  from_name text NOT NULL DEFAULT '',
  from_email text NOT NULL DEFAULT '',
  to_header text NOT NULL DEFAULT '',
  cc_header text NOT NULL DEFAULT '',
  message_id text NOT NULL DEFAULT '',
  date_header timestamptz,
  received_at timestamptz NOT NULL,
  headers jsonb NOT NULL DEFAULT '{}'::jsonb,
  body_text text NOT NULL DEFAULT '',
  body_html text NOT NULL DEFAULT '',
  provider text NOT NULL DEFAULT 'unknown',
  provider_rule text NOT NULL DEFAULT '',
  provider_signal text NOT NULL DEFAULT '',
  raw_object_key text NOT NULL DEFAULT '',
  raw_storage text NOT NULL DEFAULT 'oci',
  raw_size_bytes bigint NOT NULL DEFAULT 0,
  attachment_count int NOT NULL DEFAULT 0,
  spf_result text NOT NULL DEFAULT '',
  dmarc_result text NOT NULL DEFAULT '',
  dkim_verified_domains jsonb NOT NULL DEFAULT '[]'::jsonb,
  ptr_forward_confirmed boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
ALTER TABLE inbound_message ADD COLUMN IF NOT EXISTS spf_result text NOT NULL DEFAULT '';
ALTER TABLE inbound_message ADD COLUMN IF NOT EXISTS dmarc_result text NOT NULL DEFAULT '';
ALTER TABLE inbound_message ADD COLUMN IF NOT EXISTS dkim_verified_domains jsonb NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE inbound_message ADD COLUMN IF NOT EXISTS ptr_forward_confirmed boolean NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS inbound_message_recipient_idx ON inbound_message (recipient);
CREATE INDEX IF NOT EXISTS inbound_message_message_id_idx ON inbound_message (message_id);
CREATE INDEX IF NOT EXISTS inbound_message_received_at_idx ON inbound_message (received_at DESC);
CREATE INDEX IF NOT EXISTS inbound_message_provider_idx ON inbound_message (provider);
CREATE TABLE IF NOT EXISTS inbound_attachment (
  id uuid PRIMARY KEY,
  message_id uuid NOT NULL REFERENCES inbound_message (id) ON DELETE CASCADE,
  filename text NOT NULL DEFAULT '',
  content_type text NOT NULL DEFAULT '',
  disposition text NOT NULL DEFAULT '',
  content_id text NOT NULL DEFAULT '',
  size_bytes bigint NOT NULL DEFAULT 0,
  sha256 text NOT NULL DEFAULT '',
  object_key text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS inbound_attachment_message_idx ON inbound_attachment (message_id);
`

// SaveMessage stores one parsed message: raw object first (shared by
// every recipient row), then attachment objects, then one DB row per
// recipient in a single transaction. Any failure aborts the whole
// save so the SMTP layer can answer 451 and the sender retries.
func (s *Store) SaveMessage(ctx context.Context, msg *ParsedMessage) (err error) {
	now := msg.ReceivedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	datePrefix := fmt.Sprintf("inbound/%04d/%02d/%02d", now.Year(), int(now.Month()), now.Day())
	rawKey := fmt.Sprintf("%s/%s.eml", datePrefix, newUUID())

	// Orphan cleanup: objects uploaded before a later failure (DB
	// insert, a subsequent attachment PUT, ...) are removed again so
	// failed saves never leak storage.
	var uploaded []string
	rawStorage := "oci"
	defer func() {
		if err != nil {
			for _, key := range uploaded {
				// Fresh context per delete: the save ctx may already
				// have timed out, which would make cleanup a no-op.
				dctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				derr := s.deleteObject(dctx, key, rawStorage)
				cancel()
				if derr != nil {
					log.Printf("[mailserver] orphan cleanup failed for %s: %v", key, derr)
				}
			}
		}
	}()

	if s.oci != nil {
		if err := s.oci.put(ctx, rawKey, msg.Raw, "message/rfc822"); err != nil {
			return fmt.Errorf("store raw email: %w", err)
		}
	} else {
		rawStorage = "file"
		if err := s.spoolPut(rawKey, msg.Raw); err != nil {
			return fmt.Errorf("spool raw email: %w", err)
		}
	}
	uploaded = append(uploaded, rawKey)

	type attStored struct {
		att Attachment
		key string
	}
	storedAtts := make([]attStored, 0, len(msg.Attachments))
	for _, att := range msg.Attachments {
		key := fmt.Sprintf("%s/%s-%s", datePrefix, newUUID(), sanitizeFilename(att.Filename))
		ct := att.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		if s.oci != nil {
			if err := s.oci.put(ctx, key, att.Data, ct); err != nil {
				return fmt.Errorf("store attachment %q: %w", att.Filename, err)
			}
		} else if err := s.spoolPut(key, att.Data); err != nil {
			return fmt.Errorf("spool attachment %q: %w", att.Filename, err)
		}
		storedAtts = append(storedAtts, attStored{att: att, key: key})
		uploaded = append(uploaded, key)
	}

	headersJSON, err := json.Marshal(msg.Headers)
	if err != nil {
		return fmt.Errorf("marshal headers: %w", err)
	}
	dkimDomains := msg.DKIMVerifiedDomains
	if dkimDomains == nil {
		dkimDomains = []string{}
	}
	dkimJSON, err := json.Marshal(dkimDomains)
	if err != nil {
		return fmt.Errorf("marshal dkim domains: %w", err)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after Commit

	for _, recipient := range msg.Recipients {
		messageID := newUUID()
		localpart := recipient
		if at := strings.LastIndex(recipient, "@"); at >= 0 {
			localpart = recipient[:at]
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO inbound_message (
			  id, recipient, recipient_localpart, mail_from, sender_ip, sender_ip_ptr,
			  helo_domain, subject, from_name, from_email, to_header, cc_header,
			  message_id, date_header, received_at, headers, body_text, body_html,
			  provider, provider_rule, provider_signal, raw_object_key, raw_storage,
			  raw_size_bytes, attachment_count, spf_result, dmarc_result,
			  dkim_verified_domains, ptr_forward_confirmed)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29)`,
			messageID, recipient, localpart, msg.MailFrom, msg.SenderIP, msg.SenderIPPtr,
			msg.HeloDomain, msg.Subject, msg.FromName, msg.FromEmail, msg.ToHeader, msg.CcHeader,
			msg.MessageID, msg.DateHeader, now, headersJSON, msg.BodyText, msg.BodyHTML,
			msg.Provider, msg.ProviderRule, msg.ProviderSignal, rawKey, rawStorage,
			int64(len(msg.Raw)), len(storedAtts), msg.SPFResult, msg.DMARCResult,
			dkimJSON, msg.PTRConfirmed,
		); err != nil {
			return fmt.Errorf("insert message: %w", err)
		}
		for _, sa := range storedAtts {
			if _, err := tx.Exec(ctx, `
				INSERT INTO inbound_attachment (id, message_id, filename, content_type, disposition, content_id, size_bytes, sha256, object_key)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
				newUUID(), messageID, sa.att.Filename, sa.att.ContentType, sa.att.Disposition,
				sa.att.ContentID, int64(len(sa.att.Data)), sa.att.SHA256, sa.key,
			); err != nil {
				return fmt.Errorf("insert attachment: %w", err)
			}
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) spoolPut(key string, data []byte) error {
	path := filepath.Join(s.spoolDir, filepath.FromSlash(key))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// deleteObject removes one stored object (orphan cleanup / retention).
func (s *Store) deleteObject(ctx context.Context, key, storage string) error {
	if storage == "oci" && s.oci != nil {
		return s.oci.delete(ctx, key)
	}
	if err := os.Remove(filepath.Join(s.spoolDir, filepath.FromSlash(key))); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func sanitizeFilename(name string) string {
	name = filepath.Base(strings.TrimSpace(name))
	replacer := strings.NewReplacer("/", "_", "\\", "_", " ", "_")
	name = replacer.Replace(name)
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return "attachment"
	}
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is effectively impossible; fall back to time+pid mix.
		sum := sha256.Sum256([]byte(fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())))
		copy(b[:], sum[:16])
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// --- read side (list / get for the later results phase) ---

type MessageFilter struct {
	Recipient string
	Provider  string
	Since     time.Time
	Limit     int
}

type MessageRow struct {
	ID              string     `json:"id"`
	Recipient       string     `json:"recipient"`
	MailFrom        string     `json:"mailFrom"`
	SenderIP        string     `json:"senderIp"`
	SenderIPPtr     string     `json:"senderIpPtr"`
	HeloDomain      string     `json:"heloDomain"`
	Subject         string     `json:"subject"`
	FromName        string     `json:"fromName"`
	FromEmail       string     `json:"fromEmail"`
	MessageID       string     `json:"messageId"`
	DateHeader      *time.Time `json:"dateHeader"`
	ReceivedAt      time.Time  `json:"receivedAt"`
	Provider        string     `json:"provider"`
	ProviderRule    string     `json:"providerRule"`
	ProviderSignal  string     `json:"providerSignal"`
	RawObjectKey    string     `json:"rawObjectKey"`
	RawStorage      string     `json:"rawStorage"`
	RawSizeBytes    int64      `json:"rawSizeBytes"`
	AttachmentCount int        `json:"attachmentCount"`
	SPFResult       string     `json:"spfResult"`
	DMARCResult     string     `json:"dmarcResult"`
	DKIMVerified    []string   `json:"dkimVerifiedDomains"`
	PTRConfirmed    bool       `json:"ptrForwardConfirmed"`
	CreatedAt       time.Time  `json:"createdAt"`
}

type AttachmentRow struct {
	ID          string `json:"id"`
	Filename    string `json:"filename"`
	ContentType string `json:"contentType"`
	Disposition string `json:"disposition"`
	ContentID   string `json:"contentId"`
	SizeBytes   int64  `json:"sizeBytes"`
	SHA256      string `json:"sha256"`
	ObjectKey   string `json:"objectKey"`
}

type MessageDetail struct {
	MessageRow
	BodyText    string          `json:"bodyText"`
	BodyHTML    string          `json:"bodyHtml"`
	Attachments []AttachmentRow `json:"attachments"`
}

const messageColumns = `"id", "recipient", "mail_from", "sender_ip", "sender_ip_ptr", "helo_domain",
	"subject", "from_name", "from_email", "message_id", "date_header", "received_at",
	"provider", "provider_rule", "provider_signal", "raw_object_key", "raw_storage",
	"raw_size_bytes", "attachment_count", "spf_result", "dmarc_result",
	"dkim_verified_domains", "ptr_forward_confirmed", "created_at"`

func scanMessageRow(row pgx.Row) (*MessageRow, error) {
	var m MessageRow
	var dateHeader *time.Time
	var dkimJSON []byte
	err := row.Scan(
		&m.ID, &m.Recipient, &m.MailFrom, &m.SenderIP, &m.SenderIPPtr, &m.HeloDomain,
		&m.Subject, &m.FromName, &m.FromEmail, &m.MessageID, &dateHeader, &m.ReceivedAt,
		&m.Provider, &m.ProviderRule, &m.ProviderSignal, &m.RawObjectKey, &m.RawStorage,
		&m.RawSizeBytes, &m.AttachmentCount, &m.SPFResult, &m.DMARCResult,
		&dkimJSON, &m.PTRConfirmed, &m.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	m.DateHeader = dateHeader
	m.DKIMVerified = []string{}
	if len(dkimJSON) > 0 {
		_ = json.Unmarshal(dkimJSON, &m.DKIMVerified)
	}
	return &m, nil
}

// scanMessageDetailRow scans messageColumns plus trailing body_text/body_html.
func scanMessageDetailRow(row pgx.Row) (*MessageDetail, error) {
	var detail MessageDetail
	var dateHeader *time.Time
	var dkimJSON []byte
	err := row.Scan(
		&detail.ID, &detail.Recipient, &detail.MailFrom, &detail.SenderIP, &detail.SenderIPPtr, &detail.HeloDomain,
		&detail.Subject, &detail.FromName, &detail.FromEmail, &detail.MessageID, &dateHeader, &detail.ReceivedAt,
		&detail.Provider, &detail.ProviderRule, &detail.ProviderSignal, &detail.RawObjectKey, &detail.RawStorage,
		&detail.RawSizeBytes, &detail.AttachmentCount, &detail.SPFResult, &detail.DMARCResult,
		&dkimJSON, &detail.PTRConfirmed, &detail.CreatedAt,
		&detail.BodyText, &detail.BodyHTML,
	)
	if err != nil {
		return nil, err
	}
	detail.DateHeader = dateHeader
	detail.DKIMVerified = []string{}
	if len(dkimJSON) > 0 {
		_ = json.Unmarshal(dkimJSON, &detail.DKIMVerified)
	}
	return &detail, nil
}

// isUUIDFormat reports whether s looks like a canonical UUID — used
// to answer 404 (not 500) for malformed message IDs.
func isUUIDFormat(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

func (s *Store) ListMessages(ctx context.Context, f MessageFilter) ([]MessageRow, error) {
	query := fmt.Sprintf(`SELECT %s FROM inbound_message WHERE 1=1`, messageColumns)
	args := []any{}
	n := 1
	if f.Recipient != "" {
		query += fmt.Sprintf(` AND recipient = $%d`, n)
		args = append(args, f.Recipient)
		n++
	}
	if f.Provider != "" {
		query += fmt.Sprintf(` AND provider = $%d`, n)
		args = append(args, f.Provider)
		n++
	}
	if !f.Since.IsZero() {
		query += fmt.Sprintf(` AND received_at >= $%d`, n)
		args = append(args, f.Since)
		n++
	}
	query += fmt.Sprintf(` ORDER BY received_at DESC LIMIT $%d`, n)
	args = append(args, f.Limit)

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MessageRow{}
	for rows.Next() {
		m, err := scanMessageRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

func (s *Store) GetMessage(ctx context.Context, id string) (*MessageDetail, error) {
	if !isUUIDFormat(id) {
		return nil, nil // malformed ID is a 404, not a database error
	}
	// Detail additionally carries the bodies (list endpoint stays
	// metadata-only). body_html was sanitized at ingest time.
	row := s.pool.QueryRow(ctx, fmt.Sprintf(`SELECT %s, "body_text", "body_html" FROM inbound_message WHERE id = $1`, messageColumns), id)
	detail, err := scanMessageDetailRow(row)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	detail.Attachments = []AttachmentRow{}
	rows, err := s.pool.Query(ctx,
		`SELECT "id", "filename", "content_type", "disposition", "content_id", "size_bytes", "sha256", "object_key"
		 FROM inbound_attachment WHERE message_id = $1 ORDER BY created_at ASC`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a AttachmentRow
		if err := rows.Scan(&a.ID, &a.Filename, &a.ContentType, &a.Disposition, &a.ContentID, &a.SizeBytes, &a.SHA256, &a.ObjectKey); err != nil {
			return nil, err
		}
		detail.Attachments = append(detail.Attachments, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return detail, nil
}

// DeleteExpired removes messages (and their objects) older than
// days, looping batches of 500 until caught up (bounded per call).
// Object keys are deduplicated first — multi-recipient mail shares
// one raw object across rows, so deleting per row would double-delete.
// Object deletion is best-effort: rows are removed even if an object
// delete fails (logged). Returns messages deleted.
func (s *Store) DeleteExpired(ctx context.Context, days int) (int, error) {
	if days <= 0 {
		return 0, nil
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days)
	total := 0
	for batch := 0; batch < 100; batch++ {
		rows, err := s.pool.Query(ctx,
			`SELECT "id", "raw_object_key", "raw_storage" FROM inbound_message
			 WHERE received_at < $1 ORDER BY received_at ASC LIMIT 500`, cutoff)
		if err != nil {
			return total, err
		}
		type victim struct{ id, rawKey, storage string }
		var victims []victim
		ids := []string{}
		for rows.Next() {
			var v victim
			if err := rows.Scan(&v.id, &v.rawKey, &v.storage); err != nil {
				rows.Close()
				return total, err
			}
			victims = append(victims, v)
			ids = append(ids, v.id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return total, err
		}
		if len(victims) == 0 {
			break
		}

		seen := map[string]string{} // object key -> storage
		addObj := func(key, storage string) {
			if key == "" {
				return
			}
			if _, ok := seen[key]; !ok {
				seen[key] = storage
			}
		}
		for _, v := range victims {
			addObj(v.rawKey, v.storage)
		}
		attRows, err := s.pool.Query(ctx,
			`SELECT a.object_key, m.raw_storage FROM inbound_attachment a
			 JOIN inbound_message m ON m.id = a.message_id WHERE a.message_id = ANY($1)`, ids)
		if err != nil {
			return total, err
		}
		var attErr error
		for attRows.Next() {
			var key, storage string
			if err := attRows.Scan(&key, &storage); err != nil {
				attErr = err
				break
			}
			addObj(key, storage)
		}
		attRows.Close()
		if attErr != nil {
			return total, attErr
		}
		if err := attRows.Err(); err != nil {
			return total, err
		}

		for key, storage := range seen {
			if err := s.deleteObject(ctx, key, storage); err != nil {
				log.Printf("[mailserver] retention delete failed for %s: %v", key, err)
			}
		}
		tag, err := s.pool.Exec(ctx, `DELETE FROM inbound_message WHERE id = ANY($1)`, ids)
		if err != nil {
			return total, err
		}
		total += int(tag.RowsAffected())
		if len(victims) < 500 {
			break
		}
	}
	return total, nil
}

// --- OCI client: hand-signed REST (Signature v1), mirroring the Node
// backend's object-storage.js so no SDK dependency is needed. ---

type ociClient struct {
	region      string
	namespace   string
	bucket      string
	userOCID    string
	tenancy     string
	fingerprint string
	signer      crypto.Signer
	http        *http.Client
}

func newOCIClient(cfg *Config) (*ociClient, error) {
	signer, err := parsePrivateKey(cfg.OCIPrivateKeyPEM)
	if err != nil {
		return nil, err
	}
	return &ociClient{
		region:      cfg.OCIRegion,
		namespace:   cfg.OCINamespace,
		bucket:      cfg.OCIBucket,
		userOCID:    cfg.OCIUserOCID,
		tenancy:     cfg.OCITenancy,
		fingerprint: cfg.OCIFingerprint,
		signer:      signer,
		http:        &http.Client{Timeout: 60 * time.Second},
	}, nil
}

func parsePrivateKey(pemText string) (crypto.Signer, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in OCI private key")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if signer, ok := key.(crypto.Signer); ok {
			return signer, nil
		}
		return nil, fmt.Errorf("OCI private key is not an RSA/EC signer")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, fmt.Errorf("unrecognized OCI private key format")
}

func (o *ociClient) put(ctx context.Context, objectName string, data []byte, contentType string) error {
	// NOTE: no ".oci." infix — objectstorage.<region>.oci.oraclecloud.com
	// resolves to a host whose certificate does not cover that name
	// (same gotcha as the Node writer).
	host := fmt.Sprintf("objectstorage.%s.oraclecloud.com", o.region)
	path := fmt.Sprintf("/n/%s/b/%s/o/%s",
		url.PathEscape(o.namespace), url.PathEscape(o.bucket), url.PathEscape(objectName))
	date := time.Now().UTC().Format(http.TimeFormat)
	contentSHA := sha256.Sum256(data)
	contentSHA64 := base64.StdEncoding.EncodeToString(contentSHA[:])

	signingString := strings.Join([]string{
		fmt.Sprintf("(request-target): put %s", path),
		"date: " + date,
		"host: " + host,
		"x-content-sha256: " + contentSHA64,
		"content-type: " + contentType,
		fmt.Sprintf("content-length: %d", len(data)),
	}, "\n")
	signingDigest := sha256.Sum256([]byte(signingString))
	sig, err := o.signer.Sign(rand.Reader, signingDigest[:], crypto.SHA256)
	if err != nil {
		return fmt.Errorf("sign oci request: %w", err)
	}
	authorization := fmt.Sprintf(
		`Signature version="1",keyId="%s/%s/%s",algorithm="rsa-sha256",headers="(request-target) date host x-content-sha256 content-type content-length",signature="%s"`,
		o.tenancy, o.userOCID, o.fingerprint, base64.StdEncoding.EncodeToString(sig),
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "https://"+host+path, strings.NewReader(string(data)))
	if err != nil {
		return err
	}
	req.Header.Set("date", date)
	req.Header.Set("content-type", contentType)
	req.Header.Set("content-length", fmt.Sprint(len(data)))
	req.Header.Set("x-content-sha256", contentSHA64)
	req.Header.Set("authorization", authorization)

	res, err := o.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return fmt.Errorf("oci put failed (%d): %s", res.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// delete removes one object (best-effort orphan cleanup + retention).
func (o *ociClient) delete(ctx context.Context, objectName string) error {
	host := fmt.Sprintf("objectstorage.%s.oraclecloud.com", o.region)
	path := fmt.Sprintf("/n/%s/b/%s/o/%s",
		url.PathEscape(o.namespace), url.PathEscape(o.bucket), url.PathEscape(objectName))
	date := time.Now().UTC().Format(http.TimeFormat)
	signingString := strings.Join([]string{
		fmt.Sprintf("(request-target): delete %s", path),
		"date: " + date,
		"host: " + host,
	}, "\n")
	digest := sha256.Sum256([]byte(signingString))
	sig, err := o.signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return fmt.Errorf("sign oci delete: %w", err)
	}
	authorization := fmt.Sprintf(
		`Signature version="1",keyId="%s/%s/%s",algorithm="rsa-sha256",headers="(request-target) date host",signature="%s"`,
		o.tenancy, o.userOCID, o.fingerprint, base64.StdEncoding.EncodeToString(sig),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, "https://"+host+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("date", date)
	req.Header.Set("authorization", authorization)
	res, err := o.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 512))
	if res.StatusCode == http.StatusNotFound {
		return nil
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("oci delete failed (%d)", res.StatusCode)
	}
	return nil
}
