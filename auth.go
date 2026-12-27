package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DNS lookup seams (overridden in tests).
var (
	dnsLookupTXT = func(ctx context.Context, name string) ([]string, error) {
		return net.DefaultResolver.LookupTXT(ctx, name)
	}
	dnsLookupIP = func(ctx context.Context, network, host string) ([]net.IP, error) {
		return net.DefaultResolver.LookupIP(ctx, network, host)
	}
	dnsLookupMX = func(ctx context.Context, name string) ([]*net.MX, error) {
		return net.DefaultResolver.LookupMX(ctx, name)
	}
)

// EvaluateAuth runs DKIM verification, SPF, and DMARC alignment for a
// parsed message and stamps the results onto it. Called before
// Classify so the provider "dkim" signal only trusts signatures that
// actually verify (an unverified DKIM header is just decoration a
// sender can forge, e.g. a junk d=amazonses.com).
func EvaluateAuth(msg *ParsedMessage) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	msg.DKIMVerifiedDomains = verifyDKIMDomains(ctx, msg.Raw)

	spfDomain := domainOfAddress(msg.MailFrom)
	if spfDomain == "" {
		spfDomain = msg.HeloDomain
	}
	msg.SPFDomain = spfDomain
	if spfDomain != "" && msg.SenderIP != "" {
		msg.SPFResult = evaluateSPF(ctx, msg.SenderIP, spfDomain)
	} else {
		msg.SPFResult = "none"
	}

	msg.DMARCResult, _ = evaluateDMARC(ctx, domainOfAddress(msg.FromEmail), msg.SPFResult, spfDomain, msg.DKIMVerifiedDomains)
}

func domainOfAddress(addr string) string {
	addr = strings.TrimSpace(addr)
	if at := strings.LastIndex(addr, "@"); at >= 0 {
		return strings.TrimSuffix(strings.ToLower(addr[at+1:]), ".")
	}
	return ""
}

// --- DKIM verification (rsa-sha256, simple/relaxed canonicalization) ---

type rawField struct {
	Name  string   // original case, before ':'
	Lines []string // raw lines without CRLF; first is "Name: value..."
}

func splitRawMessage(raw []byte) ([]rawField, []byte) {
	// Locate the header/body boundary: first blank line.
	text := string(raw)
	bodyStart := len(text)
	for i, sep := range []string{"\r\n\r\n", "\n\n", "\r\n\n", "\n\r\n"} {
		if idx := strings.Index(text, sep); idx >= 0 {
			if idx+len(sep) < bodyStart || bodyStart == len(text) {
				bodyStart = idx + len(sep)
			}
			_ = i
		}
	}
	head := text[:bodyStart]
	body := []byte{}
	if bodyStart < len(text) {
		body = []byte(text[bodyStart:])
	}

	var fields []rawField
	for _, line := range strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) && len(fields) > 0 {
			fields[len(fields)-1].Lines = append(fields[len(fields)-1].Lines, line)
			continue
		}
		name, _, _ := strings.Cut(line, ":")
		fields = append(fields, rawField{Name: strings.TrimSpace(name), Lines: []string{line}})
	}
	return fields, body
}

func (f rawField) unfoldedValue() string {
	if len(f.Lines) == 0 {
		return ""
	}
	_, value, _ := strings.Cut(f.Lines[0], ":")
	parts := []string{value}
	parts = append(parts, f.Lines[1:]...)
	return strings.Join(parts, " ")
}

func canonicalizeBody(body []byte, relaxed bool) []byte {
	text := strings.ReplaceAll(string(body), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	// A trailing newline produces a final "" element that is not a
	// real empty line; drop exactly that artifact first.
	if len(lines) > 0 && lines[len(lines)-1] == "" && strings.HasSuffix(text, "\n") {
		lines = lines[:len(lines)-1]
	}
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], "\r")
		if relaxed {
			lines[i] = compressWSPBody(lines[i])
		}
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return []byte{}
	}
	return []byte(strings.Join(lines, "\r\n") + "\r\n")
}

func compressWSP(s string) string {
	var b strings.Builder
	inWSP := false
	for _, r := range s {
		if r == ' ' || r == '\t' {
			if !inWSP {
				b.WriteByte(' ')
			}
			inWSP = true
			continue
		}
		inWSP = false
		b.WriteRune(r)
	}
	return strings.Trim(b.String(), " ")
}

// compressWSPBody is relaxed body canonicalization per line: WSP
// runs (including leading indentation) reduce to a single space;
// trailing WSP is removed. Leading WSP is NOT stripped entirely.
func compressWSPBody(s string) string {
	var b strings.Builder
	inWSP := false
	for _, r := range s {
		if r == ' ' || r == '\t' {
			if !inWSP {
				b.WriteByte(' ')
			}
			inWSP = true
			continue
		}
		inWSP = false
		b.WriteRune(r)
	}
	return strings.TrimRight(b.String(), " ")
}

func canonicalizeHeader(f rawField, relaxed bool) string {
	if !relaxed {
		return strings.Join(f.Lines, "\r\n")
	}
	name := strings.ToLower(strings.TrimSpace(f.Name))
	value := compressWSP(f.unfoldedValue())
	return name + ":" + value
}

func parseDKIMTags(value string) map[string]string {
	tags := map[string]string{}
	for _, part := range strings.Split(value, ";") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		tags[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return tags
}

var dkimBTagRe = regexp.MustCompile(`(?i)(b\s*=)[^;]*`)

func verifyDKIMDomains(ctx context.Context, raw []byte) []string {
	fields, body := splitRawMessage(raw)

	// More than one From header makes the signed identity ambiguous
	// (a signature can cover one instance while a reader shows
	// another) — trust no signature on such a message.
	fromCount := 0
	for _, f := range fields {
		if strings.EqualFold(f.Name, "From") {
			fromCount++
		}
	}
	if fromCount != 1 {
		return nil
	}

	const maxSignatures = 5 // bound work: each sig re-hashes the body + DNS
	var verified []string
	processed := 0
	for _, sig := range fields {
		if !strings.EqualFold(sig.Name, "DKIM-Signature") {
			continue
		}
		processed++
		if processed > maxSignatures {
			break
		}
		tags := parseDKIMTags(sig.unfoldedValue())
		if strings.ToLower(tags["a"]) != "rsa-sha256" {
			continue
		}
		domain := strings.ToLower(strings.TrimSpace(tags["d"]))
		selector := strings.TrimSpace(tags["s"])
		hList := tags["h"]
		bhB64 := strings.Join(strings.Fields(tags["bh"]), "")
		bB64 := strings.Join(strings.Fields(tags["b"]), "")
		if domain == "" || selector == "" || hList == "" || bhB64 == "" || bB64 == "" {
			continue
		}
		// The signature must cover From — otherwise it proves nothing
		// about who the message claims to be from (DMARC alignment
		// would be meaningless).
		signsFrom := false
		for _, name := range strings.Split(hList, ":") {
			if strings.EqualFold(strings.TrimSpace(name), "from") {
				signsFrom = true
				break
			}
		}
		if !signsFrom {
			continue
		}
		headerCanon, bodyCanon := "simple", "simple"
		if c := strings.ToLower(strings.TrimSpace(tags["c"])); c != "" {
			parts := strings.Split(c, "/")
			headerCanon = strings.TrimSpace(parts[0])
			if len(parts) > 1 {
				bodyCanon = strings.TrimSpace(parts[1])
			}
		}
		relaxedHeader := headerCanon == "relaxed"
		relaxedBody := bodyCanon == "relaxed"

		// Body hash.
		bhExpected, err := base64.StdEncoding.DecodeString(bhB64)
		if err != nil {
			continue
		}
		bodyHash := sha256.Sum256(canonicalizeBody(body, relaxedBody))
		if !bytes.Equal(bodyHash[:], bhExpected) {
			continue
		}

		// Header hash: signed headers in listed order (last unused
		// instance each), then the DKIM-Signature field with b= emptied.
		var canon strings.Builder
		used := make([]bool, len(fields))
		okAll := true
		for _, name := range strings.Split(hList, ":") {
			name = strings.TrimSpace(name)
			idx := -1
			for i := len(fields) - 1; i >= 0; i-- {
				if !used[i] && strings.EqualFold(fields[i].Name, name) {
					idx = i
					break
				}
			}
			if idx < 0 {
				okAll = false
				break
			}
			used[idx] = true
			canon.WriteString(canonicalizeHeader(fields[idx], relaxedHeader))
			canon.WriteString("\r\n")
		}
		if !okAll {
			continue
		}
		// Empty the b= value across the whole (possibly folded)
		// field: join first, strip across line breaks, then re-split.
		emptied := dkimBTagRe.ReplaceAllString(strings.Join(sig.Lines, "\r\n"), "${1}")
		sigField := rawField{Name: sig.Name, Lines: strings.Split(emptied, "\r\n")}
		canon.WriteString(canonicalizeHeader(sigField, relaxedHeader))

		// Public key from DNS.
		recName := fmt.Sprintf("%s._domainkey.%s", selector, domain)
		txts, err := dnsLookupTXT(ctx, recName)
		if err != nil || len(txts) == 0 {
			continue
		}
		var keyRecord string
		for _, txt := range txts {
			if strings.Contains(strings.ToLower(txt), "v=dkim1") || strings.Contains(strings.ToLower(txt), "p=") {
				keyRecord = strings.Join(strings.Fields(txt), "")
				break
			}
		}
		if keyRecord == "" {
			continue
		}
		keyTags := parseDKIMTags(keyRecord)
		pubB64 := strings.Join(strings.Fields(keyTags["p"]), "")
		if pubB64 == "" {
			continue // revoked key (empty p=)
		}
		pubDER, err := base64.StdEncoding.DecodeString(pubB64)
		if err != nil {
			continue
		}
		pubAny, err := x509.ParsePKIXPublicKey(pubDER)
		if err != nil {
			continue
		}
		pub, ok := pubAny.(*rsa.PublicKey)
		if !ok {
			continue
		}
		sigBytes, err := base64.StdEncoding.DecodeString(bB64)
		if err != nil {
			continue
		}
		headerHash := sha256.Sum256([]byte(canon.String()))
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, headerHash[:], sigBytes) != nil {
			continue
		}
		duplicate := false
		for _, v := range verified {
			if v == domain {
				duplicate = true
			}
		}
		if !duplicate {
			verified = append(verified, domain)
		}
	}
	return verified
}

// --- SPF evaluation (common mechanisms) ---

func evaluateSPF(ctx context.Context, ipStr, domain string) string {
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return "temperror"
	}
	lookups := 0
	result, _ := evalSPF(ctx, ip, domain, 0, &lookups)
	return result
}

func evalSPF(ctx context.Context, ip netip.Addr, domain string, depth int, lookups *int) (string, string) {
	if depth > 10 {
		return "permerror", domain
	}
	txts, err := dnsLookupTXT(ctx, domain)
	if err != nil {
		if isDNSNotFound(err) {
			return "none", domain
		}
		return "temperror", domain
	}
	var record string
	count := 0
	for _, txt := range txts {
		t := strings.TrimSpace(txt)
		if t == "v=spf1" || strings.HasPrefix(strings.ToLower(t), "v=spf1 ") || strings.HasPrefix(strings.ToLower(t), "v=spf1;") {
			record = t
			count++
		}
	}
	if count == 0 {
		return "none", domain
	}
	if count > 1 {
		return "permerror", domain
	}

	terms := strings.Fields(record)[1:]
	redirect := ""
	for _, term := range terms {
		if strings.Contains(term, "=") {
			k, v, _ := strings.Cut(term, "=")
			if strings.EqualFold(k, "redirect") {
				redirect = v
			}
			continue
		}
		qualifier := byte('+')
		rest := term
		if c := rest[0]; c == '+' || c == '-' || c == '~' || c == '?' {
			qualifier = c
			rest = rest[1:]
		}
		matched, mechErr := spfMechMatches(ctx, ip, domain, rest, depth, lookups)
		if mechErr == spfErrPerm {
			return "permerror", domain
		}
		if mechErr == spfErrTemp {
			return "temperror", domain
		}
		if matched {
			return spfQualifierResult(qualifier), domain
		}
	}
	if redirect != "" {
		*lookups++
		if *lookups > 10 {
			return "permerror", domain
		}
		return evalSPF(ctx, ip, redirect, depth+1, lookups)
	}
	return "neutral", domain
}

func spfQualifierResult(q byte) string {
	switch q {
	case '-':
		return "fail"
	case '~':
		return "softfail"
	case '?':
		return "neutral"
	default:
		return "pass"
	}
}

// SPF mechanism error kinds.
const (
	spfOK = iota
	spfErrPerm
	spfErrTemp
)

func isDNSNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// spfMechMatches evaluates one mechanism body (qualifier stripped).
// Returns (matched, errKind): 0=none, 1=permerror, 2=temperror.
func spfMechMatches(ctx context.Context, ip netip.Addr, domain, mech string, depth int, lookups *int) (bool, int) {
	name, arg := mech, ""
	if idx := strings.IndexAny(mech, ":/"); idx >= 0 {
		name, arg = mech[:idx], mech[idx:]
	}
	switch strings.ToLower(name) {
	case "all":
		return true, spfOK
	case "ip4":
		cidr := strings.TrimPrefix(arg, ":")
		if cidr == "" {
			return false, spfErrPerm
		}
		if !strings.Contains(cidr, "/") {
			cidr += "/32"
		}
		pfx, err := netip.ParsePrefix(cidr)
		if err != nil {
			return false, spfErrPerm
		}
		return ip.Is4() && pfx.Masked().Contains(ip), spfOK
	case "ip6":
		cidr := strings.TrimPrefix(arg, ":")
		if cidr == "" {
			return false, spfErrPerm
		}
		if !strings.Contains(cidr, "/") {
			cidr += "/128"
		}
		pfx, err := netip.ParsePrefix(cidr)
		if err != nil {
			return false, spfErrPerm
		}
		return ip.Is6() && pfx.Masked().Contains(ip), spfOK
	case "a":
		*lookups++
		if *lookups > 10 {
			return false, spfErrPerm
		}
		dom, plen := spfArgDomainPlen(arg, domain)
		addrs, err := dnsLookupIP(ctx, addrNetwork(ip), dom)
		if err != nil {
			if isDNSNotFound(err) {
				return false, spfOK
			}
			return false, spfErrTemp
		}
		return anyInPrefix(addrs, ip, plen), spfOK
	case "mx":
		*lookups++
		if *lookups > 10 {
			return false, spfErrPerm
		}
		dom, plen := spfArgDomainPlen(arg, domain)
		mxs, err := dnsLookupMX(ctx, dom)
		if err != nil {
			if isDNSNotFound(err) {
				return false, spfOK
			}
			return false, spfErrTemp
		}
		for _, mx := range mxs {
			*lookups++
			if *lookups > 10 {
				return false, spfErrPerm
			}
			addrs, err := dnsLookupIP(ctx, addrNetwork(ip), strings.TrimSuffix(mx.Host, "."))
			if err != nil {
				if !isDNSNotFound(err) {
					return false, spfErrTemp
				}
				continue
			}
			if anyInPrefix(addrs, ip, plen) {
				return true, spfOK
			}
		}
		return false, spfOK
	case "include":
		*lookups++
		if *lookups > 10 {
			return false, spfErrPerm
		}
		incDomain := strings.TrimPrefix(arg, ":")
		if incDomain == "" {
			return false, spfErrPerm
		}
		inner, _ := evalSPF(ctx, ip, incDomain, depth+1, lookups)
		switch inner {
		case "pass":
			return true, spfOK
		case "temperror":
			return false, spfErrTemp
		case "permerror", "none":
			return false, spfErrPerm
		default:
			return false, spfOK
		}
	case "exists":
		*lookups++
		if *lookups > 10 {
			return false, spfErrPerm
		}
		dom := strings.TrimPrefix(arg, ":")
		if dom == "" {
			return false, spfErrPerm
		}
		addrs, err := dnsLookupIP(ctx, addrNetwork(ip), dom)
		if err != nil {
			if isDNSNotFound(err) {
				return false, spfOK
			}
			return false, spfErrTemp
		}
		return len(addrs) > 0, spfOK
	case "ptr":
		// Deprecated mechanism: treated as no match.
		return false, spfOK
	default:
		return false, spfErrPerm
	}
}

func addrNetwork(ip netip.Addr) string {
	if ip.Is4() {
		return "ip4"
	}
	return "ip6"
}

// spfArgDomainPlen parses "[:domain][/plen]" or "[/plen]" mechanism args.
func spfArgDomainPlen(arg, currentDomain string) (string, int) {
	dom := currentDomain
	plen := -1
	rest := arg
	if strings.HasPrefix(rest, ":") {
		rest = rest[1:]
		if idx := strings.Index(rest, "/"); idx >= 0 {
			dom = rest[:idx]
			plen = atoiOr(rest[idx+1:], -1)
		} else if rest != "" {
			dom = rest
		}
	} else if strings.HasPrefix(rest, "/") {
		plen = atoiOr(rest[1:], -1)
	}
	return dom, plen
}

func atoiOr(s string, def int) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

func anyInPrefix(addrs []net.IP, ip netip.Addr, plenArg int) bool {
	bits := ip.BitLen()
	if plenArg >= 0 {
		bits = plenArg
	}
	for _, a := range addrs {
		addr, ok := netipxFromStd(a)
		if !ok {
			continue
		}
		if plenArg < 0 {
			if addr.Compare(ip) == 0 {
				return true
			}
			continue
		}
		target := netip.PrefixFrom(ip, bits).Masked()
		if netip.PrefixFrom(addr, bits).Masked() == target {
			return true
		}
	}
	return false
}

func netipxFromStd(ip net.IP) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// --- DMARC (record + relaxed alignment against SPF/DKIM) ---

func evaluateDMARC(ctx context.Context, fromDomain, spfResult, spfDomain string, dkimDomains []string) (result, policy string) {
	if fromDomain == "" {
		return "none", ""
	}

	// Discovery: exact From domain first; if that has no record and
	// the From is a subdomain of its organizational domain, query the
	// org domain and apply its sp= policy (falling back to p=).
	record, isSubdomainRecord, dnsErr := lookupDMARCRecord(ctx, fromDomain)
	if dnsErr {
		return "temperror", ""
	}
	if record == "" {
		return "none", ""
	}
	tags := parseDMARCTags(record)
	policy = tags["p"]
	if isSubdomainRecord {
		if sp := tags["sp"]; sp != "" {
			policy = sp
		}
	}
	if policy == "" {
		policy = "none"
	}

	adkimStrict := strings.EqualFold(tags["adkim"], "s")
	aspfStrict := strings.EqualFold(tags["aspf"], "s")

	if spfResult == "pass" && domainsAlignedMode(spfDomain, fromDomain, aspfStrict) {
		return "pass", policy
	}
	for _, d := range dkimDomains {
		if domainsAlignedMode(d, fromDomain, adkimStrict) {
			return "pass", policy
		}
	}
	return "fail", policy
}

// lookupDMARCRecord finds the DMARC record for a From domain.
// Returns (record, foundAtOrgDomainForSubdomain, dnsFailure).
func lookupDMARCRecord(ctx context.Context, fromDomain string) (string, bool, bool) {
	find := func(domain string) (string, bool, bool) {
		txts, err := dnsLookupTXT(ctx, "_dmarc."+domain)
		if err != nil {
			if isDNSNotFound(err) {
				return "", false, false
			}
			return "", false, true
		}
		for _, txt := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=dmarc1") {
				return txt, true, false
			}
		}
		return "", false, false
	}

	if rec, found, failed := find(fromDomain); found || failed {
		return rec, false, failed
	}
	org := organizationalDomain(fromDomain)
	if org != "" && org != fromDomain {
		if rec, found, failed := find(org); found || failed {
			return rec, found, failed
		}
	}
	return "", false, false
}

func parseDMARCTags(record string) map[string]string {
	tags := map[string]string{}
	for _, part := range strings.Split(record, ";") {
		k, v, ok := strings.Cut(part, "=")
		if ok {
			tags[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return tags
}

// multiLabelSuffixes are common public-suffix-style endings where the
// organizational domain is three labels, not two.
var multiLabelSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"com.au": true, "net.au": true, "org.au": true,
	"co.nz": true, "org.nz": true,
	"com.br": true, "com.cn": true, "com.tw": true, "com.hk": true,
	"co.jp": true, "co.kr": true, "co.in": true, "co.za": true,
}

// organizationalDomain reduces a domain to its registrable domain
// (last two labels, or three under a known multi-label suffix).
func organizationalDomain(domain string) string {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return ""
	}
	labels := strings.Split(domain, ".")
	if len(labels) <= 2 {
		return domain
	}
	last2 := strings.Join(labels[len(labels)-2:], ".")
	if multiLabelSuffixes[last2] {
		if len(labels) <= 3 {
			return domain
		}
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return last2
}

// domainsAlignedMode checks DMARC alignment: strict requires exact
// equality; relaxed requires the same organizational domain.
func domainsAlignedMode(a, b string, strict bool) bool {
	a, b = strings.ToLower(strings.TrimSpace(a)), strings.ToLower(strings.TrimSpace(b))
	if a == "" || b == "" {
		return false
	}
	if strict {
		return a == b
	}
	return organizationalDomain(a) == organizationalDomain(b)
}

func parseDMARCPolicy(record string) string {
	for _, part := range strings.Split(record, ";") {
		k, v, ok := strings.Cut(part, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "p") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
