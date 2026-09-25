// Package triage turns a raw IOC into a scored, enriched verdict.
package triage

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"

	"voti-engine/internal/models"
)

// ErrInvalidIOC is returned for input that matches no supported IOC type.
var ErrInvalidIOC = errors.New("invalid IOC format supplied")

var (
	ipv4Pattern   = regexp.MustCompile(`^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$`)
	sha256Pattern = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
	md5Pattern    = regexp.MustCompile(`^[a-fA-F0-9]{32}$`)
	cvePattern    = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,7}$`)
	urlPattern    = regexp.MustCompile(`(?i)^https?://`)
	// domainPattern accepts FQDNs of 63-char labels with an alphabetic (or
	// punycode) TLD.
	domainPattern = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
)

// refangReplacer undoes common defanging so analysts can paste IOCs straight
// from reports: hxxp://evil[.]com -> http://evil.com.
var refangReplacer = strings.NewReplacer(
	"[.]", ".", "(.)", ".", "{.}", ".", "[dot]", ".", "(dot)", ".",
	"[:]", ":", "[://]", "://",
	"hxxps://", "https://", "hxxp://", "http://",
	"hXXps://", "https://", "hXXp://", "http://",
	"HXXPS://", "https://", "HXXP://", "http://",
)

// Refang reverses common defanging notations.
func Refang(s string) string { return refangReplacer.Replace(strings.TrimSpace(s)) }

// Detect refangs raw input, identifies its IOC type and returns the
// canonical value used for lookups (lower-case hashes/domains, upper-case
// CVE IDs, compressed IPv6).
func Detect(raw string) (models.IndicatorType, string, error) {
	v := Refang(raw)
	if v == "" || len(v) > 2048 {
		return "", "", ErrInvalidIOC
	}
	switch {
	case ipv4Pattern.MatchString(v):
		return models.TypeIPv4, v, nil
	case sha256Pattern.MatchString(v):
		return models.TypeSHA256, strings.ToLower(v), nil
	case md5Pattern.MatchString(v):
		return models.TypeMD5, strings.ToLower(v), nil
	case cvePattern.MatchString(v):
		return models.TypeCVE, strings.ToUpper(v), nil
	case urlPattern.MatchString(v):
		if strings.ContainsAny(v, " \t\r\n") || len(v) <= len("http://") {
			return "", "", ErrInvalidIOC
		}
		return models.TypeURL, v, nil
	}
	if addr, err := netip.ParseAddr(strings.Trim(v, "[]")); err == nil && addr.Is6() && !addr.Is4In6() {
		return models.TypeIPv6, addr.String(), nil
	}
	if d := strings.TrimSuffix(strings.ToLower(v), "."); len(d) <= 253 && domainPattern.MatchString(d) {
		return models.TypeDomain, d, nil
	}
	return "", "", ErrInvalidIOC
}

// URLHost returns the lower-cased host (without port or brackets) of an
// http(s) URL, or "".
func URLHost(u string) string {
	rest := u
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	if strings.HasPrefix(rest, "[") {
		if i := strings.Index(rest, "]"); i >= 0 {
			return strings.ToLower(rest[1:i])
		}
	}
	if i := strings.LastIndex(rest, ":"); i >= 0 && !strings.Contains(rest[:i], ":") {
		rest = rest[:i]
	}
	return strings.ToLower(rest)
}
