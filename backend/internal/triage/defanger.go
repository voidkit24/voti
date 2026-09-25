package triage

import (
	"strings"

	"voti-engine/internal/models"
)

// Defang renders an IOC safe to paste into tickets and chat: dots become
// [.], IPv6 colons become [:], and URL schemes become hxxp(s). Hashes and
// CVE IDs are returned unchanged.
func Defang(typ models.IndicatorType, value string) string {
	switch typ {
	case models.TypeIPv4, models.TypeDomain:
		return strings.ReplaceAll(value, ".", "[.]")
	case models.TypeIPv6:
		return strings.ReplaceAll(value, ":", "[:]")
	case models.TypeURL:
		return defangURL(value)
	case models.TypeSHA256, models.TypeMD5, models.TypeCVE:
		return value
	}
	// Unknown input: defang anything that looks network-routable.
	if strings.Contains(value, "://") {
		return defangURL(value)
	}
	return strings.ReplaceAll(value, ".", "[.]")
}

// DefangAny detects the type of raw (accepting already-defanged input) and
// defangs it; undetectable input gets a best-effort generic defang.
func DefangAny(raw string) string {
	typ, v, err := Detect(raw)
	if err != nil {
		return Defang("", strings.TrimSpace(raw))
	}
	return Defang(typ, v)
}

// defangURL rewrites the scheme and defangs the dots of the host only, so
// paths stay readable: https://evil.com/a.exe -> hxxps://evil[.]com/a.exe.
func defangURL(u string) string {
	scheme, rest, ok := strings.Cut(u, "://")
	if !ok {
		return strings.ReplaceAll(u, ".", "[.]")
	}
	switch strings.ToLower(scheme) {
	case "http":
		scheme = "hxxp"
	case "https":
		scheme = "hxxps"
	case "ftp":
		scheme = "fxp"
	}
	hostEnd := strings.IndexAny(rest, "/?#")
	if hostEnd < 0 {
		hostEnd = len(rest)
	}
	host := strings.ReplaceAll(rest[:hostEnd], ".", "[.]")
	return scheme + "://" + host + rest[hostEnd:]
}
