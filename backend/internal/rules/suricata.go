package rules

import (
	"fmt"
	"strings"

	"voti-engine/internal/models"
)

const ruleRef = "reference:url,voti.local"

// suricataRule renders a Suricata 7 signature suited to the IOC type.
func suricataRule(in Input) string {
	sid := signatureID(in.Type, in.Value)
	label := msgSafe(threatLabel(in))
	switch in.Type {
	case models.TypeIPv4, models.TypeIPv6:
		return fmt.Sprintf(`alert ip any any -> %s any (msg:"VOTI IOC Detected - %s"; %s; classtype:trojan-activity; sid:%d; rev:1;)`,
			in.Value, label, ruleRef, sid)

	case models.TypeDomain:
		return fmt.Sprintf(`alert dns any any -> any any (msg:"VOTI IOC DNS Lookup - %s - %s"; dns.query; content:"%s"; nocase; endswith; %s; classtype:trojan-activity; sid:%d; rev:1;)`,
			msgSafe(in.Defanged), label, contentSafe(in.Value), ruleRef, sid)

	case models.TypeURL:
		host, path := splitURL(in.Value)
		uri := ""
		if path != "" && path != "/" {
			uri = fmt.Sprintf(` http.uri; content:"%s"; startswith;`, contentSafe(path))
		}
		return fmt.Sprintf(`alert http any any -> any any (msg:"VOTI Malicious URL Request - %s"; flow:established,to_server; http.host; content:"%s"; nocase; endswith;%s %s; classtype:trojan-activity; sid:%d; rev:1;)`,
			label, contentSafe(host), uri, ruleRef, sid)

	case models.TypeSHA256, models.TypeMD5:
		kw, list := "filesha256", "voti-sha256.list"
		if in.Type == models.TypeMD5 {
			kw, list = "filemd5", "voti-md5.list"
		}
		return fmt.Sprintf("# Append %s to %s in your Suricata rules directory, then:\n"+
			`alert http any any -> any any (msg:"VOTI Malicious File Transfer - %s"; flow:established,to_client; %s:%s; %s; classtype:trojan-activity; sid:%d; rev:1;)`,
			in.Value, list, label, kw, list, ruleRef, sid)

	case models.TypeCVE:
		return fmt.Sprintf("# %s is a vulnerability, not a network indicator: no IOC signature generated.\n"+
			"# Enable vendor or ET Open rules that reference it, e.g.:\n"+
			"#   grep -l %q /var/lib/suricata/rules/*.rules", in.Value, in.Value)
	}
	return "# No Suricata signature available for this indicator type."
}

// splitURL returns the host (lower-cased, without port) and the path+query.
func splitURL(u string) (host, path string) {
	_, rest, ok := strings.Cut(u, "://")
	if !ok {
		rest = u
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	host = strings.ToLower(rest[:end])
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	if strings.HasPrefix(host, "[") {
		if i := strings.Index(host, "]"); i >= 0 {
			host = host[1:i]
		}
	} else if i := strings.LastIndex(host, ":"); i >= 0 {
		host = host[:i]
	}
	path = rest[end:]
	if i := strings.Index(path, "#"); i >= 0 {
		path = path[:i]
	}
	return host, path
}

// msgSafe strips characters that would terminate a Suricata msg option.
func msgSafe(s string) string {
	return strings.NewReplacer(`"`, "", ";", "", `\`, "", "\n", " ", "\r", " ").Replace(s)
}

// contentSafe escapes bytes that are special inside a Suricata content
// string using |hex| notation.
func contentSafe(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"' || c == ';' || c == '\\' || c == '|' || c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&b, "|%02X|", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
