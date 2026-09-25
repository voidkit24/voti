package rules

import (
	"fmt"

	"voti-engine/internal/models"
)

// iptablesCommands renders host firewall commands. Only IP literals can be
// dropped by iptables; hostnames get DNS-layer guidance instead.
func iptablesCommands(in Input) string {
	switch in.Type {
	case models.TypeIPv4:
		return dropRules("iptables", in.Value)
	case models.TypeIPv6:
		return dropRules("ip6tables", in.Value)
	case models.TypeURL:
		if in.HostIP != "" {
			bin := "iptables"
			if isIPv6(in.HostIP) {
				bin = "ip6tables"
			}
			return fmt.Sprintf("# URL is served from an IP literal; block the host:\n%s", dropRules(bin, in.HostIP))
		}
		host, _ := splitURL(in.Value)
		return dnsGuidance(host)
	case models.TypeDomain:
		return dnsGuidance(in.Value)
	case models.TypeSHA256, models.TypeMD5:
		return "# Not applicable: file hashes cannot be blocked by a packet filter.\n" +
			"# Add the hash to your EDR/AV blocklist and the Suricata hash list instead."
	case models.TypeCVE:
		return "# Not applicable: remediate the vulnerable software (see the CISA KEV required action)."
	}
	return "# No firewall rule available for this indicator type."
}

func dropRules(bin, ip string) string {
	return fmt.Sprintf("%[1]s -A INPUT -s %[2]s -j DROP\n%[1]s -A OUTPUT -d %[2]s -j DROP", bin, ip)
}

func dnsGuidance(host string) string {
	return fmt.Sprintf("# iptables matches IP addresses, not hostnames. Sinkhole the name at your resolver instead:\n"+
		"#   unbound: local-zone: %q always_nxdomain\n"+
		"#   bind RPZ: %s CNAME .", host, host)
}

func isIPv6(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == ':' {
			return true
		}
	}
	return false
}
