package dnsconfig

import (
	"net"

	dns "github.com/miekg/dns"
)

// AnswerIPs follows CNAMEs in the answer before accepting their addresses.
func AnswerIPs(name string, records []dns.RR) []net.IP {
	names := map[string]bool{dns.CanonicalName(name): true}
	for changed := true; changed; {
		changed = false
		for _, record := range records {
			if alias, ok := record.(*dns.CNAME); ok && names[dns.CanonicalName(alias.Hdr.Name)] {
				target := dns.CanonicalName(alias.Target)
				if !names[target] {
					names[target], changed = true, true
				}
			}
		}
	}
	var ips []net.IP
	for _, record := range records {
		if !names[dns.CanonicalName(record.Header().Name)] {
			continue
		}
		switch address := record.(type) {
		case *dns.A:
			ips = append(ips, address.A)
		case *dns.AAAA:
			ips = append(ips, address.AAAA)
		}
	}
	return ips
}
