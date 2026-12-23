package ingress

import (
	"github.com/Xiuyixx/5GPN-X/internal/egress"
	"github.com/Xiuyixx/5GPN-X/internal/policy"
	"net"
	"strings"
)

var _, qualityClients, _ = net.ParseCIDR(DefaultClientCIDR)

func sourceGroup(ip net.IP) string {
	switch {
	case qualityClients.Contains(ip):
		return "client"
	case ip.IsGlobalUnicast() && !ip.IsPrivate():
		return "public"
	default:
		return "other"
	}
}
func dialRoute(d policy.Decision) string {
	if d.Action == "" || strings.EqualFold(d.Action, egress.Direct) {
		return egress.Direct
	}
	if strings.EqualFold(d.Action, "proxy") {
		if d.Egress == "" || strings.EqualFold(d.Egress, egress.Direct) {
			return egress.Direct
		}
		return d.Egress
	}
	return d.Action
}
