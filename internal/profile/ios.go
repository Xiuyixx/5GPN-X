// Package profile generates the iOS managed DNS configuration profile.
package profile

import (
	"fmt"
	"strings"
)

// deriveUUID derives a UUID-shaped string deterministically from a
// stable seed (FNV-1a expansion, cf. 5gpn-next internal/profile
// deriveUUID).
//
// The same gateway host always yields the same UUIDs, so regenerating
// the profile (e.g. after an upgrade) does not make iOS treat it as a
// new configuration and pile up duplicate profiles. Profiles already
// installed keep the random UUIDs they were generated with; only newly
// generated profiles use these stable values, so existing installs are
// unaffected — there is nothing to migrate on the server side.
func deriveUUID(seed string) string {
	var h [16]byte
	const off = uint64(14695981039346656037)
	const pr = uint64(1099511628211)
	for i := 0; i < 2; i++ {
		v := off ^ uint64(i+1)
		for j := 0; j < len(seed); j++ {
			v ^= uint64(seed[j])
			v *= pr
		}
		for k := 0; k < 8; k++ {
			h[i*8+k] = byte(v >> (8 * k))
		}
	}
	h[6] = (h[6] & 0x0f) | 0x40 // version 4
	h[8] = (h[8] & 0x3f) | 0x80 // variant
	return strings.ToUpper(fmt.Sprintf("%x-%x-%x-%x-%x",
		h[0:4], h[4:6], h[6:8], h[8:10], h[10:16]))
}

func IOSDoT(domain, publicIP string) ([]byte, error) {
	if domain == "" || publicIP == "" {
		return nil, fmt.Errorf("domain and public IP are required")
	}
	// Deterministic UUIDs, seeded on the DoT hostname (the gateway
	// identity): the inner managed-DNS payload and the outer
	// Configuration payload each get a stable UUID. Regenerating the
	// profile for the same gateway yields identical UUIDs.
	inner := deriveUUID("dns-payload:" + domain)
	outer := deriveUUID("dns-profile:" + domain)
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>PayloadContent</key><array><dict>
<key>DNSSettings</key><dict><key>DNSProtocol</key><string>TLS</string><key>ServerName</key><string>%s</string><key>ServerAddresses</key><array><string>%s</string></array></dict>
<key>OnDemandRules</key><array><dict><key>Action</key><string>Connect</string><key>InterfaceTypeMatch</key><string>Cellular</string></dict><dict><key>Action</key><string>Disconnect</string><key>InterfaceTypeMatch</key><string>WiFi</string></dict><dict><key>Action</key><string>Disconnect</string></dict></array>
<key>PayloadDescription</key><string>仅在蜂窝网络启用加密 DNS（DoT），连接 Wi-Fi 时自动停用。</string><key>PayloadDisplayName</key><string>5GPN-X</string><key>PayloadIdentifier</key><string>com.5gpn.%s.dnssettings</string><key>PayloadType</key><string>com.apple.dnsSettings.managed</string><key>PayloadUUID</key><string>%s</string><key>PayloadVersion</key><integer>1</integer>
</dict></array><key>PayloadDescription</key><string>仅在蜂窝网络启用加密 DNS（DoT），连接 Wi-Fi 时自动停用。</string><key>PayloadDisplayName</key><string>5GPN-X</string><key>PayloadIdentifier</key><string>com.5gpn.%s</string><key>PayloadOrganization</key><string>5GPN-X</string><key>PayloadRemovalDisallowed</key><false/><key>PayloadType</key><string>Configuration</string><key>PayloadUUID</key><string>%s</string><key>PayloadVersion</key><integer>1</integer>
</dict></plist>
`, domain, publicIP, domain, inner, domain, outer)), nil
}
