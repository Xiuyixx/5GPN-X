package service

// ServiceDef describes one systemd unit in the new service set.
type ServiceDef struct {
	// Unit is the systemd unit name, e.g. "quic-proxy.service".
	Unit string
	// Kind is "service", "socket" or "timer".
	Kind string
	// Description is the unit's Description line.
	Description string
	// Ports lists the ports the unit serves, as "443/udp" etc.
	Ports []string
}

// Services returns the new service set, in show_status order. This is the
// complete set this package installs and manages; anything not listed here
// is either owned by another module (sing-box by M13, certbot's own timer
// by the certbot package) or removed (see Replacements).
func Services() []ServiceDef {
	return []ServiceDef{
		{Unit: UnitGoRuntime, Kind: "service", Description: "5GPN-X Go gateway runtime"},
		{Unit: UnitIOSSocket, Kind: "socket", Description: "Proxy Gateway iOS profile HTTP socket", Ports: []string{"8111/tcp"}},
		{Unit: UnitIOSService, Kind: "service", Description: "Proxy Gateway iOS profile responder (per-connection)"},
		{Unit: UnitTgBot, Kind: "service", Description: "Proxy Gateway Telegram control bot"},
		{Unit: UnitUpdateRulesTimer, Kind: "timer", Description: "Weekly mosdns rules update"},
		{Unit: UnitUpdateRulesService, Kind: "service", Description: "Update mosdns GFWList/ChinaList rules"},
		{Unit: UnitCertbotTimer, Kind: "timer", Description: "certbot certificate renewal"},
	}
}

// Replacement records one old service/binary and what replaces it. Every
// entry is a service from lib/services.sh that this package deliberately
// does NOT install any more.
type Replacement struct {
	// Old is the old unit, binary or file as named in services.sh.
	Old string
	// New is what replaces it ("-" means removed with no replacement).
	New string
	// Owner is the module that owns the replacement.
	Owner string
	// Note explains the change.
	Note string
}

// Replacements is the old-to-new service mapping table. The shell originals
// installed all of these; the Go rewrite replaces or drops each of them.
func Replacements() []Replacement {
	return []Replacement{
		{
			Old:   "mosdns.service (DoT :853, mosdns v5.3.4 binary)",
			New:   "5gpn-go.service (native Go DNS)",
			Owner: "M4 internal/dns",
			Note:  "mosdns binary is no longer downloaded or installed; the Go DNS pipeline keeps the same DoT :853, splitting semantics and /etc/mosdns/certs paths.",
		},
		{
			Old:   "sniproxy.service (TCP :80 / loopback :8443)",
			New:   "5gpn-go.service (native Go SNI proxy)",
			Owner: "M7 internal/ingress",
			Note:  "sniproxy is no longer compiled from the pinned commit f8d9a433; the Go ingress keeps the same ports and fallback semantics.",
		},
		{
			Old:   "wa-shim.service (TCP :443, wa-shim.py)",
			New:   "5gpn-go.service (Gateway owns :443, hint fallback for WhatsApp)",
			Owner: "M7 internal/ingress",
			Note:  "wa-shim.py is no longer installed and its :443 listener is retired (route ii, REWRITE_PLAN §11): the Gateway owns public TCP/443 and the hint table covers the WhatsApp Noise fallback; there is no fail-open relay to 127.0.0.1:8443.",
		},
		{
			Old:   "mihomo / 5gpn-mihomo@.service (incl. smart instance)",
			New:   "5gpn-singbox@.service",
			Owner: "M13 internal/dataplane (NOT this package)",
			Note:  "mihomo is not downloaded, run or configured by this package; the data plane is sing-box (plan §3, scheme A). This package must not manage sing-box/mihomo processes.",
		},
		{
			Old:   "5gpn-exit.service",
			New:   "5gpn-singbox@.service lifecycle (exit switching)",
			Owner: "M13 internal/dataplane",
			Note:  "Exit switching moves with the data plane; not managed here.",
		},
		{
			Old:   "tgbot.py (5gpn-tgbot.service ExecStart python3 tgbot.py)",
			New:   "5gpn-go run-bot (5gpn-tgbot.service)",
			Owner: "M6 internal/bot",
			Note:  "Unit name, EnvironmentFile tgbot.env (TG_BOT_TOKEN/TG_ADMIN_IDS/MGMT) and restart policy are unchanged; only the executed binary changes.",
		},
		{
			Old:   "ios-http.py (5gpn-ios-profile@.service ExecStart python3 ios-http.py)",
			New:   "5gpn-go run-ios-profile (5gpn-ios-profile@.service)",
			Owner: "M10 internal/profile",
			Note:  "Socket (:8111), StandardInput=socket and Environment=WWW_DIR=/opt/5gpn/www are unchanged; only the executed binary changes. The mobileconfig content itself is M10's.",
		},
		{
			Old:   "lib/quic-proxy.go single-file build (go build quic-proxy.go)",
			New:   "retired (P3): no binary, no unit — in-process internal/quic.Server",
			Owner: "P3 internal/quic",
			Note:  "quic-proxy.service unit is retired (route ii, 2026-11-28): UDP :443 is now served in-process by 5gpn-go.service (internal/quic.Server); the installer no longer builds the binary or installs/enables the unit, and upgrade disables + stops a legacy unit. The standalone cmd/quic-proxy binary was retired with it (P3, 2026-11-28).",
		},
		{
			Old:   "update-mosdns-rules.sh (lib/update-rules.sh copy)",
			New:   "5gpn-ctl --update-rules (P7; the script was deleted with the shell stack in M14)",
			Owner: "P7 internal/service",
			Note:  "Timer name, OnCalendar Sun 03:00 and Persistent=true are unchanged; this package only installs the timer/service units, not the updater itself.",
		},
		{
			Old:   "5gpn-ios-profile.service (legacy non-template service)",
			New:   "-",
			Owner: "M9b (this package)",
			Note:  "Already removed by generate_ios_profile itself (disable --now + rm); InstallIOSProfile removes it again if present.",
		},
	}
}

// RemovedUnits lists legacy units that must be disabled and deleted when
// the new service set is installed (cf. lib/uninstall.sh's removal list,
// minus units owned by other modules' data planes).
func RemovedUnits() []string {
	return []string{
		"mosdns.service",
		"sniproxy.service",
		"wa-shim.service",
		"5gpn-ios-profile.service",
		"5gpn-mihomo@.service",
		"5gpn-exit.service",
	}
}
