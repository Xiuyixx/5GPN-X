// WireGuard parsing shared with the exit manager.
//
// ParseWireGuardFile / ParseWireGuardText are thin exported wrappers
// around the parser LoadLegacy already uses (parseWireGuardConf in
// legacy.go, following exits.sh list_exit_names and
// mihomo-router-config.py wg_to_proxy). internal/manage reuses them
// for add_exit instead of maintaining a second WireGuard parser:
// the same rules decide what counts as a usable config (first [Peer]
// only, an Endpoint, and an IPv4 Interface Address are required).
package migrate

import "strings"

// ParseWireGuardFile parses one WireGuard config file at path for the
// exit named name.
func ParseWireGuardFile(path, name string) (WireGuardExit, error) {
	return parseWireGuardConf(path, name)
}

// ParseWireGuardText parses WireGuard config text for the exit named
// name. path is only recorded as WireGuardExit.SourcePath.
func ParseWireGuardText(text, path, name string) (WireGuardExit, error) {
	return parseWireGuardReader(strings.NewReader(text), path, name)
}
