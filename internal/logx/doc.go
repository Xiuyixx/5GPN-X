// Package logx is the Go port of lib/common.sh: the shared foundation every
// installer and management module builds on — logging, the install log,
// install-step runner, OS/memory detection, swap handling, public-IP
// detection, system-user management and low-memory Go runtime limits.
//
// Behaviour is a verbatim port of common.sh (295 lines). Where the Shell
// version exits the process (detect_os on an unknown OS, get_public_ip with
// no IP found, check_root as non-root), the Go version logs the same message
// and returns an error instead; the caller (M12, the installer) decides the
// exit code. Where the Shell version only warns and continues
// (ensure_proxy_user), the Go version does the same.
//
// Invariants carried over unchanged:
//
//   - install log path: /var/log/5gpn-install.log (INSTALL_LOG env overrides)
//   - environment variable names: LOWMEM, SWAP_ENABLE, SWAP_SIZE, INSTALL_LOG
//   - system users/groups: pxout (egress), mosdns (DNS)
//   - low-memory threshold: MemTotal <= 1300 MB (the Shell code's threshold;
//     the inventory's "≤1GB" gloss is approximate)
//   - low-memory Go limits: GOGC=50 GOMEMLIMIT=64MiB for the Go
//     runtime (5gpn-go.service)
//
// System effects (creating users, writing /var/log, writing systemd
// drop-ins, running systemctl/ip/useradd) go through small injectable
// interfaces (UserAdmin, SwapSystem, DropInStore, IPFetcher, Prompter) so
// tests can use fakes and never touch the host. Pure logic (os-release
// parsing, memory thresholds, log formatting, error summaries, swap-size
// parsing) lives in standalone functions with unit tests.
package logx
