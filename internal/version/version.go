// Package version is the single source of truth for the 5GPN-X
// release version inside Go code: both binaries (5gpn-go and
// 5gpn-ctl) report this constant. Keep it in sync with the VERSION
// file at the repository root (and the version shown in README.md
// and CHANGELOG.md); do not duplicate the version literal anywhere
// else in Go code.
package version

// Version is the current release version (see VERSION).
const Version = "1.2.19"
