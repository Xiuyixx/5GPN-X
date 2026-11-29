package logx

import (
	"fmt"
	"os"
)

// RestoreOrRemoveFile mirrors restore_or_remove_file in common.sh, the
// rollback helper used by dns.sh when a domain change fails: when oldValue
// is non-empty it restores target to oldValue (plus a trailing newline,
// like `printf '%s\n'`); when oldValue is empty it deletes target. An empty
// target is a no-op. Restoring to an unwritable target returns an error;
// deleting a missing target is fine (rm -f).
func RestoreOrRemoveFile(oldValue, target string) error {
	if target == "" {
		return nil
	}
	if oldValue != "" {
		if err := os.WriteFile(target, []byte(oldValue+"\n"), 0o644); err != nil {
			return fmt.Errorf("restore_or_remove_file: failed to restore %s: %w", target, err)
		}
		return nil
	}
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
