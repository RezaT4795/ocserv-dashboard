package passwordfile

import (
	"fmt"
	"os"
	"strings"
	"unicode"
)

// ResetGroup moves every account in the named group to the default group.
// Membership is read within the transaction lock and password hashes,
// including any lock prefix, are preserved exactly.
func ResetGroup(path, group string) error {
	if group == "" || group == "*" || group == "defaults" ||
		strings.TrimSpace(group) != group || strings.Contains(group, ":") ||
		strings.IndexFunc(group, unicode.IsControl) >= 0 {
		return fmt.Errorf("invalid group to reset")
	}

	return applyTransaction(path,
		func(candidate string, _ map[string]record) error {
			content, _, err := readRegular(candidate)
			if err != nil {
				return err
			}

			lines := strings.Split(string(content), "\n")
			changed := false

			for i, line := range lines {
				trimmed := strings.TrimSpace(line)
				if trimmed == "" || strings.HasPrefix(trimmed, "#") {
					continue
				}

				parts := strings.SplitN(line, ":", 3)

				// The transaction has already validated the original.
				if len(parts) != 3 {
					return fmt.Errorf("invalid password record during group reset")
				}

				if parts[1] == group {
					parts[1] = "*"
					lines[i] = strings.Join(parts, ":")
					changed = true
				}
			}

			if !changed {
				return nil
			}

			return os.WriteFile(
				candidate,
				[]byte(strings.Join(lines, "\n")),
				0600,
			)
		},
		func(before, after map[string]record) error {
			if len(before) != len(after) {
				return fmt.Errorf("account count changed during group reset")
			}

			for username, expected := range before {
				if expected.group == group {
					expected.group = "*"
				}

				if actual, exists := after[username]; !exists || actual != expected {
					return fmt.Errorf("unexpected account change during group reset")
				}
			}

			return nil
		},
	)
}
