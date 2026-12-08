package passwordfile

import (
	"fmt"
	"os/exec"
	"strings"
	"unicode"
)

// RunOcpasswd runs the requested account operation against a staged password
// file. Only Apply may publish the result to the live path.
func RunOcpasswd(path, executable string, change Change, password string) (string, error) {
	if change.Operation == Upsert {
		if password == "" || strings.ContainsAny(password, "\r\n\x00") {
			return "", fmt.Errorf("invalid password for ocpasswd")
		}
		if strings.Contains(change.Group, ":") ||
			strings.IndexFunc(change.Group, unicode.IsControl) >= 0 {
			return "", fmt.Errorf("invalid ocpasswd group")
		}
	}

	var output string

	err := Apply(path, change, func(candidate string) error {
		data, _, err := readRegular(candidate)
		if err != nil {
			return err
		}
		records, err := parseRecords(data)
		if err != nil {
			return err
		}
		previous, exists := records[change.Username]
		wasLocked := exists && strings.HasPrefix(previous.hash, "!")

		run := func(operation Operation) error {
			var args []string
			switch operation {
			case Upsert:
				args = []string{"-g", change.Group}
			case Lock:
				args = []string{"-l"}
			case Unlock:
				args = []string{"-u"}
			case Delete:
				args = []string{"-d"}
			default:
				return fmt.Errorf("unsupported ocpasswd operation")
			}
			args = append(args, "-c", candidate, "--", change.Username)
			cmd := exec.Command(executable, args...)
			if operation == Upsert {
				cmd.Stdin = strings.NewReader(password + "\n" + password + "\n")
			}
			result, err := cmd.CombinedOutput()
			output = string(result)
			if password != "" {
				output = strings.ReplaceAll(output, password, "[REDACTED]")
			}
			if err != nil {
				if output == "" {
					output = err.Error()
				}
				return fmt.Errorf("ocpasswd %s: %w", operation, err)
			}
			return nil
		}

		switch change.Operation {
		case Upsert:
			if err := run(Upsert); err != nil {
				return err
			}
			if wasLocked {
				// Reject an incomplete upsert before invoking another command.
				data, _, err := readRegular(candidate)
				if err != nil {
					return err
				}
				updated, err := parseRecords(data)
				if err != nil {
					return err
				}
				current, exists := updated[change.Username]
				if !exists {
					return fmt.Errorf("updated account missing from candidate")
				}
				if !strings.HasPrefix(current.hash, "!") {
					return run(Lock)
				}
			}
			return nil
		case Lock:
			if wasLocked {
				return nil
			}
			return run(Lock)
		case Unlock:
			if !wasLocked {
				return nil
			}
			return run(Unlock)
		case Delete:
			if !exists {
				return nil
			}
			return run(Delete)
		default:
			return fmt.Errorf("unsupported ocpasswd operation")
		}
	})
	return output, err
}
