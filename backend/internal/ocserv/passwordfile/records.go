package passwordfile

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

type Operation string

const (
	Upsert Operation = "upsert"
	Lock   Operation = "lock"
	Unlock Operation = "unlock"
	Delete Operation = "delete"
)

type Change struct {
	Username  string
	Operation Operation
	Group     string // Exact on-disk group expected for Upsert.
}

type record struct {
	group string
	hash  string
}

// Generated hashes must have a complete digest, not merely a nonempty field.
var generatedHash = regexp.MustCompile(`^(\$1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}|\$5\$(rounds=[0-9]+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{43}|\$6\$(rounds=[0-9]+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86})$`)

func parseRecords(data []byte) (map[string]record, error) {
	records := make(map[string]record)

	if len(data) > 0 && data[len(data)-1] != '\n' {
		return nil, fmt.Errorf("password file has an incomplete final line")
	}

	for i, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" ||
			strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}

		parts := strings.Split(line, ":")

		if len(parts) != 3 ||
			!validUsername(parts[0]) ||
			strings.IndexFunc(parts[1], unicode.IsControl) >= 0 ||
			parts[2] == "" ||
			strings.IndexFunc(parts[2], func(r rune) bool {
				return unicode.IsSpace(r) || unicode.IsControl(r)
			}) >= 0 {
			return nil, fmt.Errorf(
				"malformed password record at line %d", i+1,
			)
		}

		if _, exists := records[parts[0]]; exists {
			return nil, fmt.Errorf(
				"duplicate password record at line %d", i+1,
			)
		}

		hash := strings.TrimPrefix(parts[2], "!")

		if (strings.HasPrefix(hash, "$1$") ||
			strings.HasPrefix(hash, "$5$") ||
			strings.HasPrefix(hash, "$6$")) &&
			!generatedHash.MatchString(hash) {
			return nil, fmt.Errorf(
				"incomplete or invalid password hash at line %d",
				i+1,
			)
		}

		records[parts[0]] = record{
			group: parts[1],
			hash:  parts[2],
		}
	}

	return records, nil
}

func validUsername(username string) bool {
	return username != "" &&
		strings.TrimSpace(username) == username &&
		!strings.HasPrefix(username, "#") &&
		!strings.Contains(username, ":") &&
		strings.IndexFunc(username, unicode.IsControl) < 0
}

func validateTransition(
	before, after map[string]record,
	change Change,
) error {
	for username, previous := range before {
		if username == change.Username {
			continue
		}
		if current, exists := after[username]; !exists ||
			current != previous {
			return fmt.Errorf(
				"unrelated account was removed or modified",
			)
		}
	}

	for username := range after {
		if username == change.Username {
			continue
		}
		if _, exists := before[username]; !exists {
			return fmt.Errorf("unexpected account was added")
		}
	}

	previous, existed := before[change.Username]
	current, exists := after[change.Username]

	switch change.Operation {
	case Upsert:
		if !exists ||
			current.group != change.Group ||
			!generatedHash.MatchString(
				strings.TrimPrefix(current.hash, "!"),
			) {
			return fmt.Errorf("invalid provisioned account")
		}

		if strings.HasPrefix(current.hash, "!") !=
			(existed && strings.HasPrefix(previous.hash, "!")) {
			return fmt.Errorf(
				"password update changed account lock state",
			)
		}

	case Lock:
		expected := previous.hash

		if !strings.HasPrefix(expected, "!") {
			expected = "!" + expected
		}

		if !existed || !exists ||
			current != (record{
				group: previous.group,
				hash:  expected,
			}) {
			return fmt.Errorf("unexpected account lock result")
		}

	case Unlock:
		expected := strings.TrimPrefix(previous.hash, "!")

		if !existed || !exists ||
			expected == "" ||
			strings.HasPrefix(expected, "!") ||
			current != (record{
				group: previous.group,
				hash:  expected,
			}) {
			return fmt.Errorf("unexpected account unlock result")
		}

	case Delete:
		if exists {
			return fmt.Errorf("account was not deleted")
		}

	default:
		return fmt.Errorf("unsupported password operation")
	}

	return nil
}
