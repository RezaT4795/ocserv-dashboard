package occtl

import (
	"errors"
	"testing"
)

func TestNormalizeDisconnectUserResult(t *testing.T) {
	commandErr := errors.New("exit status 1")

	for _, tc := range []struct {
		name    string
		output  string
		err     error
		wantErr error
	}{
		{
			"disconnected",
			"user disconnected\n",
			nil,
			nil,
		},
		{
			"already disconnected",
			"could not disconnect user 'expired-user'\n",
			commandErr,
			nil,
		},
		{
			"case and whitespace",
			" Could not disconnect user 'expired-user'\r\n",
			commandErr,
			nil,
		},
		{
			"socket failure",
			"error connecting to ocserv socket\n",
			commandErr,
			commandErr,
		},
		{
			"wrong username",
			"could not disconnect user 'different-user'\n",
			commandErr,
			commandErr,
		},
		{
			"additional failure",
			"error connecting to ocserv socket\ncould not disconnect user 'expired-user'\n",
			commandErr,
			commandErr,
		},
		{
			"empty output",
			"",
			commandErr,
			commandErr,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output, err := normalizeDisconnectUserResult(
				"expired-user",
				tc.output,
				tc.err,
			)

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}

			if output != tc.output {
				t.Fatalf("output = %q, want %q", output, tc.output)
			}
		})
	}
}
