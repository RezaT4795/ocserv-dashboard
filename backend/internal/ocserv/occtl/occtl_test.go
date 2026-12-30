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

func TestNormalizeTerminateUserResult(t *testing.T) {
	commandErr := errors.New("exit status 1")

	for _, tc := range []struct {
		name, output string
		err, wantErr error
	}{
		{
			"terminated",
			"user terminated\n",
			nil,
			nil,
		},
		{
			"already terminated",
			"could not terminate user 'deleted-user'\n",
			commandErr,
			nil,
		},
		{
			"whitespace",
			"  could not terminate user 'deleted-user'\r\n",
			commandErr,
			nil,
		},
		{
			"different user",
			"could not terminate user 'other-user'\n",
			commandErr,
			commandErr,
		},
		{
			"socket failure",
			"error connecting to ocserv socket\n",
			commandErr,
			commandErr,
		},
		{
			"additional failure",
			"error connecting to ocserv socket\ncould not terminate user 'deleted-user'\n",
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
			output, err := normalizeTerminateUserResult(
				"deleted-user",
				tc.output,
				tc.err,
			)

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf(
					"error = %v, want %v",
					err,
					tc.wantErr,
				)
			}

			if output != tc.output {
				t.Fatalf(
					"output = %q, want %q",
					output,
					tc.output,
				)
			}
		})
	}
}
