package service

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestEnforceExpiredUserLocksBeforeDisconnecting(
	t *testing.T,
) {
	var calls []string

	service := &CornService{
		lockUser: func(
			username string,
		) (string, error) {
			calls = append(
				calls,
				"lock:"+username,
			)

			return "", nil
		},
		disconnectUser: func(
			username string,
		) (string, error) {
			calls = append(
				calls,
				"disconnect:"+username,
			)

			return "", nil
		},
	}

	if err := service.enforceExpiredUser(
		"expired-user",
	); err != nil {
		t.Fatalf(
			"enforceExpiredUser() error = %v",
			err,
		)
	}

	want := []string{
		"lock:expired-user",
		"disconnect:expired-user",
	}

	if len(calls) != len(want) {
		t.Fatalf(
			"calls = %v, want %v",
			calls,
			want,
		)
	}

	for i := range want {
		if calls[i] != want[i] {
			t.Fatalf(
				"calls = %v, want %v",
				calls,
				want,
			)
		}
	}
}

func TestEnforceExpiredUserAttemptsBothActionsWhenLockFails(
	t *testing.T,
) {
	disconnectCalled := false

	service := &CornService{
		lockUser: func(
			string,
		) (string, error) {
			return "", errors.New(
				"lock failed",
			)
		},
		disconnectUser: func(
			string,
		) (string, error) {
			disconnectCalled = true

			return "", nil
		},
	}

	err := service.enforceExpiredUser(
		"expired-user",
	)

	if err == nil {
		t.Fatal(
			"enforceExpiredUser() error = nil, want error",
		)
	}

	if !strings.Contains(
		err.Error(),
		"lock authentication: lock failed",
	) {
		t.Fatalf(
			"enforceExpiredUser() error = %q",
			err,
		)
	}

	if !disconnectCalled {
		t.Fatal(
			"disconnect was not attempted after lock failure",
		)
	}
}

func TestEnforceExpiredUserReturnsBothFailures(
	t *testing.T,
) {
	service := &CornService{
		lockUser: func(
			string,
		) (string, error) {
			return "", errors.New(
				"lock failed",
			)
		},
		disconnectUser: func(
			string,
		) (string, error) {
			return "", errors.New(
				"disconnect failed",
			)
		},
	}

	err := service.enforceExpiredUser(
		"expired-user",
	)

	if err == nil {
		t.Fatal(
			"enforceExpiredUser() error = nil, want error",
		)
	}

	for _, message := range []string{
		"lock authentication: lock failed",
		"disconnect sessions: disconnect failed",
	} {
		if !strings.Contains(
			err.Error(),
			message,
		) {
			t.Fatalf(
				"enforceExpiredUser() error = %q, want %q",
				err,
				message,
			)
		}
	}
}

func TestEnforceMultipleExpiredUsersConcurrently(t *testing.T) {
	usernames := []string{
		"expired-1",
		"expired-2",
		"expired-3",
		"expired-4",
		"expired-5",
	}

	var mu sync.Mutex
	lockCalls := make(map[string]int)
	disconnectCalls := make(map[string]int)

	service := &CornService{
		lockUser: func(username string) (string, error) {
			mu.Lock()
			lockCalls[username]++
			mu.Unlock()

			return "", nil
		},
		disconnectUser: func(username string) (string, error) {
			mu.Lock()
			disconnectCalls[username]++
			mu.Unlock()

			return "", nil
		},
	}

	var wg sync.WaitGroup
	errs := make(chan error, len(usernames))

	for _, username := range usernames {
		wg.Add(1)

		go func(username string) {
			defer wg.Done()

			errs <- service.enforceExpiredUser(username)
		}(username)
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("enforceExpiredUser() error = %v", err)
		}
	}

	for _, username := range usernames {
		if lockCalls[username] != 1 {
			t.Fatalf(
				"lock calls for %s = %d, want 1",
				username,
				lockCalls[username],
			)
		}

		if disconnectCalls[username] != 1 {
			t.Fatalf(
				"disconnect calls for %s = %d, want 1",
				username,
				disconnectCalls[username],
			)
		}
	}
}
