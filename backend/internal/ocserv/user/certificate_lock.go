package user

import "github.com/mmtaee/ocserv-dashboard/backend/internal/ocserv/filelock"

const certPKILockPath = certSSLDir + "/.pki.lock"

func withCertificatePKILock(fn func() error) error {
	return filelock.With(certPKILockPath, fn)
}
