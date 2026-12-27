//go:build unix

package secmemcrypto

import "golang.org/x/sys/unix"

func setPageAccess(page []byte, open bool) error {
	prot := unix.PROT_NONE
	if open {
		prot = unix.PROT_READ | unix.PROT_WRITE
	}
	return unix.Mprotect(page, prot)
}
