package secmemcrypto

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func setPageAccess(page []byte, open bool) error {
	prot := uint32(windows.PAGE_NOACCESS)
	if open {
		prot = windows.PAGE_READWRITE
	}
	var old uint32
	return windows.VirtualProtect(uintptr(unsafe.Pointer(unsafe.SliceData(page))), uintptr(len(page)), prot, &old)
}
