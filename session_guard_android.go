package main

/*
#include <stdlib.h>
int confirmAndroidSessionGuard(const char *swapId);
void finishAndroidSessionGuard(const char *swapId);
*/
import "C"

import (
	"unsafe"

	"github.com/glitch-vpn/libglitchcore/internal/core"
)

func init() {
	core.SetAndroidSessionGuard(func(swapID string) bool {
		id := C.CString(swapID)
		defer C.free(unsafe.Pointer(id))
		return C.confirmAndroidSessionGuard(id) != 0
	}, func(swapID string) {
		id := C.CString(swapID)
		defer C.free(unsafe.Pointer(id))
		C.finishAndroidSessionGuard(id)
	})
}
