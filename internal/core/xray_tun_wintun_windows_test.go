//go:build windows && !no_xray && !with_tun2socks && with_gvisor

package core

import (
	"errors"
	"testing"

	"golang.zx2c4.com/wintun"
)

// xray-core links golang.zx2c4.com/wintun through its own TUN, WireGuard and
// masque packages, which no config the core builds uses. The main variant
// builds third_party/wintun's stub there, so only sing-tun's binding can load
// a wintun.dll: two bindings would fight over the adapter's name.
func TestXrayWintunBinding_IsTheRefusingStub(t *testing.T) {
	if _, err := wintun.CreateAdapter("glitch-stub-check", "Wintun", nil); !errors.Is(err, wintun.ErrNotSupported) {
		t.Fatalf("CreateAdapter err = %v, want wintun.ErrNotSupported", err)
	}
}
