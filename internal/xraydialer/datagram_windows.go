//go:build !no_xray

package xraydialer

import "golang.org/x/sys/windows"

const datagramSizeError = windows.WSAEMSGSIZE

var datagramPeerErrors = [...]error{windows.WSAECONNREFUSED, windows.WSAECONNRESET}
