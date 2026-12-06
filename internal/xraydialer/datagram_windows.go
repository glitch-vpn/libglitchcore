//go:build !no_xray

package xraydialer

import "golang.org/x/sys/windows"

var datagramReadErrors = [...]error{windows.WSAEMSGSIZE, windows.WSAECONNREFUSED, windows.WSAECONNRESET}
