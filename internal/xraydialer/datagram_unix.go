//go:build !no_xray && !windows

package xraydialer

import "syscall"

var datagramReadErrors = [...]error{syscall.EMSGSIZE, syscall.ECONNREFUSED, syscall.ECONNRESET}
