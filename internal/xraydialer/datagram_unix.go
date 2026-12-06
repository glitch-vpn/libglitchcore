//go:build !no_xray && !windows

package xraydialer

import "syscall"

const datagramSizeError = syscall.EMSGSIZE

var datagramPeerErrors = [...]error{syscall.ECONNREFUSED, syscall.ECONNRESET}
