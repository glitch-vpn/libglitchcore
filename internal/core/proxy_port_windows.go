package core

import (
	"net"
	"os"
	"strconv"
	"syscall"

	"github.com/glitch-vpn/libglitchcore/internal/procname"
	"golang.org/x/sys/windows"
)

const soExclusiveAddrUse = ^windows.SO_REUSEADDR

func exclusiveProxySocket(_, _ string, c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, soExclusiveAddrUse, 1)
	}); err != nil {
		return err
	}
	return sockErr
}

// refuseWildcardHolder fails with an address-in-use error when a socket holds
// the port on the IPv4 wildcard, a dual-stack IPv6 one included. Winsock lets
// an exclusive bind to 127.0.0.1 succeed beside such a holder, whatever options
// either side set, and the traffic to 127.0.0.1 then goes to the more specific
// socket: the one holder that a bind of our own does not meet. A socket on
// another address of the port, a listener on [::1] or an IPv6-only wildcard
// among them, shares nothing with 127.0.0.1 and is no conflict. A wildcard
// bound after this check shares the port with the exclusive listener, which
// still receives everything sent to 127.0.0.1. When the system's tables cannot
// be read the bind alone decides.
func refuseWildcardHolder(network, address string) error {
	_, portText, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return err
	}
	tcp := network != "udp" && network != "udp4"
	if held, err := procname.HoldsIPv4Wildcard(tcp, uint16(port)); err == nil && held {
		return os.NewSyscallError("bind", windows.WSAEADDRINUSE)
	}
	return nil
}
