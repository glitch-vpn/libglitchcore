package core

import (
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/serverinfo"
)

// portInUseError is why a proxy-mode start stops when another socket holds the
// address: the caller reads it as the reason of the failed start, with the
// address that was asked for.
type portInUseError struct{ address string }

func (e *portInUseError) Error() string { return "port in use: " + e.address }

// beginProxySession runs under coreMutex, after the preceding engine has
// closed. The proxy-session flag belongs to the session that runs; its login,
// once registered, is removed from the log for the life of the process.
func (x *CoreController) beginProxySession(o engineOpts) {
	proxy := o.proxyPort > 0
	x.proxySession.Store(proxy)
	ownListenerPort.Store(int32(o.proxyPort))
	user, pass := o.proxyUser, o.proxyPass
	if !proxy || user == "" || pass == "" {
		return
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	logfmt.AddSessionSecrets(user, pass, url.User(user).String(),
		strings.TrimPrefix(url.UserPassword("", pass).String(), ":"), encoded, strings.TrimRight(encoded, "="))
}

func (x *CoreController) endProxySession() {
	x.proxySession.Store(false)
	ownListenerPort.Store(0)
}

// ownListenerPort is the port of the running session's proxy listener, 0 for
// none.
var ownListenerPort atomic.Int32

var errOwnProxyListener = errors.New("the destination is the session's own proxy listener")

// refuseOwnListener is a control on a socket about to be connected to address: a
// flow to the session's own proxy listener would come back in through it without
// end. The address is final here, whatever name led to it.
func refuseOwnListener(_, address string, _ syscall.RawConn) error {
	if destination, err := netip.ParseAddrPort(address); err == nil && isOwnListener(destination) {
		return errOwnProxyListener
	}
	return nil
}

func isOwnListener(destination netip.AddrPort) bool {
	port := ownListenerPort.Load()
	return port > 0 && int32(destination.Port()) == port && isLoopbackAddress(destination.Addr())
}

// isLoopbackAddress counts the unspecified address, which a dial takes there.
func isLoopbackAddress(address netip.Addr) bool {
	address = address.Unmap()
	return address.IsLoopback() || address.IsUnspecified()
}

// refuseOwnListenerAsServer fails the start of a proxy session one of whose
// servers is written as the listener it is about to open. The reason is the one
// for a port in use, since another port is the way out. A name other than
// localhost is not looked up: what it leads to can change after the start.
func (s *engineSession) refuseOwnListenerAsServer() error {
	port := s.opts.proxyPort
	if port <= 0 {
		return nil
	}
	for _, server := range serverinfo.FromLinks(append(slices.Clone(s.links), s.opts.routing.DialedLinks()...)) {
		address, err := netip.ParseAddr(strings.Trim(server.Host, "[]"))
		loopback := strings.EqualFold(server.Host, "localhost") || err == nil && isLoopbackAddress(address)
		if server.Port == port && loopback {
			return &portInUseError{address: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
		}
	}
	return nil
}
