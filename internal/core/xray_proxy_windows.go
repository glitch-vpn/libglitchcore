//go:build !no_xray

package core

import (
	"sync/atomic"
	"syscall"

	"github.com/xtls/xray-core/transport/internet"
)

type xrayProxyBind struct {
	address string
	err     error
}

var pendingXrayProxyBind atomic.Pointer[xrayProxyBind]

func init() {
	err := internet.RegisterListenerController(func(network, address string, c syscall.RawConn) error {
		bind := pendingXrayProxyBind.Load()
		if bind != nil && bind.address == address && network == "tcp4" {
			bind.err = exclusiveProxySocket(network, address, c)
			return bind.err
		}
		return nil
	})
	if err != nil {
		panic(err)
	}
	startXrayProxy = func(address string, start func() error) error {
		// A wildcard can bind between the check and Xray's bind. The socket
		// controller still makes the actual loopback listener exclusive.
		if err := refuseWildcardHolder("tcp4", address); err != nil {
			return err
		}
		bind := &xrayProxyBind{address: address}
		pendingXrayProxyBind.Store(bind)
		defer pendingXrayProxyBind.Store(nil)
		startErr := start()
		// Xray logs controller errors and goes on. Fail the start on one.
		if bind.err != nil {
			return bind.err
		}
		return startErr
	}
}
