//go:build !no_mihomo

package core

import "syscall"

func init() {
	mihomoProxyListenControl = func(network, address string, c syscall.RawConn) error {
		// A wildcard can bind after this check. The exclusive listener keeps
		// ownership of loopback traffic even if that wildcard is present.
		if err := refuseWildcardHolder(network, address); err != nil {
			return err
		}
		return exclusiveProxySocket(network, address, c)
	}
}
