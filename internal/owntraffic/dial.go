package owntraffic

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

func (s *Session) Dial(ctx context.Context, path Path, scope Scope, network, address string) (net.Conn, error) {
	host, port, ok := splitAddress(address)
	if !ok {
		return nil, AddressRejected
	}
	var family Family
	switch network {
	case "tcp":
	case "tcp4":
		family = IPv4
	case "tcp6":
		family = IPv6
	default:
		return nil, Unsupported
	}
	if path.ID == "" || path.Dial == nil {
		return nil, Unsupported
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.ctx, cancel)
	connected := false
	defer func() {
		if !connected {
			stop()
			cancel()
		}
	}()
	var last error
	for round := 0; round < 2; round++ {
		endpoint, err := s.Resolve(ctx, path, scope, host, family)
		if err != nil {
			return nil, err
		}
		for _, ip := range endpoint.Addresses {
			if err := s.contextError(ctx); err != nil {
				return nil, err
			}
			conn, err := path.Dial(ctx, network, netip.AddrPortFrom(ip, port).String())
			if canceled := s.contextError(ctx); canceled != nil {
				if conn != nil {
					conn.Close()
				}
				return nil, canceled
			}
			if err == nil && conn != nil {
				closeOnCancel := context.AfterFunc(ctx, func() { conn.Close() })
				connected = true
				return &sessionConn{Conn: conn, ctx: ctx, end: func() {
					closeOnCancel()
					stop()
					cancel()
				}}, nil
			}
			if conn != nil {
				conn.Close()
			}
			if !retryDial(err) {
				return nil, Reason(err)
			}
			last = preferredError(last, Reason(err))
		}
		if len(endpoint.refs) == 0 || round != 0 {
			break
		}
		s.forget(endpoint.refs)
	}
	return nil, last
}

func retryDial(err error) bool {
	if Reason(err) == Unavailable || errors.Is(err, Destination) {
		return true
	}
	var transport *net.OpError
	return errors.As(err, &transport) && transport.Op == "dial" && Reason(err) == Destination
}

type sessionConn struct {
	net.Conn
	ctx context.Context
	end func()
}

func (c *sessionConn) Write(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func (c *sessionConn) Close() error {
	c.end()
	return c.Conn.Close()
}

func (c *sessionConn) CloseWrite() error {
	return closeWrite(c.Conn)
}

func closeWrite(conn net.Conn) error {
	if half, ok := conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}
