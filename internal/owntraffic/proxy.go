package owntraffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/proxylink"
)

func (p Policy) proxy(ctx context.Context, s *Session, physical Path) (Path, error) {
	proxy, err := proxylink.Parse(p.Proxy)
	if err != nil {
		return Path{}, InvalidPolicy
	}
	if len(proxy.Username) > 255 || len(proxy.Password) > 255 {
		return Path{}, Unsupported
	}
	anchor, err := p.resolveAnchor(ctx, s, physical, Candidate{}, proxy.Host, true)
	if err != nil {
		return Path{}, err
	}
	config, err := proxyTLS(proxy)
	if err != nil {
		return Path{}, err
	}
	hash := sha256.Sum256([]byte(p.Proxy))
	path := Path{ID: physical.ID + "/proxy/" + hex.EncodeToString(hash[:])}
	for _, ip := range anchor.Addresses {
		path.ID += "/" + ip.String()
	}
	path.Dial = func(ctx context.Context, _, target string) (net.Conn, error) {
		address, err := netip.ParseAddrPort(target)
		if err != nil {
			return nil, AddressRejected
		}
		addresses := anchor.Addresses
		if !anchor.ExpiresAt.IsZero() && !s.now().Before(anchor.ExpiresAt) {
			refreshed, err := p.resolveAnchor(ctx, s, physical, Candidate{}, proxy.Host, true)
			if err != nil {
				return nil, err
			}
			if !slices.Equal(refreshed.Addresses, addresses) {
				return nil, Stale
			}
			addresses = refreshed.Addresses
		}
		dialCtx, cancel := context.WithCancel(ctx)
		timer := time.AfterFunc(4*time.Second, cancel)
		connected := false
		defer func() {
			timer.Stop()
			if !connected {
				cancel()
			}
		}()
		var last error
		for _, ip := range addresses {
			if ctx.Err() != nil || s.ctx.Err() != nil {
				return nil, Stale
			}
			if dialCtx.Err() != nil {
				return nil, Unavailable
			}
			raw, err := physical.Dial(dialCtx, "tcp", netip.AddrPortFrom(ip, uint16(proxy.Port)).String())
			if err == nil {
				conn, err := connectProxy(dialCtx, raw, proxy, config, address)
				if err != nil {
					return nil, err
				}
				if !timer.Stop() {
					conn.Close()
					return nil, Unavailable
				}
				connected = true
				return &sessionConn{Conn: conn, ctx: dialCtx, end: cancel}, nil
			}
			if dialCtx.Err() != nil && ctx.Err() == nil {
				return nil, Unavailable
			}
			switch Reason(err) {
			case Offline, Stale, Identity, AddressRejected:
				return nil, Reason(err)
			}
			last = Unavailable
		}
		return nil, last
	}
	if p.DNS != nil && p.DNS.eligible(false) {
		return withDNS(path, *p.DNS, false)
	}
	return path, nil
}

func proxyTLS(proxy proxylink.Link) (*tls.Config, error) {
	if !proxy.TLS {
		return nil, nil
	}
	name := proxy.SNI
	if name == "" {
		name = proxy.Host
	}
	if !validHost(name) {
		return nil, InvalidPolicy
	}
	config := &tls.Config{ServerName: strings.TrimSuffix(name, ".")}
	if proxy.Pin != "" {
		pin, err := hex.DecodeString(proxy.Pin)
		if err != nil || len(pin) != sha256.Size {
			return nil, InvalidPolicy
		}
		config.VerifyConnection = func(state tls.ConnectionState) error {
			hash := sha256.Sum256(state.PeerCertificates[0].Raw)
			if !bytes.Equal(pin, hash[:]) {
				return Identity
			}
			return nil
		}
	}
	return config, nil
}

func connectProxy(ctx context.Context, raw net.Conn, proxy proxylink.Link, cfg *tls.Config, target netip.AddrPort) (net.Conn, error) {
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	var conn net.Conn = raw
	if cfg != nil {
		secured := tls.Client(raw, cfg)
		if err := secured.HandshakeContext(ctx); err != nil {
			raw.Close()
			if tlsReason(err) == Identity {
				return nil, Identity
			}
			return nil, Unavailable
		}
		conn = secured
	}
	var err error
	if proxy.Protocol == proxylink.Socks {
		err = socksConnect(conn, proxy, target)
	} else {
		conn, err = httpConnect(conn, proxy, target.String())
	}
	if err != nil {
		raw.Close()
	}
	return conn, err
}

func socksConnect(conn net.Conn, proxy proxylink.Link, target netip.AddrPort) error {
	method := byte(0)
	if proxy.Username != "" || proxy.Password != "" {
		method = 2
	}
	var reply [4]byte
	if _, err := conn.Write([]byte{5, 1, method}); err != nil {
		return Unavailable
	}
	if _, err := io.ReadFull(conn, reply[:2]); err != nil || reply[0] != 5 || reply[1] != method {
		return Unavailable
	}
	if method == 2 {
		auth := append([]byte{1, byte(len(proxy.Username))}, proxy.Username...)
		auth = append(auth, byte(len(proxy.Password)))
		auth = append(auth, proxy.Password...)
		if _, err := conn.Write(auth); err != nil {
			return Unavailable
		}
		if _, err := io.ReadFull(conn, reply[:2]); err != nil || reply[0] != 1 || reply[1] != 0 {
			return Unavailable
		}
	}
	request := []byte{5, 1, 0, 1}
	if target.Addr().Is6() {
		request[3] = 4
	}
	request = append(request, target.Addr().AsSlice()...)
	request = binary.BigEndian.AppendUint16(request, target.Port())
	if _, err := conn.Write(request); err != nil {
		return Unavailable
	}
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[0] != 5 || reply[2] != 0 {
		return Destination
	}
	if reply[1] != 0 {
		if reply[1] == 7 || reply[1] == 8 {
			return Unsupported
		}
		return Destination
	}
	var addressBytes int
	switch reply[3] {
	case 1:
		addressBytes = 4
	case 4:
		addressBytes = 16
	case 3:
		if _, err := io.ReadFull(conn, reply[:1]); err != nil {
			return Unavailable
		}
		addressBytes = int(reply[0])
	default:
		return Unavailable
	}
	if _, err := io.CopyN(io.Discard, conn, int64(addressBytes+2)); err != nil {
		return Unavailable
	}
	return nil
}

func httpConnect(conn net.Conn, proxy proxylink.Link, target string) (net.Conn, error) {
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: target}, Host: target, Header: make(http.Header)}
	if proxy.Username != "" || proxy.Password != "" {
		req.SetBasicAuth(proxy.Username, proxy.Password)
		req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
		req.Header.Del("Authorization")
	}
	if err := req.Write(conn); err != nil {
		return nil, Unavailable
	}
	reader := bufio.NewReader(io.LimitReader(conn, 16<<10))
	response, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, Destination
	}
	if response.StatusCode == http.StatusProxyAuthRequired {
		return nil, Unavailable
	}
	if response.StatusCode == http.StatusMethodNotAllowed || response.StatusCode == http.StatusNotImplemented {
		return nil, Unsupported
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, Destination
	}
	return &proxyConn{Conn: conn, reader: io.MultiReader(io.LimitReader(reader, int64(reader.Buffered())), conn)}, nil
}

type proxyConn struct {
	net.Conn
	reader io.Reader
}

func (c *proxyConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (c *proxyConn) CloseWrite() error {
	return closeWrite(c.Conn)
}
