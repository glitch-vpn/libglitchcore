package linkrelay

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
)

const maxSingleUseHandshakes = 16

var (
	// singleUseLifetime runs from the opening, and no client extends it.
	singleUseLifetime         = 10 * time.Second
	singleUseHandshakeTimeout = 2 * time.Second
	// carryWriteLimit bounds a write toward the server, and the answer. While
	// such a write waits, nobody reads whether the client is still there.
	carryWriteLimit = time.Second
)

// SingleUseInfo is a listener on 127.0.0.1 and its SOCKS5 login.
type SingleUseInfo struct {
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"pass"`
}

// OpenSingleUse opens a listener that carries one connection, to host and port
// alone, over what dial opens. The first client with the login takes it,
// whatever it asks for next. The SOCKS reply names a failed dial with the codes
// of ownTrafficReply.
func OpenSingleUse(host string, port uint16, dial func(context.Context) (net.Conn, error)) (SingleUseInfo, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return SingleUseInfo{}, fmt.Errorf("listen: %w", err)
	}
	s := &singleUse{
		login: newLogin(), listener: listener, host: host, port: port, dial: dial,
		handshakeTimeout: singleUseHandshakeTimeout, waiting: map[net.Conn]struct{}{},
	}
	expiry := time.AfterFunc(singleUseLifetime, s.close)
	go func() {
		s.serve()
		expiry.Stop()
	}()
	return SingleUseInfo{Port: listener.Addr().(*net.TCPAddr).Port, User: s.user, Password: s.password}, nil
}

type singleUse struct {
	login
	listener net.Listener
	host     string
	port     uint16
	dial     func(context.Context) (net.Conn, error)
	// handshakeTimeout is how long a client may take to log in.
	handshakeTimeout time.Duration

	mu      sync.Mutex
	waiting map[net.Conn]struct{} // not logged in yet; nil once the listener is closed
}

func (s *singleUse) serve() {
	defer s.close()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		if !s.admit(conn) {
			_ = conn.Close()
			continue
		}
		go s.handle(conn)
	}
}

func (s *singleUse) admit(client net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.waiting == nil || len(s.waiting) >= maxSingleUseHandshakes {
		return false
	}
	s.waiting[client] = struct{}{}
	return true
}

func (s *singleUse) leave(client net.Conn) {
	s.mu.Lock()
	delete(s.waiting, client)
	s.mu.Unlock()
	_ = client.Close()
}

// take closes the listener and every other client. It is false for a client
// that came second or too late.
func (s *singleUse) take(client net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, waits := s.waiting[client]; !waits {
		return false
	}
	delete(s.waiting, client)
	s.closeLocked()
	return true
}

func (s *singleUse) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
}

func (s *singleUse) closeLocked() {
	_ = s.listener.Close()
	for client := range s.waiting {
		_ = client.Close()
	}
	s.waiting = nil
}

func (s *singleUse) handle(client net.Conn) {
	defer s.leave(client)
	_ = client.SetDeadline(time.Now().Add(s.handshakeTimeout))
	if s.authenticate(client) != nil || !s.take(client) {
		return
	}
	target, err := readConnectTarget(client)
	if err != nil {
		return
	}
	if !s.serves(target) {
		reply(client, replyGeneralFailure)
		return
	}
	_ = client.SetDeadline(time.Time{})
	Carry(context.Background(), client, s.dial, func(err error) {
		code := byte(replySucceeded)
		if err != nil {
			code = ownTrafficReply(owntraffic.Reason(err))
		}
		reply(client, code)
	})
}

func (s *singleUse) serves(target string) bool {
	host, port, err := net.SplitHostPort(target)
	if err != nil || port != strconv.Itoa(int(s.port)) {
		return false
	}
	if address, err := netip.ParseAddr(s.host); err == nil {
		asked, err := netip.ParseAddr(host)
		return err == nil && asked.Unmap() == address.Unmap()
	}
	return strings.EqualFold(host, s.host)
}

// Carry dials for client, answers it and copies both ways until either
// connection ends, ctx does or the client writes before its answer. Both are
// closed when it returns, and it leaves no half open. Unless the server closed
// first, what is still queued toward it is dropped.
func Carry(ctx context.Context, client net.Conn, dial func(context.Context) (net.Conn, error), answer func(error)) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	answered := make(chan net.Conn, 1)
	clientGone := make(chan struct{})
	go func() {
		defer close(clientGone)
		defer cancel()
		first := make([]byte, 4<<10)
		n, err := client.Read(first)
		if err != nil {
			return
		}
		select {
		case server := <-answered:
			toServer := limitedWriter{server}
			if _, err := toServer.Write(first[:n]); err == nil {
				_, _ = io.Copy(toServer, client)
			}
		default:
		}
	}()
	defer func() {
		_ = client.Close()
		<-clientGone
	}()

	server, err := dial(ctx)
	if server != nil {
		defer server.Close()
	}
	if err == nil {
		err = ctx.Err()
	}
	_ = client.SetWriteDeadline(time.Now().Add(carryWriteLimit))
	if err != nil {
		if server != nil {
			drop(server)
		}
		answer(err)
		return
	}
	defer context.AfterFunc(ctx, func() {
		drop(server)
		_ = client.Close()
	})()
	// Before the answer, or the client's first bytes after it would count as
	// written too early.
	answered <- server
	answer(nil)
	_ = client.SetWriteDeadline(time.Time{})
	if _, err := io.Copy(client, server); err != nil || ctx.Err() != nil {
		drop(server)
	}
}

// drop closes conn with a reset: after a plain close the system goes on sending
// what is queued.
func drop(conn net.Conn) {
	if socket, ok := conn.(interface{ SetLinger(seconds int) error }); ok {
		_ = socket.SetLinger(0)
	}
	_ = conn.Close()
}

type limitedWriter struct{ net.Conn }

func (w limitedWriter) Write(p []byte) (int, error) {
	_ = w.SetWriteDeadline(time.Now().Add(carryWriteLimit))
	return w.Conn.Write(p)
}
