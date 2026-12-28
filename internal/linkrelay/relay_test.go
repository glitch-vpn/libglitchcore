package linkrelay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xproxy "golang.org/x/net/proxy"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

type fakeLink struct {
	info         Info
	dialed       chan string
	released     atomic.Int32
	releasedDone chan struct{}
}

func TestOwnTrafficUnauthenticatedClientCannotKeepLeaseAlive(t *testing.T) {
	session := owntraffic.NewSession()
	defer session.Close()
	var released atomic.Int32
	info, err := startRelay(session.Context(), &pinger.Dialer{
		Engine: "fixture",
		Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Error("unauthenticated client attempted a dial")
			return nil, owntraffic.InvalidPolicy
		},
		Release: func() { released.Add(1) },
	}, Request{}, func(owntraffic.Failure) { t.Error("unauthenticated client affected path state") })
	if err != nil {
		t.Fatal(err)
	}
	defer Close(info.ID)
	link := &fakeLink{info: info}
	conn := link.rawClient(t)
	_, _ = conn.Write([]byte{5, 1, 2})
	if got := readN(t, conn, 2); got[1] != 2 {
		t.Fatalf("method answer = %v", got)
	}
	expireTestRelay(t, link.registered(t))
	var timeout net.Error
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatalf("idle lease kept an unauthenticated connection: %v", err)
	}
	if released.Load() != 1 {
		t.Fatalf("released %d times", released.Load())
	}
}

func TestOwnTrafficBoundsConcurrentClients(t *testing.T) {
	info, err := startRelay(t.Context(), &pinger.Dialer{
		Engine: "fixture",
		Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Error("client dialed before CONNECT")
			return nil, owntraffic.InvalidPolicy
		},
		Release: func() {},
	}, Request{}, func(owntraffic.Failure) {})
	if err != nil {
		t.Fatal(err)
	}
	defer Close(info.ID)
	link := &fakeLink{info: info}
	for range maxManagedClients {
		link.loggedIn(t)
	}
	extra := link.rawClient(t)
	_, _ = extra.Write([]byte{5, 1, 2})
	if n, err := extra.Read(make([]byte, 2)); n != 0 || err == nil {
		t.Fatal("relay accepted a client above its connection cap")
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("relay left an excess client waiting")
	}
}

func TestOwnTrafficRelayDialCapReportsUnavailable(t *testing.T) {
	observed := make(chan owntraffic.Failure, 1)
	info, err := startRelay(t.Context(), &pinger.Dialer{
		Engine: "fixture",
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, owntraffic.Stale
		},
		Release: func() {},
	}, Request{TimeoutMs: 20}, func(reason owntraffic.Failure) { observed <- reason })
	if err != nil {
		t.Fatal(err)
	}
	defer Close(info.ID)
	client := (&fakeLink{info: info}).loggedIn(t)
	_, _ = client.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 1, 187})
	if got := readN(t, client, 10); got[1] != 0x81 {
		t.Fatalf("dial cap wire reply = %x", got[1])
	}
	if reason := <-observed; reason != owntraffic.Unavailable {
		t.Fatalf("dial cap observed %v", reason)
	}
}

// openFake starts a relay whose outbound dial runs dial, and closes it with the test.
func openFake(t *testing.T, req Request, dial func(ctx context.Context, addr string) (net.Conn, error)) *fakeLink {
	t.Helper()
	link := &fakeLink{dialed: make(chan string, 16), releasedDone: make(chan struct{})}
	dialer := &pinger.Dialer{
		Engine: "fake",
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			link.dialed <- addr
			return dial(ctx, addr)
		},
		Release: func() {
			if link.released.Add(1) == 1 {
				close(link.releasedDone)
			}
		},
	}
	info, err := startRelay(context.Background(), dialer, req, nil)
	if err != nil {
		t.Fatal(err)
	}
	link.info = info
	t.Cleanup(func() { Close(info.ID) })
	return link
}

func echoServer(t *testing.T) string {
	t.Helper()
	return serve(t, func(conn net.Conn) { _, _ = io.Copy(conn, conn) })
}

func serve(t *testing.T, handle func(conn net.Conn)) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				handle(conn)
			}()
		}
	}()
	return listener.Addr().String()
}

func dialTo(target string) func(ctx context.Context, _ string) (net.Conn, error) {
	return func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", target)
	}
}

// withoutHalfClose hides a connection's CloseWrite, as xray's connections have none.
type withoutHalfClose struct{ net.Conn }

func (l *fakeLink) address() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(l.info.Port))
}

func (l *fakeLink) registered(t *testing.T) *relay {
	t.Helper()
	registryMu.Lock()
	r := relays[l.info.ID]
	registryMu.Unlock()
	if r == nil {
		t.Fatal("relay is missing from the registry")
	}
	return r
}

func (l *fakeLink) socks(user, password string) (xproxy.Dialer, error) {
	return xproxy.SOCKS5("tcp", l.address(), &xproxy.Auth{User: user, Password: password}, xproxy.Direct)
}

func (l *fakeLink) rawClient(t *testing.T) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", l.address(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn
}

func readN(t *testing.T, conn net.Conn, n int) []byte {
	t.Helper()
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read %d bytes: %v", n, err)
	}
	return buf
}

// loggedIn is a raw client past the method and login steps.
func (l *fakeLink) loggedIn(t *testing.T) net.Conn {
	t.Helper()
	conn := l.rawClient(t)
	_, _ = conn.Write([]byte{5, 1, 2})
	if got := readN(t, conn, 2); got[1] != 2 {
		t.Fatalf("method answer = %v", got)
	}
	login := []byte{1, byte(len(l.info.User))}
	login = append(login, l.info.User...)
	login = append(login, byte(len(l.info.Password)))
	login = append(login, l.info.Password...)
	_, _ = conn.Write(login)
	if got := readN(t, conn, 2); got[1] != 0 {
		t.Fatalf("login answer = %v", got)
	}
	return conn
}

// connectTo is a raw client's CONNECT to a name, answered with success.
func (l *fakeLink) connectTo(t *testing.T, host string, port int) net.Conn {
	t.Helper()
	conn := l.loggedIn(t)
	request := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	request = append(request, byte(port>>8), byte(port))
	_, _ = conn.Write(request)
	if got := readN(t, conn, 10); got[1] != replySucceeded {
		t.Fatalf("CONNECT answer = %v", got)
	}
	return conn
}

func TestRelayCarriesAConnectionForAClientWithTheLogin(t *testing.T) {
	link := openFake(t, Request{}, dialTo(echoServer(t)))

	dialer, err := link.socks(link.info.User, link.info.Password)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", "named.example:8443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, conn, 4); string(got) != "ping" {
		t.Errorf("echo = %q", got)
	}
	if got := <-link.dialed; got != "named.example:8443" {
		t.Errorf("the link dialled %q, want the name as the client sent it", got)
	}
}

func TestRelayAnswersARefusedClientBeforeItDialsAnything(t *testing.T) {
	link := openFake(t, Request{}, dialTo(echoServer(t)))

	t.Run("no login method offered", func(t *testing.T) {
		conn := link.rawClient(t)
		_, _ = conn.Write([]byte{5, 1, 0})
		if got := readN(t, conn, 2); got[1] != 0xFF {
			t.Errorf("answer = %v, want no acceptable method", got)
		}
	})
	t.Run("wrong password", func(t *testing.T) {
		dialer, err := link.socks(link.info.User, "wrong")
		if err != nil {
			t.Fatal(err)
		}
		if conn, err := dialer.Dial("tcp", "named.example:80"); err == nil {
			conn.Close()
			t.Error("a client with the wrong password was carried")
		}
	})
	t.Run("a name that is not one", func(t *testing.T) {
		conn := link.loggedIn(t)
		_, _ = conn.Write([]byte{5, 1, 0, 3, 3, 'a', ' ', 'b', 0, 80})
		if got := readN(t, conn, 10); got[1] == 0 {
			t.Errorf("answer = %v, want a failure", got)
		}
	})
	t.Run("port zero", func(t *testing.T) {
		conn := link.loggedIn(t)
		_, _ = conn.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 0})
		if got := readN(t, conn, 10); got[1] == 0 {
			t.Errorf("answer = %v, want a failure", got)
		}
	})

	select {
	case addr := <-link.dialed:
		t.Errorf("a refused client made the link dial %q", addr)
	default:
	}
}

func TestRelayRefusesEveryCommandButConnect(t *testing.T) {
	link := openFake(t, Request{}, dialTo(echoServer(t)))
	for name, command := range map[string]byte{"bind": 2, "udp associate": 3} {
		conn := link.loggedIn(t)
		_, _ = conn.Write([]byte{5, command, 0, 1, 127, 0, 0, 1, 0, 80})
		if got := readN(t, conn, 10); got[1] != replyCommandNotSupported {
			t.Errorf("%s: answer = %v, want command not supported", name, got)
		}
	}
}

func TestRelayReadsWholeRequestBeforeRefusing(t *testing.T) {
	for _, tt := range []struct {
		name  string
		frame []byte
		code  byte
	}{
		{"invalid name", []byte{5, 1, 0, 3, 3, 'a', ' ', 'b', 0, 80}, replyGeneralFailure},
		{"bind", []byte{5, 2, 0, 1, 127, 0, 0, 1, 0, 80}, replyCommandNotSupported},
		{"udp associate", []byte{5, 3, 0, 1, 127, 0, 0, 1, 0, 80}, replyCommandNotSupported},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn := &socksFrameConn{request: bytes.NewReader(tt.frame)}
			if target, err := readConnectTarget(conn); target != "" || !errors.Is(err, errRefused) {
				t.Fatalf("target = %q, error = %v", target, err)
			}
			if conn.reply.Len() != 10 || conn.reply.Bytes()[1] != tt.code || conn.unreadAtReply != 0 {
				t.Fatalf("reply = %x, unread request bytes = %d", conn.reply.Bytes(), conn.unreadAtReply)
			}
		})
	}
}

type socksFrameConn struct {
	net.Conn
	request       *bytes.Reader
	reply         bytes.Buffer
	unreadAtReply int
}

func (c *socksFrameConn) Read(p []byte) (int, error) { return c.request.Read(p) }

func (c *socksFrameConn) Write(p []byte) (int, error) {
	c.unreadAtReply = c.request.Len()
	return c.reply.Write(p)
}

func TestRelayAnswersAFailedDialWithoutTheEnginesText(t *testing.T) {
	failing := errors.New("vless://secret-uuid@server.example:443 refused")
	link := openFake(t, Request{TimeoutMs: 100}, func(ctx context.Context, addr string) (net.Conn, error) {
		if addr == "slow.example:80" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return nil, failing
	})

	for addr, want := range map[string]byte{"down.example:80": replyGeneralFailure, "slow.example:80": replyHostUnreachable} {
		conn := link.loggedIn(t)
		host, port, _ := net.SplitHostPort(addr)
		portNumber, _ := strconv.Atoi(port)
		request := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
		request = append(request, byte(portNumber>>8), byte(portNumber))
		_, _ = conn.Write(request)
		got := readN(t, conn, 10)
		if got[1] != want {
			t.Errorf("%s: reply code = %d, want %d", addr, got[1], want)
		}
	}
}

func TestRelayCloseEndsLiveConnectionsAndReleasesTheLinkOnce(t *testing.T) {
	link := openFake(t, Request{}, dialTo(echoServer(t)))
	conn := link.connectTo(t, "named.example", 80)
	closedRelay := link.registered(t)

	var closing sync.WaitGroup
	for range 3 {
		closing.Add(1)
		go func() {
			defer closing.Done()
			Close(link.info.ID)
			if n := link.released.Load(); n != 1 {
				t.Errorf("Close returned with the link released %d times, want 1", n)
			}
		}()
	}
	closing.Wait()

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Read(make([]byte, 1))
	var timeout net.Error
	if err == nil || (errors.As(err, &timeout) && timeout.Timeout()) {
		t.Errorf("the connection survived the relay: %v", err)
	}
	// A dial proves nothing: WSL's mirrored-mode loopback completes a connect to a
	// port with no listener behind it. The listener says whether it is closed.
	_ = closedRelay.listener.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
	if _, err := closedRelay.listener.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the listener still accepts: Accept returned %v", err)
	}
	if n := link.released.Load(); n != 1 {
		t.Errorf("the link was released %d times, want 1", n)
	}
}

func expireTestRelay(t *testing.T, r *relay) {
	t.Helper()
	r.mu.Lock()
	if r.idleAt.IsZero() {
		r.mu.Unlock()
		t.Fatal("relay did not arm idle expiry")
	}
	r.idleAt = time.Now()
	r.mu.Unlock()
	r.expireIdle()
}

func waitForRelayEvent(t *testing.T, done <-chan struct{}, event string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", event)
	}
}

func waitForRelayHandlers(t *testing.T, r *relay) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		r.handlers.Wait()
		close(done)
	}()
	waitForRelayEvent(t, done, "relay handlers to finish")
}

func TestRelayClosesItselfAfterItsLastConnectionEnds(t *testing.T) {
	link := openFake(t, Request{}, dialTo(echoServer(t)))
	held := link.connectTo(t, "named.example", 80)
	r := link.registered(t)
	r.expireIdle()
	if n := link.released.Load(); n != 0 {
		t.Fatalf("the relay closed with a connection open (released %d)", n)
	}

	_ = held.Close()
	waitForRelayHandlers(t, r)
	expireTestRelay(t, r)
	registryMu.Lock()
	_, listed := relays[link.info.ID]
	registryMu.Unlock()
	if listed || link.released.Load() != 1 {
		t.Errorf("after idle expiry: listed = %t, released = %d", listed, link.released.Load())
	}
}

func TestRelayClosesWhenNothingEverConnects(t *testing.T) {
	previous := idleUnit
	idleUnit = 50 * time.Millisecond
	t.Cleanup(func() { idleUnit = previous })
	link := openFake(t, Request{IdleSec: 2}, dialTo(echoServer(t)))
	waitForRelayEvent(t, link.releasedDone, "an unused relay to release its link")
}

func TestRelayClosesAClientThatOutlivesItsServer(t *testing.T) {
	previous := lingerTimeout
	lingerTimeout = 100 * time.Millisecond
	t.Cleanup(func() { lingerTimeout = previous })
	server := serve(t, func(conn net.Conn) { _, _ = conn.Write([]byte("done")) })
	link := openFake(t, Request{}, dialTo(server))
	conn := link.connectTo(t, "named.example", 80)

	if got := readN(t, conn, 4); string(got) != "done" {
		t.Fatalf("answer = %q", got)
	}
	r := link.registered(t)
	waitForRelayHandlers(t, r)
	expireTestRelay(t, r)
	waitForRelayEvent(t, link.releasedDone, "the relay to release after closing its last client")
}

func TestRelayKeepsTheAnswerComingAfterAClientHalfClose(t *testing.T) {
	for name, hasHalfClose := range map[string]bool{
		"a connection with a half-close": true,
		"a connection without":           false,
	} {
		t.Run(name, func(t *testing.T) {
			clientFinished := make(chan struct{})
			server := serve(t, func(conn net.Conn) {
				if _, err := io.ReadFull(conn, make([]byte, 3)); err != nil {
					return
				}
				if hasHalfClose {
					// The server replies only after the relay forwards the EOF.
					if _, err := io.Copy(io.Discard, conn); err != nil {
						return
					}
				} else {
					select {
					case <-clientFinished:
					case <-t.Context().Done():
						return
					}
				}
				_, _ = conn.Write([]byte("answer"))
			})
			link := openFake(t, Request{IdleSec: 600}, func(ctx context.Context, _ string) (net.Conn, error) {
				conn, err := dialTo(server)(ctx, "")
				if err != nil {
					return nil, err
				}
				if !hasHalfClose {
					return withoutHalfClose{conn}, nil
				}
				return conn, nil
			})
			conn := link.connectTo(t, "named.example", 80)
			if _, err := conn.Write([]byte("req")); err != nil {
				t.Fatal(err)
			}
			if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			close(clientFinished)

			if got := readN(t, conn, 6); string(got) != "answer" {
				t.Errorf("answer = %q", got)
			}
		})
	}
}

func TestStartRefusesBeyondTheLimitAndReleasesTheLink(t *testing.T) {
	for range maxRelays {
		openFake(t, Request{}, dialTo(echoServer(t)))
	}
	var released atomic.Int32
	extra := &pinger.Dialer{Engine: "fake", Release: func() { released.Add(1) }}
	if _, err := startRelay(context.Background(), extra, Request{}, nil); !errors.Is(err, errTooManyRelays) {
		t.Fatalf("err = %v, want %v", err, errTooManyRelays)
	}
	if released.Load() != 1 {
		t.Errorf("the refused link was released %d times, want 1", released.Load())
	}
}

func TestEachRelayHasItsOwnPortAndLogin(t *testing.T) {
	seen := map[string]bool{}
	for range 4 {
		link := openFake(t, Request{}, dialTo(echoServer(t)))
		for _, value := range []string{link.info.ID, link.info.User, link.info.Password, strconv.Itoa(link.info.Port)} {
			if seen[value] {
				t.Errorf("%q was given to two relays", value)
			}
			seen[value] = true
		}
	}
}

func TestOpenRefusesWhatNoEngineCarries(t *testing.T) {
	for name, req := range map[string]Request{
		"empty":          {},
		"blank":          {Link: "  \n"},
		"unknown scheme": {Link: "nonsense://whatever"},
	} {
		if info, err := Open(context.Background(), req, nil); err == nil {
			Close(info.ID)
			t.Errorf("%s: a relay was opened", name)
		}
	}
}

// Any program can connect to the port.
func TestClientsWithoutTheLoginAreBoundedAndKeepNobodyOut(t *testing.T) {
	link := openFake(t, Request{}, dialTo(echoServer(t)))
	served := link.connectTo(t, "a.test", 443)
	oldest := link.rawClient(t)
	_, _ = oldest.Write([]byte{5, 1, 2})
	readN(t, oldest, 2) // it waits by now
	for range maxWaitingClients {
		link.rawClient(t)
	}
	if n, err := oldest.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the oldest of too many clients stays: read %d, %v", n, err)
	}
	r := link.registered(t)
	for range 4 * maxWaitingClients {
		link.rawClient(t)
	}
	late := link.connectTo(t, "b.test", 443)
	for _, conn := range []net.Conn{served, late} {
		_, _ = conn.Write([]byte("x"))
		readN(t, conn, 1)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.waiting) > maxWaitingClients || r.activeCount != 2 {
		t.Errorf("%d wait, %d are served", len(r.waiting), r.activeCount)
	}
}

func TestAClientWithoutTheLoginDoesNotKeepARelayOpen(t *testing.T) {
	link := openFake(t, Request{}, dialTo(echoServer(t)))
	stranger := link.rawClient(t)
	_, _ = stranger.Write([]byte{5, 1, 2})
	readN(t, stranger, 2)
	expireTestRelay(t, link.registered(t))
	waitForRelayEvent(t, link.releasedDone, "a relay with a stranger alone to release its link")
}

func TestWaitReturnsOnceTheLinkIsReleased(t *testing.T) {
	Wait("no such relay")
	releasing, release := make(chan struct{}), make(chan struct{})
	ctx, end := context.WithCancel(context.Background())
	info, err := startRelay(ctx, &pinger.Dialer{Engine: "fake", Release: func() { close(releasing); <-release }}, Request{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	waited := make(chan struct{})
	go func() { Wait(info.ID); close(waited) }()
	select {
	case <-waited:
		t.Fatal("did not wait for an open relay")
	case <-time.After(50 * time.Millisecond):
	}
	end()
	<-releasing
	select {
	case <-waited:
		t.Fatal("returned before the link was released")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-waited
}

func TestALinkOutlivesTheFirstOfItsConnections(t *testing.T) {
	link := openFake(t, Request{}, dialTo(echoServer(t)))
	first, second := link.connectTo(t, "a.test", 443), link.connectTo(t, "b.test", 443)
	for _, conn := range []net.Conn{first, second} {
		if _, err := conn.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		readN(t, conn, 1)
	}
	first.Close()
	if _, err := second.Write([]byte("y")); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, second, 1); string(got) != "y" || link.released.Load() != 0 {
		t.Errorf("read %q, released %d times", got, link.released.Load())
	}
}
