package linkrelay

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
)

func shortenSingleUse(t *testing.T, lifetime, handshake time.Duration) {
	t.Helper()
	previousLifetime, previousHandshake := singleUseLifetime, singleUseHandshakeTimeout
	singleUseLifetime, singleUseHandshakeTimeout = lifetime, handshake
	t.Cleanup(func() { singleUseLifetime, singleUseHandshakeTimeout = previousLifetime, previousHandshake })
}

// openSingleUse serves panel.test:443 with dial, and counts the dials.
func openSingleUse(t *testing.T, dial func(context.Context) (net.Conn, error)) (*fakeLink, chan struct{}) {
	t.Helper()
	dialed := make(chan struct{}, maxSingleUseHandshakes)
	info, err := OpenSingleUse("panel.test", 443, func(ctx context.Context) (net.Conn, error) {
		dialed <- struct{}{}
		return dial(ctx)
	})
	if err != nil {
		t.Fatal(err)
	}
	return &fakeLink{info: Info{Port: info.Port, User: info.User, Password: info.Password}}, dialed
}

func dialOnce(target string) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) { return dialTo(target)(ctx, "") }
}

func askFor(t *testing.T, conn net.Conn, host string, port int) {
	t.Helper()
	request := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	if _, err := conn.Write(append(request, byte(port>>8), byte(port))); err != nil {
		t.Fatal(err)
	}
}

func requireClosed(t *testing.T, conn net.Conn, what string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := io.Copy(io.Discard, conn)
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatalf("%s stayed open", what)
	}
}

func requireNoListener(t *testing.T, link *fakeLink) {
	t.Helper()
	if conn, err := net.DialTimeout("tcp", link.address(), time.Second); err == nil {
		requireClosed(t, conn, "a late client")
		conn.Close()
	}
}

func requireNoDial(t *testing.T, dialed chan struct{}) {
	t.Helper()
	select {
	case <-dialed:
		t.Fatal("a refused client was dialed for")
	default:
	}
}

func TestSingleUseCarriesTheFirstLoginAndClosesTheRest(t *testing.T) {
	link, dialed := openSingleUse(t, dialOnce(echoServer(t)))
	silent := link.rawClient(t)
	conn := link.connectTo(t, "Panel.Test", 443)
	requireClosed(t, silent, "a client without the login")
	requireNoListener(t, link)
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, conn, 5); string(got) != "hello" {
		t.Fatalf("carried %q", got)
	}
	if len(dialed) != 1 {
		t.Fatalf("%d dials, want 1", len(dialed))
	}
}

func TestSingleUseRefusesASecondLogin(t *testing.T) {
	link, dialed := openSingleUse(t, dialOnce(echoServer(t)))
	second := link.rawClient(t)
	_, _ = second.Write([]byte{5, 1, 2})
	readN(t, second, 2)
	link.loggedIn(t)
	login := append([]byte{1, byte(len(link.info.User))}, link.info.User...)
	login = append(append(login, byte(len(link.info.Password))), link.info.Password...)
	_, _ = second.Write(login)
	requireClosed(t, second, "a second client with the login")
	requireNoDial(t, dialed)
}

func TestSingleUseIsNotTakenByAWrongLogin(t *testing.T) {
	link, _ := openSingleUse(t, dialOnce(echoServer(t)))
	stranger := link.rawClient(t)
	_, _ = stranger.Write([]byte{5, 1, 2})
	readN(t, stranger, 2)
	_, _ = stranger.Write([]byte{1, 1, 'x', 1, 'y'})
	if got := readN(t, stranger, 2); got[1] == authSucceeded {
		t.Fatal("a wrong login was admitted")
	}
	requireClosed(t, stranger, "a client with a wrong login")
	link.connectTo(t, "panel.test", 443)
}

func TestSingleUseEndsWithAnotherTarget(t *testing.T) {
	for name, target := range map[string]struct {
		host string
		port int
	}{
		"host": {"other.test", 443},
		"port": {"panel.test", 80},
	} {
		t.Run(name, func(t *testing.T) {
			link, dialed := openSingleUse(t, dialOnce(echoServer(t)))
			conn := link.loggedIn(t)
			askFor(t, conn, target.host, target.port)
			if got := readN(t, conn, 10); got[1] == replySucceeded {
				t.Fatal("another target was served")
			}
			requireClosed(t, conn, "the client")
			requireNoListener(t, link)
			requireNoDial(t, dialed)
		})
	}
}

func TestSingleUseServesAnAddressHoweverItIsWritten(t *testing.T) {
	s := &singleUse{host: "2001:DB8:0::1", port: 443}
	if !s.serves("[2001:db8::1]:443") || s.serves("[2001:db8::2]:443") || s.serves("panel.test:443") {
		t.Fatal("an address is compared as text")
	}
}

func TestSilentClientsNeitherTakeNorProlongSingleUse(t *testing.T) {
	const lifetime = 2 * time.Second
	shortenSingleUse(t, lifetime, 500*time.Millisecond)
	link, dialed := openSingleUse(t, dialOnce(echoServer(t)))
	opened := time.Now()
	silent := make([]net.Conn, maxSingleUseHandshakes)
	for i := range silent {
		silent[i] = link.rawClient(t)
	}
	requireClosed(t, link.rawClient(t), "a client past the limit")
	for _, conn := range silent {
		requireClosed(t, conn, "a silent client")
	}
	if passed := time.Since(opened); passed >= lifetime {
		t.Fatalf("silent clients held their places for %s", passed)
	}
	late := link.rawClient(t)
	_, _ = late.Write([]byte{5, 1, 2})
	readN(t, late, 2)
	time.Sleep(time.Until(opened.Add(lifetime + 50*time.Millisecond)))
	requireNoListener(t, link)
	requireNoDial(t, dialed)
}

func TestSingleUseClosesAWaitingClientAtItsEnd(t *testing.T) {
	shortenSingleUse(t, 100*time.Millisecond, time.Minute)
	link, _ := openSingleUse(t, dialOnce(echoServer(t)))
	requireClosed(t, link.rawClient(t), "a client past the lifetime")
	requireNoListener(t, link)
}

func TestSingleUseNamesAFailedDial(t *testing.T) {
	link, _ := openSingleUse(t, func(context.Context) (net.Conn, error) { return nil, owntraffic.AddressRejected })
	conn := link.loggedIn(t)
	askFor(t, conn, "panel.test", 443)
	if got := readN(t, conn, 10); got[1] != ownTrafficReply(owntraffic.AddressRejected) {
		t.Fatalf("reply %#x", got[1])
	}
	requireClosed(t, conn, "the client")
}

// carried runs Carry between two TCP connections and gives their far ends.
func carried(t *testing.T, ctx context.Context) (client, server net.Conn, done chan struct{}) {
	t.Helper()
	near, client := tcpPair(t)
	outbound, server := tcpPair(t)
	done = make(chan struct{})
	answered := make(chan struct{})
	go func() {
		defer close(done)
		Carry(ctx, near, func(context.Context) (net.Conn, error) { return outbound, nil }, func(error) { close(answered) })
	}()
	<-answered
	return client, server, done
}

func tcpPair(t *testing.T) (accepted, dialed net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if dialed, err = net.Dial("tcp4", listener.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if accepted, err = listener.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { accepted.Close(); dialed.Close() })
	return accepted, dialed
}

func requireDone(t *testing.T, done <-chan struct{}, limit time.Duration) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("still carrying after %s", limit)
	}
}

func TestCarryEndsBothWithEither(t *testing.T) {
	for name, end := range map[string]func(cancel context.CancelFunc, client, server net.Conn){
		"client":  func(_ context.CancelFunc, client, _ net.Conn) { client.Close() },
		"server":  func(_ context.CancelFunc, _, server net.Conn) { server.Close() },
		"context": func(cancel context.CancelFunc, _, _ net.Conn) { cancel() },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			client, server, done := carried(t, ctx)
			end(cancel, client, server)
			requireDone(t, done, time.Second)
			if name != "client" {
				requireClosed(t, client, "the client's connection")
			}
			if name != "server" {
				requireClosed(t, server, "the server's connection")
			}
		})
	}
}

func TestCarryDropsWhatIsQueuedUnlessTheServerClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		end     func(cancel context.CancelFunc, client, server net.Conn)
		dropped bool
	}{
		"context": {func(cancel context.CancelFunc, _, _ net.Conn) { cancel() }, true},
		"client":  {func(_ context.CancelFunc, client, _ net.Conn) { client.Close() }, true},
		"server":  {func(_ context.CancelFunc, _, server net.Conn) { _ = server.(*net.TCPConn).CloseWrite() }, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			client, server, done := carried(t, ctx)
			sent := bytes.Repeat([]byte{1}, 1000)
			if _, err := client.Write(sent); err != nil {
				t.Fatal(err)
			}
			_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(server, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			tc.end(cancel, client, server)
			requireDone(t, done, time.Second)
			rest, err := io.ReadAll(server)
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				t.Fatal("the server's connection stayed open")
			}
			if tc.dropped && err == nil {
				t.Fatalf("closed gracefully, after %d more bytes", len(rest))
			}
			if !tc.dropped && (err != nil || len(rest) != len(sent)-1) {
				t.Fatalf("the server read %d more bytes, %v", len(rest), err)
			}
		})
	}
}

func TestCarryEndsWithAPeerThatStoppedReading(t *testing.T) {
	flood := func(conn net.Conn) {
		block := bytes.Repeat([]byte{1}, 1<<20)
		for {
			if _, err := conn.Write(block); err != nil {
				return
			}
		}
	}
	t.Run("the client leaves an answer unread", func(t *testing.T) {
		client, server, done := carried(t, context.Background())
		go flood(server)
		time.Sleep(200 * time.Millisecond)
		client.Close()
		requireDone(t, done, time.Second)
	})
	t.Run("the server reads nothing", func(t *testing.T) {
		client, _, done := carried(t, context.Background())
		go flood(client)
		requireDone(t, done, carryWriteLimit+2*time.Second)
	})
}

func TestCarryEndsBeforeItsAnswer(t *testing.T) {
	for name, act := range map[string]func(client net.Conn){
		"with a client that left":       func(client net.Conn) { client.Close() },
		"with a byte before the answer": func(client net.Conn) { _, _ = client.Write([]byte{1}) },
	} {
		t.Run(name, func(t *testing.T) {
			near, client := tcpPair(t)
			dialing, done := make(chan struct{}), make(chan struct{})
			var answer error
			go func() {
				defer close(done)
				Carry(context.Background(), near, func(ctx context.Context) (net.Conn, error) {
					close(dialing)
					<-ctx.Done()
					return nil, ctx.Err()
				}, func(err error) { answer = err })
			}()
			<-dialing
			act(client)
			requireDone(t, done, time.Second)
			if owntraffic.Reason(answer) != owntraffic.Stale {
				t.Fatalf("answered %v", answer)
			}
		})
	}
}

func TestCarryClosesAConnectionDialedTooLate(t *testing.T) {
	near, client := tcpPair(t)
	outbound, server := tcpPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	Carry(ctx, near, func(context.Context) (net.Conn, error) {
		cancel()
		return outbound, nil
	}, func(err error) {
		if err == nil {
			t.Error("a pass that had ended was granted")
		}
	})
	requireClosed(t, client, "the client's connection")
	requireClosed(t, server, "the server's connection")
}
