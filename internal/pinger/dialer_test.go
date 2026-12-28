package pinger

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
)

func TestNewDialerRefusesALinkTheEngineChoiceCannotCarry(t *testing.T) {
	if fallback == nil || !hasLinkEngine("xray") {
		t.Skip("needs xray and the mihomo fallback")
	}
	cases := []struct {
		name, pinned, link string
		want               error
	}{
		{"unknown scheme", "", "nonsense://whatever", errUnsupportedLink},
		{"mihomo-only link pinned to xray", "xray", "tuic://uuid:auth@127.0.0.1:1#h", errNotCarried},
		{"xray-only link pinned to mihomo", "mihomo", "http://127.0.0.1:1", errNotCarried},
		{"engine nobody has", "nonesuch", "vless://49c8fb89-9418-4ff4-8505-7a2772fc4b71@127.0.0.1:1?type=tcp&security=tls", errNotCarried},
	}
	for _, c := range cases {
		d, err := NewDialer(context.Background(), c.pinned, c.link, nil)
		if d != nil {
			d.Release()
		}
		if !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
}

func TestNewDialerFindsAnEngineForHysteria2(t *testing.T) {
	if fallback == nil || !hasLinkEngine("xray") {
		t.Skip("needs xray and the mihomo fallback")
	}
	for query, engine := range map[string]string{
		"":                "xray",
		"insecure=1":      "mihomo",
		"mport=2000-3000": "mihomo",
		"obfs=gecko&insecure=1&obfs-password=fixture": "mihomo",
	} {
		d, err := NewDialer(context.Background(), "", "hy2://fixture@127.0.0.1:1?"+query, nil)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		d.Release()
		if d.Engine != engine {
			t.Errorf("%s: dialed on %s, want %s", query, d.Engine, engine)
		}
	}
}

func TestNewDialerCarriesALinkXrayRefusesOnMihomo(t *testing.T) {
	if fallback == nil || fallback.engine != "mihomo" || !hasLinkEngine("xray") {
		t.Skip("needs xray and the mihomo fallback")
	}
	h2Link := vmessLink(1, `"net":"h2","tls":"tls"`)

	d, err := NewDialer(context.Background(), "", h2Link, nil)
	if err != nil {
		t.Fatalf("unpinned: %v", err)
	}
	defer d.Release()
	if d.Engine != "mihomo" {
		t.Errorf("unpinned engine = %q, want mihomo", d.Engine)
	}

	if pinned, err := NewDialer(context.Background(), "xray", h2Link, nil); err == nil {
		pinned.Release()
		t.Error("a pinned xray dialer was built for a link xray refuses")
	}
}

func TestNewDialerKeepsASafetyRefusalOnXray(t *testing.T) {
	if fallback == nil || fallback.engine != "mihomo" || !hasLinkEngine("xray") {
		t.Skip("needs xray and the mihomo fallback")
	}
	d, err := NewDialer(context.Background(), "", "trojan://secret@127.0.0.1:1?security=tls&sni=a.example&allowInsecure=1", nil)
	if err == nil {
		d.Release()
		t.Fatalf("a dialer was built on %s for a link xray refuses for its safety", d.Engine)
	}
}

func TestAPanicOfAnEngineStaysInItsDialer(t *testing.T) {
	previous := linkEngines
	t.Cleanup(func() { linkEngines = previous })
	open := func(in string) (*Dialer, error) {
		linkEngines = []linkEngine{{
			engine: "test",
			match:  func(string, string) bool { return true },
			open: func(context.Context, string, SessionSettings, Way, bool) (dialFunc, func(), error) {
				conn := panickingConn{in: in}
				conn.panicIn("open")
				return func(context.Context, string, string) (net.Conn, error) {
					conn.panicIn("dial")
					near, far := net.Pipe()
					go func() { _, _ = io.Copy(far, far) }()
					return panickingConn{near, in}, nil
				}, func() { conn.panicIn("release") }, nil
			},
		}}
		return NewDialer(context.Background(), "", "any", nil)
	}
	for _, in := range []string{"open", "dial", "write", "read", "close", "release"} {
		dialer, err := open(in)
		if in == "open" {
			if dialer != nil || !errors.Is(err, ErrNotMeasured) {
				t.Errorf("open: %v, %v", dialer, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		failed := map[string]error{}
		conn, err := dialer.Dial(context.Background(), "tcp", "site.test:80")
		failed["dial"] = err
		if err == nil {
			_, failed["write"] = conn.Write([]byte("x"))
			if in != "write" {
				_, failed["read"] = conn.Read(make([]byte, 1))
			}
			failed["close"] = conn.Close()
		}
		dialer.Release()
		if in != "release" && !errors.Is(failed[in], ErrNotMeasured) {
			t.Errorf("%s: %v", in, failed)
		}
	}
}

// A download's end is told by the half that the server closes.
func TestADialersConnectionKeepsItsWriteHalf(t *testing.T) {
	closed := errors.New("the write half")
	if err := (caughtConn{halfCloser{closed: closed}}).CloseWrite(); !errors.Is(err, closed) {
		t.Errorf("closed %v", err)
	}
	if err := (caughtConn{panickingConn{}}).CloseWrite(); err != nil {
		t.Errorf("a connection without one: %v", err)
	}
}

type halfCloser struct {
	net.Conn
	closed error
}

func (c halfCloser) CloseWrite() error { return c.closed }
