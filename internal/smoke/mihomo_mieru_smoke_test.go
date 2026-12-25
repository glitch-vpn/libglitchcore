//go:build integration && !no_mihomo && !no_xray

package smoke

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/appctl"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func TestSmoke_MihomoMieru(t *testing.T) {
	for _, transport := range []string{"TCP", "UDP"} {
		t.Run(transport, func(t *testing.T) {
			port := freePort(t)
			in, err := inbound.NewMieru(&inbound.MieruOption{BaseOption: inboundOn("mieru", port), Transport: transport, Users: map[string]string{"alice": "pw"}})
			if err != nil {
				t.Fatal(err)
			}
			server := listenInbound(t, in)
			link := fmt.Sprintf("mierus://alice:pw@127.0.0.1?profile=example&port=%d&port=%d&protocol=%s&protocol=UDP", port, freePort(t), transport)
			profile, err := appctl.URLToClientProfile(link)
			if err != nil {
				t.Fatal("invalid fixture")
			}
			standard, err := appctl.ClientConfigToURL(&pb.ClientConfig{Profiles: []*pb.ClientProfile{profile}})
			if err != nil {
				t.Fatal(err)
			}
			got := pinger.Measure(pinger.Request{Links: []string{standard + "#display"}, ProbeURL: echoBody(t, "x").URL, TimeoutMs: 5000})
			if len(got) != 1 || !got[0].Alive || got[0].Engine != "mihomo" {
				t.Errorf("standard link: %+v", got)
			}
			proxy, err := mihomoconfig.OpenProxy(link, "")
			if err != nil {
				t.Fatal(err)
			}
			defer proxy.Close()
			echo := udpEchoServer(t)
			packets, err := proxy.ListenPacketContext(t.Context(), &C.Metadata{NetWork: C.UDP, DstIP: echo.AddrPort().Addr(), DstPort: uint16(echo.Port)})
			if err != nil {
				t.Fatal(err)
			}
			defer packets.Close()
			_ = packets.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := packets.WriteTo([]byte("ping"), echo); err != nil {
				t.Error(err)
			}
			if n, _, err := packets.ReadFrom(make([]byte, 64)); err != nil || n == 0 {
				t.Errorf("a datagram through the server: %v", err)
			}
			assertSessionThrough(t, protocolSession{
				engine: "mihomo", protocol: "mieru", name: "example", port: port, link: link,
				reached: server.reached, pingEngine: "mihomo", wrongCredentialLink: strings.Replace(link, ":pw@", ":bad@", 1),
			})
		})
	}
}

func TestSmoke_MihomoMieruSilentServer(t *testing.T) {
	peer, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	link := fmt.Sprintf("mierus://alice:pw@127.0.0.1?profile=test&port=%d&protocol=TCP", peer.Addr().(*net.TCPAddr).Port)
	started := time.Now()
	got := pinger.Measure(pinger.Request{Links: []string{link}, ProbeURL: "http://target.test/", TimeoutMs: 1000})
	if len(got) != 1 || got[0].Alive {
		t.Errorf("a silent server: %+v", got)
	}
	if took := time.Since(started); took > 1500*time.Millisecond {
		t.Errorf("a ping of one second took %v", took)
	}
	conn, err := peer.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.Copy(io.Discard, conn); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("the ping left its connection open")
	}
}
