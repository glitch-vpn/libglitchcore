//go:build !no_mihomo && !no_xray && !with_tun2socks

package core

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
)

// A page that waits for a pool as a reset comes is opened through the pool that
// the reset made.
func TestMihomoPool_AFlowThatWaitsGoesOverAReset(t *testing.T) {
	skipWhereMihomoRaces(t)
	mihomoTestHome(t)
	t.Cleanup(mihomoTeardown)
	var links []string
	port, asked := namingSocks(t)
	for i := range 2 {
		links = append(links, fmt.Sprintf("socks5://127.0.0.1:%d#%d", port, i))
	}
	run := newMihomoRun(&engineSession{links: links, opts: engineOpts{
		geoAssetsDir: mihomoHomeDir, probeURL: "http://probe.example/",
		dns: dnsconfig.Config{Mode: dnsconfig.ModeFakeIP, Servers: []string{"9.9.9.9"}},
	}})
	t.Cleanup(func() { applyGeoAssetsDir("") })
	run.inbound = mihomoTunnelInbound(&run.session.opts.dns, true)
	if err := run.build(); err != nil {
		t.Fatal(err)
	}
	run.begin(nil)
	t.Cleanup(run.close)

	app, far := net.Pipe()
	t.Cleanup(func() { _ = app.Close() })
	go func() { _, _ = io.Copy(io.Discard, app) }()
	page := &C.Metadata{NetWork: C.TCP, Type: C.TUN, SrcIP: netip.MustParseAddr("192.0.2.17"), SrcPort: 4000, Host: "page.example", DstPort: 443}
	go run.feed().(*mihomoTunFlows).handler.Tunnel.HandleTCPConn(far, page)
	time.Sleep(100 * time.Millisecond) // it is in the pool
	run.resetConnections()
	requireAsked(t, asked, "tcp:page.example")
}
