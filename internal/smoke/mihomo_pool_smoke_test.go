//go:build integration && !no_xray && !no_mihomo

package smoke

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
)

// A page asked for once opens, though the first eleven servers of the list say
// nothing: at a start and after a reset.
func TestSmoke_MihomoPoolOpensTheFirstPagePastSilentServers(t *testing.T) {
	core.Initialize()
	ev := captureEvents(t)
	// The page is asked for before any check has an answer.
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(probe.Close)
	var links []string
	for range 11 {
		links = append(links, fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Silent", testUUID, silentServer(t)))
	}
	links = append(links, fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Good", testUUID, startVlessServer(t)))
	port := startEngineInProxyMode(t, "mihomo", strings.Join(links, "\n"), map[string]string{
		"probeUrl": probe.URL, "resolveExternalIp": "0", "disableIPv6": "1",
	}, nil)
	ev.waitFor(t, core.EngineConnected, 30*time.Second)
	site := echoBody(t, "page")
	dial := socksDialer(t, port).DialContext
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: dial}}
	opens := func() {
		t.Helper()
		asked := time.Now()
		response, err := client.Get(site.URL)
		// A proxy refuses what comes while the reset changes the config.
		for err != nil && time.Since(asked) < time.Second {
			time.Sleep(10 * time.Millisecond)
			response, err = client.Get(site.URL)
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if string(body) != "page" {
			t.Fatalf("the page reads %q", body)
		}
		t.Logf("a page after %s", time.Since(asked).Round(time.Millisecond))
	}
	opens()
	// The reset ends a flow that the server carries.
	before, err := dial(t.Context(), "tcp", startTCPEcho(t))
	if err != nil {
		t.Fatal(err)
	}
	defer before.Close()
	_ = before.SetDeadline(time.Now().Add(10 * time.Second))
	echo := make([]byte, 1)
	if _, err := before.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(before, echo); err != nil {
		t.Fatalf("the flow is not carried: %v", err)
	}
	core.EngineResetConnections()
	if _, err := before.Read(echo); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("no reset came")
	}
	opens()
}

// startTCPEcho sends every connection back what it brings.
func startTCPEcho(t *testing.T) (addr string) {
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
			go func() { _, _ = io.Copy(conn, conn); _ = conn.Close() }()
		}
	}()
	return listener.Addr().String()
}
