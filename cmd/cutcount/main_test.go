//go:build !no_xray && !no_mihomo

package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	watchSockets()
	os.Exit(m.Run())
}

// cuttingSocks is a SOCKS5 server for one site that lets the first bytes of
// each connection back and then falls silent.
func cuttingSocks(t *testing.T, site string, carried int64) int {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				head := make([]byte, 262)
				_, _ = io.ReadFull(client, head[:2])
				_, _ = io.ReadFull(client, head[:head[1]])
				if head[0] == 2 { // no login was offered
					return
				}
				_, _ = client.Write([]byte{5, 0})
				_, _ = io.ReadFull(client, head[:4])
				if head[3] == 3 {
					_, _ = io.ReadFull(client, head[:1])
					_, _ = io.ReadFull(client, head[1:int(head[0])+3])
				} else {
					_, _ = io.ReadFull(client, head[:6])
				}
				server, err := net.Dial("tcp", site)
				if err != nil {
					return
				}
				defer server.Close()
				_, _ = client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go func() { _, _ = io.CopyN(client, server, carried-12) }()
				_, _ = io.Copy(server, client)
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func TestMeasure_CountsToTheSilenceAndNamesNoServer(t *testing.T) {
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/file" {
			_, _ = w.Write(make([]byte, fileSize))
			return
		}
		time.Sleep(10 * time.Millisecond) // a round trip, which tells one message from the next
		w.WriteHeader(http.StatusNoContent)
	}))
	defer page.Close()
	m := measurement{page: page.URL + "/page", file: page.URL + "/file", mostAnswers: 40, silence: time.Second}

	for _, tt := range []struct {
		carried int64
		want    string
	}{
		{2000, `^  (?:xray|mihomo), run 1: (\d+) answers, 2\.0 KB down and \d\.\d KB up, (\d+) packets down and \d+ up, then silence \| file: 1\.\d KB, then silence$`},
		{1 << 30, `^  (?:xray|mihomo), run 1: (40) answers and no silence, \d+\.\d KB down and \d\.\d KB up, (\d+) packets down and \d+ up \| file: whole in \d+\.\d s$`},
	} {
		port := cuttingSocks(t, page.Listener.Addr().String(), tt.carried)
		link := fmt.Sprintf("socks://127.0.0.1:%d#secret-name", port)
		for _, engine := range []string{"xray", "mihomo"} {
			var out strings.Builder
			m.measure(&out, engine, link, 1)
			line, _, _ := strings.Cut(out.String(), "\n")
			found := regexp.MustCompile(tt.want).FindStringSubmatch(line)
			if found == nil {
				t.Errorf("%s", out.String())
				continue
			}
			// The SOCKS greeting comes in one packet or two, and the last answer may come in part.
			answers, _ := strconv.Atoi(found[1])
			if packets, _ := strconv.Atoi(found[2]); packets < answers || packets > answers+3 {
				t.Errorf("%d answers in %d packets: %s", answers, packets, line)
			}
			if strings.Contains(out.String(), strconv.Itoa(port)) || strings.Contains(out.String(), "secret") {
				t.Errorf("names the server: %s", out.String())
			}
		}
	}
}

func TestKind_TellsTheTransportAndNothingElse(t *testing.T) {
	for link, want := range map[string]string{
		"vless://id@secret.example:443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=secret.example#secret": "vless tcp reality xtls-rprx-vision",
		"trojan://secret@secret.example:443?type=ws&security=tls&path=/secret":                                    "trojan ws tls",
		"vless://id@secret.example:443?type=secret":                                                               "vless",
		"secret.example": "not a link",
	} {
		if got := kind(link); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestReadLinks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "servers.txt")
	if err := os.WriteFile(path, []byte("\ufeffvless://a\r\n\r\n// note\r\n  trojan://b  \r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if links, err := readLinks(path); err != nil || !slices.Equal(links, []string{"vless://a", "trojan://b"}) {
		t.Errorf("%q, %v", links, err)
	}
}
