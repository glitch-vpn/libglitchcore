//go:build integration

package smoke

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

const wrongUUID = "0e1d2c3b-4a59-4687-9a0b-1c2d3e4f5a6b"

// Both link forms on both engines: v2rayN's base64 JSON over TCP, and the
// URI form over WebSocket with early data in the path.
func TestSmoke_VMess(t *testing.T) {
	tcpPort := startVMessServer(t, "")
	wsPort := startVMessServer(t, "/vm")
	sharedJSON := func(id string) string {
		body := fmt.Sprintf(`{"v":"2","ps":"VMess JSON","add":"127.0.0.1","port":"%d","id":%q,"aid":"0","scy":"auto","net":"tcp","type":"none","tls":""}`, tcpPort, id)
		return "vmess://" + base64.StdEncoding.EncodeToString([]byte(body))
	}
	uriForm := func(id string) string {
		return "vmess://" + id + "@127.0.0.1:" + strconv.Itoa(wsPort) +
			"?type=ws&path=" + url.QueryEscape("/vm?ed=2048") + "&encryption=aes-128-gcm#VMess%20URI"
	}
	for _, engine := range smokeEngines {
		t.Run(engine+"/shared_json", func(t *testing.T) {
			assertSessionThrough(t, protocolSession{
				engine: engine, link: sharedJSON(testUUID), protocol: "vmess", port: tcpPort, name: "VMess JSON",
				wrongCredentialLink: sharedJSON(wrongUUID), pingEngine: smokeEngines[0],
			})
		})
		t.Run(engine+"/uri_ws", func(t *testing.T) {
			assertSessionThrough(t, protocolSession{
				engine: engine, link: uriForm(testUUID), protocol: "vmess", port: wsPort, name: "VMess URI",
				wrongCredentialLink: uriForm(wrongUUID), pingEngine: smokeEngines[0],
			})
		})
	}
}

// A server that names a weaker cipher, or an alterId, is reached the same from a
// link and from a document. Xray's server closes a connection under the names
// here, so an answer is one that came encrypted.
func TestSmoke_VMessCiphersAndAlterID(t *testing.T) {
	target := echoBody(t, "through vmess").Listener.Addr().String()
	port := startVMessServer(t, "")
	for _, engine := range smokeEngines {
		for _, asked := range []struct {
			cipher  string
			alterID int
		}{{"none", 0}, {"zero", 0}, {"aes-128-cfb", 0}, {"none", 64}} {
			if engine == "mihomo" && asked.alterID > 0 {
				continue // it sends the handshake Xray's server dropped
			}
			document := fmt.Sprintf(`[{"type":"vmess","server":"127.0.0.1","port":%d,"uuid":%q,"alterId":0,"cipher":%q}]`, port, testUUID, asked.cipher)
			scheme := documentlink.Mihomo
			if engine == "xray" {
				scheme = documentlink.Xray
				document = fmt.Sprintf(`[{"protocol":"vmess","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":%q,"alterId":%d,"security":%q}]}]}}]`,
					port, testUUID, asked.alterID, asked.cipher)
			}
			stored, err := documentlink.Encode(scheme, "", []byte(document))
			if err != nil {
				t.Fatal(err)
			}
			shared := "vmess://" + base64.StdEncoding.EncodeToString(fmt.Appendf(nil,
				`{"v":"2","add":"127.0.0.1","port":%d,"id":%q,"aid":%d,"scy":%q,"net":"tcp"}`, port, testUUID, asked.alterID, asked.cipher))
			for form, link := range map[string]string{"link": shared, "document": stored} {
				t.Run(fmt.Sprintf("%s/%s/%d/%s", engine, asked.cipher, asked.alterID, form), func(t *testing.T) {
					d, err := pinger.NewDialer(context.Background(), engine, link, nil)
					if err != nil {
						t.Fatal(err)
					}
					defer d.Release()
					conn, err := d.Dial(t.Context(), "tcp", target)
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
					_, _ = io.WriteString(conn, "GET / HTTP/1.0\r\n\r\n")
					answer, err := http.ReadResponse(bufio.NewReader(conn), nil)
					if err != nil {
						t.Fatal(err)
					}
					_ = answer.Body.Close()
				})
			}
		}
	}
}
