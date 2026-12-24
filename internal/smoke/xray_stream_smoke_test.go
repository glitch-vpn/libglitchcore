//go:build integration && !no_xray

package smoke

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

func checkStreamProbe(t *testing.T, target, link string, want bool) {
	t.Helper()
	timeout := 2500
	if want {
		// REALITY checks for its first target measurement every five seconds.
		timeout = 12000
	}
	results := pinger.Measure(pinger.Request{Links: []string{link}, Engine: "xray", ProbeURL: target, TimeoutMs: timeout})
	if results[0].Alive != want {
		t.Errorf("probe alive = %t, want %t", results[0].Alive, want)
	}
}

func TestSmoke_XrayHTTPHeader(t *testing.T) {
	target := echoBody(t, "ok")
	port := startXrayManagedInbound(t, "vless", fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID),
		`{"network":"raw","rawSettings":{"header":{"type":"http","request":{"path":["/entry"]}}}}`)
	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?type=raw&path=/entry&host=edge.test", testUUID, port)
	checkStreamProbe(t, target.URL, link+"&headerType=http", true)
	checkStreamProbe(t, target.URL, link, false)
}

func streamCert(t *testing.T, names ...string) (tls.Certificate, string) {
	t.Helper()
	cert, key, pin := managedSelfSignedCert(t, names...)
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return pair, pin
}

func echFixture(t *testing.T) (tls.EncryptedClientHelloKey, string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// One ECHConfig with X25519, HKDF-SHA256 and AES-128-GCM.
	const name = "outer.test"
	config := append([]byte{0xfe, 0x0d, 0, 0, 1, 0, 32, 0, 32}, key.PublicKey().Bytes()...)
	config = append(config, 0, 4, 0, 1, 0, 1, 0, byte(len(name)))
	config = append(config, name...)
	config = append(config, 0, 0)
	config[3] = byte(len(config) - 4)
	list := append([]byte{0, byte(len(config))}, config...)
	return tls.EncryptedClientHelloKey{Config: config, PrivateKey: key.Bytes()}, url.QueryEscape(base64.StdEncoding.EncodeToString(list))
}

func TestSmoke_XrayGRPCWithECH(t *testing.T) {
	target := echoBody(t, "ok")
	port := startXrayManagedInbound(t, "vless", fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID),
		`{"network":"grpc","grpcSettings":{"serviceName":"svc"}}`)
	backend := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port)}
	proxy := httputil.NewSingleHostReverseProxy(backend)
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{Protocols: &protocols}
	defer transport.CloseIdleConnections()
	proxy.Transport = transport
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.TLS.ECHAccepted || r.TLS.ServerName != "inner.test" || r.Host != "edge.test" || r.URL.Path != "/svc/TunMulti" {
			http.NotFound(w, r)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	cert, pin := streamCert(t, "inner.test", "outer.test")
	key, list := echFixture(t)
	var outer, inner atomic.Int32
	front.EnableHTTP2 = true
	front.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{key},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName == "outer.test" {
				outer.Add(1)
			} else {
				inner.Add(1)
			}
			return nil, nil
		},
	}
	front.StartTLS()
	defer front.Close()
	link := fmt.Sprintf("vless://%s@%s?security=tls&sni=inner.test&pcs=%s&type=grpc&serviceName=svc&alpn=h2", testUUID, front.Listener.Addr(), pin)
	const mode, authority = "&mode=multi", "&authority=edge.test"
	checkStreamProbe(t, target.URL, link+mode+authority+"&ech="+list, true)
	checkStreamProbe(t, target.URL, link+mode+"&ech="+list, false)
	checkStreamProbe(t, target.URL, link+authority+"&ech="+list, false)
	checkStreamProbe(t, target.URL, link+mode+authority, false)

	_, wrong := echFixture(t)
	outer.Store(0)
	inner.Store(0)
	checkStreamProbe(t, target.URL, link+mode+authority+"&ech="+wrong, false)
	if outer.Load() == 0 || inner.Load() != 0 {
		t.Error("wrong ECH config must send only the outer name")
	}
}

func TestSmoke_XrayRealityVerification(t *testing.T) {
	target := echoBody(t, "ok")
	// REALITY needs room in the target certificate for the extra signature.
	names := []string{"front.test"}
	for i := range 200 {
		names = append(names, fmt.Sprintf("certificate-padding-%d.example.test", i))
	}
	cert, _ := streamCert(t, names...)
	front := httptest.NewUnstartedServer(http.NotFoundHandler())
	front.EnableHTTP2 = true
	front.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	front.StartTLS()
	defer front.Close()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	verificationKey := func(seed []byte) string {
		k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
		if err != nil {
			t.Fatal(err)
		}
		return encode(k.PublicKey().Bytes())
	}
	seed := bytes.Repeat([]byte{5}, 32)
	stream := fmt.Sprintf(`{"network":"raw","security":"reality","realitySettings":{"target":%q,"serverNames":["front.test"],"privateKey":%q,"shortIds":["aa12"],"mldsa65Seed":%q}}`,
		front.Listener.Addr().String(), encode(key.Bytes()), encode(seed))
	ports := startXrayManagedInbounds(t, map[string]string{
		"vmess": fmt.Sprintf(`{"clients":[{"id":%q}]}`, testUUID),
		"vless": fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID),
	}, stream)
	for protocol, port := range ports {
		t.Run(protocol, func(t *testing.T) {
			plain := fmt.Sprintf("%s://%s@127.0.0.1:%d", protocol, testUUID, port)
			link := plain + "?security=reality&sni=front.test&fp=chrome&sid=aa12&pbk=" + encode(key.PublicKey().Bytes()) + "&pqv="
			checkStreamProbe(t, target.URL, link+verificationKey(seed), true)
			if protocol == "vless" {
				checkStreamProbe(t, target.URL, link+verificationKey(bytes.Repeat([]byte{6}, 32)), false)
			}
			checkStreamProbe(t, target.URL, plain, false)
		})
	}
}
