//go:build integration && !no_xray

package smoke

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/core"
	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer"
	"github.com/glitch-vpn/libglitchcore/internal/xraydialer/testsupport"
	"github.com/xtls/xray-core/common/geodata"
	xrayCore "github.com/xtls/xray-core/core"
)

// Install xray's global dialer before test goroutines can use it.
func init() {
	xraydialer.InstallManagedDialer()
}

func TestSmoke_ManagedSocketsDisabledByDefault(t *testing.T) {
	check := func() {
		t.Helper()
		ctx, finish := xraydialer.TrackFlow(t.Context())
		defer finish()
		if ctx != t.Context() {
			t.Fatal("managed sockets were active outside their test")
		}
	}
	check()
	t.Run("managed scope", func(t *testing.T) {
		t.Cleanup(testsupport.EnableManagedSockets())
		ctx, finish := xraydialer.TrackFlow(t.Context())
		defer finish()
		if ctx == t.Context() {
			t.Fatal("managed sockets did not activate")
		}
	})
	check()
}

func assertManagedXrayExit(t *testing.T, link string, port int, wantErr error) {
	t.Helper()
	assertManagedXrayExitWithSNI(t, link, port, "", wantErr)
}

// assertManagedXrayExitWithSNI wants an answer for a nil wantErr, and otherwise
// a refusal for that reason or one of orErrs.
func assertManagedXrayExitWithSNI(t *testing.T, link string, port int, wantSNI string, wantErr error, orErrs ...error) {
	t.Helper()
	const body = "managed exit"
	echo := echoBody(t, body)
	var sockets atomic.Int32
	var sniMu sync.Mutex
	var seenSNI string
	dialer, err := pinger.OpenXrayManagedDialer(link, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
		endpoint := owntraffic.Endpoint{Name: target.Host, Addresses: []netip.Addr{netip.MustParseAddr("3000::12")}}
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return xraydialer.DialChecked(ctx, endpoint, network, addr, func(ctx context.Context, network, checked string) (net.Conn, error) {
				if checked != net.JoinHostPort("3000::12", strconv.Itoa(port)) {
					t.Errorf("physical dial received %q", checked)
					return nil, owntraffic.AddressRejected
				}
				sockets.Add(1)
				raw, err := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
				if err != nil || wantSNI == "" {
					return raw, err
				}
				return &sniSniffConn{Conn: raw, onSNI: func(name string) {
					sniMu.Lock()
					seenSNI = name
					sniMu.Unlock()
				}}, nil
			})
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Release()
	transport := &http.Transport{DialContext: dialer.Dial, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	response, err := client.Get(echo.URL)
	if response != nil {
		defer response.Body.Close()
	}
	if wantErr != nil {
		wanted := append([]error{wantErr}, orErrs...)
		if !slices.ContainsFunc(wanted, func(want error) bool { return errors.Is(err, want) }) {
			t.Fatalf("managed exit error = %v, want one of %v", err, wanted)
		}
	} else {
		if err != nil {
			t.Fatalf("managed exit did not answer: %v", err)
		}
		if got, err := io.ReadAll(response.Body); err != nil || string(got) != body {
			t.Fatalf("managed exit body = %q, %v", got, err)
		}
	}
	if sockets.Load() == 0 {
		t.Fatal("xray never reached the checked socket")
	}
	if wantSNI != "" {
		sniMu.Lock()
		got := seenSNI
		sniMu.Unlock()
		if got != wantSNI {
			t.Fatalf("TLS SNI = %q, want %q", got, wantSNI)
		}
	}
}

type sniSniffConn struct {
	net.Conn
	once  sync.Once
	onSNI func(string)
}

func (c *sniSniffConn) Write(p []byte) (int, error) {
	c.once.Do(func() {
		if name := clientHelloSNI(p); name != "" {
			c.onSNI(name)
		}
	})
	return c.Conn.Write(p)
}

func clientHelloSNI(hello []byte) string {
	var name string
	_ = tls.Server(readOnlyConn{r: bytes.NewReader(hello)}, &tls.Config{
		GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			name = info.ServerName
			return nil, io.EOF
		},
	}).Handshake()
	return name
}

type readOnlyConn struct {
	net.Conn
	r *bytes.Reader
}

func (c readOnlyConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c readOnlyConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c readOnlyConn) Close() error                     { return nil }
func (c readOnlyConn) SetDeadline(time.Time) error      { return nil }
func (c readOnlyConn) SetReadDeadline(time.Time) error  { return nil }
func (c readOnlyConn) SetWriteDeadline(time.Time) error { return nil }

func managedSelfSignedCert(t *testing.T, names ...string) (certPEM, keyPEM, pin string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		hex.EncodeToString(sum[:])
}

func startXrayManagedInbound(t *testing.T, protocol, settings, stream string) int {
	t.Helper()
	return startXrayManagedInbounds(t, map[string]string{protocol: settings}, stream)[protocol]
}

// startXrayManagedInbounds runs one server with an inbound for each protocol,
// all under the same stream, and returns their ports.
func startXrayManagedInbounds(t *testing.T, settings map[string]string, stream string) (ports map[string]int) {
	t.Helper()
	ports = map[string]int{}
	var inbounds []string
	for protocol, settings := range settings {
		ports[protocol] = freePort(t)
		inbounds = append(inbounds, fmt.Sprintf(`{"listen":"127.0.0.1","port":%d,"protocol":%q,"settings":%s,"streamSettings":%s}`,
			ports[protocol], protocol, settings, stream))
	}
	cfg := `{
		"log":{"logLevel":"none"},
		"inbounds":[` + strings.Join(inbounds, ",") + `],
		"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow"}]}}]
	}`
	inst, err := xrayCore.StartInstance("json", []byte(cfg))
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return ports
}

func TestSmoke_XrayManagedServerSockets(t *testing.T) {
	t.Cleanup(testsupport.EnableManagedSockets())
	t.Run("vless", func(t *testing.T) {
		decryption, encryption := vlessEncryptionPair(t, false, "native", "600s", "0rtt")
		port := startVlessServerTo(t, decryption, "")
		link := fmt.Sprintf("vless://%s@entry.test:%d?encryption=%s", testUUID, port, encryption)
		assertManagedXrayExit(t, link, port, nil)
	})
	t.Run("vless TLS identities", func(t *testing.T) {
		cert, key, pin := managedSelfSignedCert(t, "entry.test", "cert.test")
		stream := fmt.Sprintf(`{"network":"tcp","security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key)
		settings := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
		port := startXrayManagedInbound(t, "vless", settings, stream)
		base := fmt.Sprintf("vless://%s@entry.test:%d?security=tls&pcs=", testUUID, port)
		assertManagedXrayExitWithSNI(t, base+pin, port, "entry.test", nil)
		assertManagedXrayExitWithSNI(t, base+pin+"&sni=cert.test", port, "cert.test", nil)
		assertManagedXrayExitWithSNI(t, base+strings.Repeat("0", len(pin)), port, "entry.test", owntraffic.Identity)
	})
	t.Run("hysteria2", func(t *testing.T) {
		link := strings.Replace(startHysteria2Server(t, ""), "127.0.0.1", "entry.test", 1)
		u, err := url.Parse(link)
		if err != nil {
			t.Fatal(err)
		}
		port, _ := strconv.Atoi(u.Port())
		assertManagedXrayExitWithSNI(t, link, port, "", nil)
	})
	t.Run("vmess WebSocket TLS authority", func(t *testing.T) {
		cert, key, pin := managedSelfSignedCert(t, "edge.test")
		stream := fmt.Sprintf(`{"network":"ws","wsSettings":{"path":"/vm","host":"edge.test"},"security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key)
		settings := fmt.Sprintf(`{"clients":[{"id":%q}]}`, testUUID)
		port := startXrayManagedInbound(t, "vmess", settings, stream)
		link := func(path, pin string) string {
			return fmt.Sprintf("vmess://%s@entry.test:%d?type=ws&path=%s&host=edge.test&security=tls&encryption=aes-128-gcm&pcs=%s",
				testUUID, port, url.QueryEscape(path), pin)
		}
		const early = "/vm?ed=2048"
		wrongPin := strings.Repeat("0", len(pin))
		assertManagedXrayExitWithSNI(t, link("/vm", wrongPin), port, "edge.test", owntraffic.Identity)
		assertManagedXrayExitWithSNI(t, link(early, pin), port, "edge.test", nil)
		// With early data xray ends the read before its write returns the refusal, so the bare end may be all there is.
		assertManagedXrayExitWithSNI(t, link(early, wrongPin), port, "edge.test", owntraffic.Identity, owntraffic.Destination, io.EOF, io.ErrClosedPipe)
	})
	t.Run("vless REALITY", func(t *testing.T) {
		decoy := httptest.NewTLSServer(http.NotFoundHandler())
		defer decoy.Close()
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		wrongKey, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv := base64.RawURLEncoding.EncodeToString(key.Bytes())
		pub := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
		wrongPub := base64.RawURLEncoding.EncodeToString(wrongKey.PublicKey().Bytes())
		stream := fmt.Sprintf(`{"network":"tcp","security":"reality","realitySettings":{"dest":%q,"serverNames":["reality.test"],"privateKey":%q,"shortIds":[""]}}`,
			decoy.Listener.Addr().String(), priv)
		settings := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
		port := startXrayManagedInbound(t, "vless", settings, stream)
		base := fmt.Sprintf("vless://%s@entry.test:%d?security=reality&sni=reality.test&fp=chrome&pbk=", testUUID, port)
		assertManagedXrayExitWithSNI(t, base+pub, port, "reality.test", nil)
		assertManagedXrayExitWithSNI(t, base+wrongPub, port, "reality.test", owntraffic.Identity)
	})
	t.Run("shadowsocks", func(t *testing.T) {
		const password = "managed-ss-fixture-password"
		settings := fmt.Sprintf(`{"method":"chacha20-ietf-poly1305","password":%q,"network":"tcp"}`, password)
		port := startXrayManagedInbound(t, "shadowsocks", settings, `{}`)
		link := fmt.Sprintf("ss://chacha20-ietf-poly1305:%s@entry.test:%d", password, port)
		assertManagedXrayExit(t, link, port, nil)
	})
	t.Run("trojan", func(t *testing.T) {
		const password = "managed-trojan-fixture-password"
		cert, key, pin := managedSelfSignedCert(t, "entry.test", "cert.test")
		stream := fmt.Sprintf(`{"security":"tls","tlsSettings":{"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key)
		settings := fmt.Sprintf(`{"clients":[{"password":%q}]}`, password)
		port := startXrayManagedInbound(t, "trojan", settings, stream)
		link := fmt.Sprintf("trojan://%s@entry.test:%d?pcs=", password, port)
		assertManagedXrayExitWithSNI(t, link+pin, port, "entry.test", nil)
		assertManagedXrayExitWithSNI(t, link+pin+"&sni=cert.test", port, "cert.test", nil)
		assertManagedXrayExitWithSNI(t, link+strings.Repeat("0", len(pin)), port, "entry.test", owntraffic.Identity)
	})
	t.Run("xhttp extra and downloadSettings", func(t *testing.T) {
		decoy := httptest.NewTLSServer(http.NotFoundHandler())
		defer decoy.Close()
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv := base64.RawURLEncoding.EncodeToString(key.Bytes())
		pub := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
		stream := fmt.Sprintf(`{"network":"xhttp","xhttpSettings":{"path":"/xh","mode":"stream-up"},"security":"reality","realitySettings":{"dest":%q,"serverNames":["up-sni.test","dl-sni.test"],"privateKey":%q,"shortIds":[""]}}`,
			decoy.Listener.Addr().String(), priv)
		settings := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
		port := startXrayManagedInbound(t, "vless", settings, stream)
		extra := fmt.Sprintf(`{"headers":{"X-Sig":"a+b%%25c"},"noGRPCHeader":true,"xPaddingBytes":"100-200","xmux":{"maxConcurrency":"1-2"},"downloadSettings":{"address":"dl.test","port":%d,"network":"xhttp","security":"reality","realitySettings":{"serverName":"dl-sni.test","fingerprint":"chrome","publicKey":%q,"shortId":""},"xhttpSettings":{"path":"/xh"}}}`, port, pub)
		link := fmt.Sprintf("vless://%s@entry.test:%d?type=xhttp&path=/xh&mode=stream-up&security=reality&sni=up-sni.test&fp=chrome&pbk=%s&extra=%s",
			testUUID, port, pub, url.QueryEscape(extra))

		const body = "managed xhttp split"
		echo := echoBody(t, body)
		upIP := netip.MustParseAddr("3000::12")
		dlIP := netip.MustParseAddr("3000::13")
		var mu sync.Mutex
		snis := map[string]string{}
		dialer, err := pinger.OpenXrayManagedDialer(link, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
			ip := upIP
			if target.Host == "dl.test" {
				ip = dlIP
			}
			endpoint := owntraffic.Endpoint{Name: target.Host, Addresses: []netip.Addr{ip}}
			return func(ctx context.Context, network, addr string) (net.Conn, error) {
				return xraydialer.DialChecked(ctx, endpoint, network, addr, func(ctx context.Context, network, checked string) (net.Conn, error) {
					want := netip.AddrPortFrom(ip, uint16(port)).String()
					if checked != want {
						t.Errorf("%s dialed %q, want %q", target.Host, checked, want)
						return nil, owntraffic.AddressRejected
					}
					raw, err := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
					if err != nil {
						return nil, err
					}
					return &sniSniffConn{Conn: raw, onSNI: func(name string) {
						mu.Lock()
						snis[target.Host] = name
						mu.Unlock()
					}}, nil
				})
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		defer dialer.Release()
		tr := &http.Transport{DialContext: dialer.Dial, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get(echo.URL)
		if err != nil {
			t.Fatalf("managed xhttp split failed: %v", err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(got) != body {
			t.Fatalf("managed xhttp split body = %q, %v", got, err)
		}
		mu.Lock()
		upSNI, dlSNI := snis["entry.test"], snis["dl.test"]
		mu.Unlock()
		if upSNI != "up-sni.test" || dlSNI != "dl-sni.test" {
			t.Fatalf("xhttp split SNIs = upload:%q download:%q, want up-sni.test and dl-sni.test", upSNI, dlSNI)
		}
	})
	t.Run("xhttp over h3", func(t *testing.T) {
		cert, key, pin := managedSelfSignedCert(t, "entry.test")
		stream := fmt.Sprintf(`{"network":"xhttp","xhttpSettings":{"path":"/h3"},"security":"tls","tlsSettings":{"alpn":["h3"],"certificates":[{"certificate":[%q],"key":[%q]}]}}`, cert, key)
		settings := fmt.Sprintf(`{"clients":[{"id":%q}],"decryption":"none"}`, testUUID)
		port := startXrayManagedInbound(t, "vless", settings, stream)
		link := fmt.Sprintf("vless://%s@entry.test:%d?type=xhttp&path=/h3&security=tls&alpn=h3&pcs=%s", testUUID, port, pin)

		const body = "managed xhttp h3"
		echo := echoBody(t, body)
		var udpDials atomic.Int32
		dialer, err := pinger.OpenXrayManagedDialer(link, func(target xrayconfig.ServerDialTarget) owntraffic.Dial {
			endpoint := owntraffic.Endpoint{Name: target.Host, Addresses: []netip.Addr{netip.MustParseAddr("3000::12")}}
			return func(ctx context.Context, network, addr string) (net.Conn, error) {
				return xraydialer.DialChecked(ctx, endpoint, network, addr, func(ctx context.Context, network, checked string) (net.Conn, error) {
					if network != "udp" {
						t.Errorf("xhttp h3 dialed %q, want udp", network)
					}
					if checked != net.JoinHostPort("3000::12", strconv.Itoa(port)) {
						t.Errorf("xhttp h3 dialed %q", checked)
						return nil, owntraffic.AddressRejected
					}
					udpDials.Add(1)
					return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
				})
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		defer dialer.Release()
		tr := &http.Transport{DialContext: dialer.Dial, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get(echo.URL)
		if err != nil {
			t.Fatalf("managed xhttp h3 failed: %v", err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(got) != body {
			t.Fatalf("managed xhttp h3 body = %q, %v", got, err)
		}
		if udpDials.Load() == 0 {
			t.Fatal("xhttp h3 never reached managed UDP dial")
		}
	})
	t.Run("managed start with mux", func(t *testing.T) {
		core.Initialize()
		restore := core.EnableOwnTrafficForIntegrationTest()
		t.Cleanup(restore)

		ev := captureEvents(t)
		upstream := startVlessServer(t)
		echo := echoBody(t, "198.51.100.49")

		var lookups, dials atomic.Int32
		checkedIP := netip.MustParseAddr("3000::12")
		core.RegisterOwnTrafficBackend(owntraffic.Backend{
			Physical: func(context.Context) (owntraffic.Path, error) {
				return owntraffic.Path{
					ID: "smoke-underlay", ResolverID: "smoke-dns",
					Lookup: func(_ context.Context, host string, family owntraffic.Family) (owntraffic.Answers, error) {
						if host != "entry.test" {
							t.Errorf("managed start lookup = %q, want entry.test", host)
						}
						lookups.Add(1)
						if family != owntraffic.IPv6 {
							return owntraffic.Answers{}, owntraffic.Destination
						}
						return owntraffic.Answers{Addresses: []netip.Addr{checkedIP}}, nil
					},
					Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
						if addr != netip.AddrPortFrom(checkedIP, uint16(upstream)).String() {
							t.Errorf("managed start physical dial = %q", addr)
							return nil, owntraffic.AddressRejected
						}
						dials.Add(1)
						return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(upstream)))
					},
				}, nil
			},
		})

		_, _, current := core.CurrentOwnTraffic()
		policyJSON, err := json.Marshal(owntraffic.Policy{
			Version: owntraffic.Version, Revision: current.Revision + 1,
			Scope: "smoke-start", Kind: owntraffic.PhysicalDirect,
		})
		if err != nil {
			t.Fatal(err)
		}
		link := fmt.Sprintf("vless://%s@entry.test:%d?security=none&type=tcp#Managed%%20Start", testUUID, upstream)
		startProxyEngine(t, link, map[string]string{
			"ownTraffic":     string(policyJSON),
			"probeUrl":       echo.URL,
			"ipv4EchoUrl":    echo.URL,
			"disableIPv6":    "1",
			"muxConcurrency": "8",
		})
		ev.waitFor(t, core.EngineConnected, 30*time.Second)

		var sel struct {
			Engine   string `json:"engine"`
			Selected *struct {
				Name string `json:"name"`
				Host string `json:"host"`
				Port int    `json:"port"`
			} `json:"selected"`
		}
		if err := json.Unmarshal([]byte(ev.waitFor(t, core.ServerEvent, 15*time.Second)), &sel); err != nil {
			t.Fatalf("ServerEvent JSON: %v", err)
		}
		if sel.Engine != "xray" || sel.Selected == nil || sel.Selected.Host != "entry.test" || sel.Selected.Port != upstream || sel.Selected.Name != "Managed Start" {
			t.Fatalf("selection = %+v, selected = %+v", sel, sel.Selected)
		}
		var ip struct {
			IPv4      string `json:"ipv4"`
			IPv4Error string `json:"ipv4Error"`
		}
		if err := json.Unmarshal([]byte(ev.waitFor(t, core.IPEvent, 30*time.Second)), &ip); err != nil {
			t.Fatalf("IPEvent JSON: %v", err)
		}
		if ip.IPv4 != "198.51.100.49" {
			t.Fatalf("ipv4 = %q (err %q)", ip.IPv4, ip.IPv4Error)
		}
		if lookups.Load() == 0 || dials.Load() == 0 {
			t.Fatalf("managed start did not use own-traffic path: lookups=%d dials=%d", lookups.Load(), dials.Load())
		}
	})
}

func startVlessServerTo(t *testing.T, decryption, redirect string) int {
	t.Helper()
	if decryption == "" {
		decryption = "none"
	}
	port := freePort(t)
	cfg := fmt.Sprintf(`{
		"log": {"logLevel": "warning"},
		"inbounds": [{
			"listen": "127.0.0.1",
			"port": %d,
			"protocol": "vless",
			"settings": {"clients": [{"id": %q}], "decryption": %q}
		}],
		"outbounds": [{"protocol": "freedom", "settings": {"redirect": %q, "firewall": [{"action": "allow"}]}}]
	}`, port, testUUID, decryption, redirect)
	inst, err := xrayCore.StartInstance("json", []byte(cfg))
	if err != nil {
		t.Fatalf("vless server: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return port
}

// startVMessServer runs xray's VMess inbound on loopback, over plain TCP or
// over WebSocket at /vm.
func startVMessServer(t *testing.T, wsPath string) int {
	t.Helper()
	port := freePort(t)
	stream := `{"network": "tcp"}`
	if wsPath != "" {
		stream = fmt.Sprintf(`{"network": "ws", "wsSettings": {"path": %q}}`, wsPath)
	}
	cfg := fmt.Sprintf(`{
		"log": {"logLevel": "warning"},
		"inbounds": [{
			"listen": "127.0.0.1",
			"port": %d,
			"protocol": "vmess",
			"settings": {"clients": [{"id": %q}]},
			"streamSettings": %s
		}],
		"outbounds": [{"protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}}]
	}`, port, testUUID, stream)
	inst, err := xrayCore.StartInstance("json", []byte(cfg))
	if err != nil {
		t.Fatalf("vmess server: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return port
}

type (
	geoSiteList = geodata.GeoSiteList
	geoIPList   = geodata.GeoIPList
	geoDomain   = geodata.Domain
	geoSite     = geodata.GeoSite
	geoIP       = geodata.GeoIP
	geoCIDR     = geodata.CIDR
)

const (
	geoRootDomain = geodata.Domain_Domain
	geoFullDomain = geodata.Domain_Full
)

func siteWithCode(code string, domains ...*geoDomain) *geoSite {
	return &geoSite{Code: code, Domain: domains}
}

func ipWithCode(code string, network *geoCIDR) *geoIP {
	return &geoIP{Code: code, Cidr: []*geoCIDR{network}}
}

func startProxyEngine(t *testing.T, links string, extraOpts map[string]string) {
	t.Helper()
	startProxyEngineDNS(t, links, extraOpts, nil)
}

// startProxyEngineDNS returns the loopback SOCKS port so a test can drive
// traffic through the engine it just started.
func startProxyEngineDNS(t *testing.T, links string, extraOpts map[string]string, dns *dnsconfig.Config) int {
	t.Helper()
	return startEngineInProxyMode(t, "xray", links, extraOpts, dns)
}

// SOCKS inbound -> vless client -> in-process vless server -> freedom ->
// loopback echo; the IPEvent can only carry the echo body via that path.
func TestSmoke_ProxyMode_ServerAndIPEvents(t *testing.T) {
	core.Initialize()
	ev := captureEvents(t)

	upstream := startVlessServer(t)
	echoV4 := echoBody(t, "198.51.100.42")
	echoV6 := echoBody(t, "2001:db8::42")

	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Smoke%%20A", testUUID, upstream)
	startProxyEngine(t, link, map[string]string{
		"probeUrl":    echoV4.URL,
		"ipv4EchoUrl": echoV4.URL,
		"ipv6EchoUrl": echoV6.URL,
	})

	ev.waitFor(t, core.EngineConnected, 30*time.Second)

	var sel struct {
		Engine   string `json:"engine"`
		Strategy string `json:"strategy"`
		Total    int    `json:"total"`
		Selected *struct {
			Index    int    `json:"index"`
			Name     string `json:"name"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
		} `json:"selected"`
	}
	if err := json.Unmarshal([]byte(ev.waitFor(t, core.ServerEvent, 15*time.Second)), &sel); err != nil {
		t.Fatalf("ServerEvent JSON: %v", err)
	}
	if sel.Engine != "xray" || sel.Total != 1 || sel.Strategy != "" {
		t.Fatalf("selection = %+v", sel)
	}
	if sel.Selected == nil || sel.Selected.Host != "127.0.0.1" || sel.Selected.Port != upstream ||
		sel.Selected.Name != "Smoke A" || sel.Selected.Protocol != "vless" {
		t.Fatalf("selected = %+v", sel.Selected)
	}

	// First liveness probe (and the fetch behind it) fires after the 5s quick
	// interval.
	var ip struct {
		IPv4      string `json:"ipv4"`
		IPv6      string `json:"ipv6"`
		IPv4Error string `json:"ipv4Error"`
		IPv6Error string `json:"ipv6Error"`
	}
	if err := json.Unmarshal([]byte(ev.waitFor(t, core.IPEvent, 30*time.Second)), &ip); err != nil {
		t.Fatalf("IPEvent JSON: %v", err)
	}
	if ip.IPv4 != "198.51.100.42" {
		t.Fatalf("ipv4 = %q (err %q)", ip.IPv4, ip.IPv4Error)
	}
	if ip.IPv6 != "2001:db8::42" {
		t.Fatalf("ipv6 = %q (err %q)", ip.IPv6, ip.IPv6Error)
	}
}

// A fresh status sink (new isolate after hot restart / app relaunch) must get
// the live session's view replayed without calling connect().
func TestSmoke_ReplayOnAttach(t *testing.T) {
	core.Initialize()
	ev := captureEvents(t)

	upstream := startVlessServer(t)
	echo := echoBody(t, "198.51.100.44")
	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=none&type=tcp#Replay", testUUID, upstream)
	startProxyEngine(t, link, map[string]string{
		"probeUrl":    echo.URL,
		"ipv4EchoUrl": echo.URL,
		"disableIPv6": "1",
	})
	ev.waitFor(t, core.EngineConnected, 30*time.Second)
	ev.waitFor(t, core.ServerEvent, 15*time.Second)
	ev.waitFor(t, core.IPEvent, 30*time.Second)

	fresh := captureEvents(t) // registering the sink triggers the replay
	fresh.waitFor(t, core.EngineConnected, 10*time.Second)
	if sel := fresh.waitFor(t, core.ServerEvent, 10*time.Second); !strings.Contains(sel, `"name":"Replay"`) {
		t.Fatalf("replayed selection = %s", sel)
	}
	if ip := fresh.waitFor(t, core.IPEvent, 10*time.Second); !strings.Contains(ip, "198.51.100.44") {
		t.Fatalf("replayed ip = %s", ip)
	}
	fresh.waitFor(t, core.StatsEvent, 10*time.Second)
}

func TestSmoke_Balancer_ServerEventPool(t *testing.T) {
	core.Initialize()
	ev := captureEvents(t)

	upA := startVlessServer(t)
	upB := startVlessServer(t)
	echo := echoBody(t, "198.51.100.43")

	links := fmt.Sprintf(
		"vless://%s@127.0.0.1:%d?security=none&type=tcp#Pool%%20A\nvless://%s@127.0.0.1:%d?security=none&type=tcp#Pool%%20B",
		testUUID, upA, testUUID, upB,
	)
	startProxyEngine(t, links, map[string]string{
		"balancerStrategy": "leastping",
		"probeUrl":         echo.URL,
		"ipv4EchoUrl":      echo.URL,
		"disableIPv6":      "1",
	})

	ev.waitFor(t, core.EngineConnected, 30*time.Second)

	var sel struct {
		Strategy string `json:"strategy"`
		Total    int    `json:"total"`
		Selected *struct {
			Index int    `json:"index"`
			Name  string `json:"name"`
		} `json:"selected"`
		Servers []struct {
			Index int    `json:"index"`
			Name  string `json:"name"`
			Port  int    `json:"port"`
		} `json:"servers"`
	}
	if err := json.Unmarshal([]byte(ev.waitFor(t, core.ServerEvent, 15*time.Second)), &sel); err != nil {
		t.Fatalf("ServerEvent JSON: %v", err)
	}
	if sel.Strategy != "leastping" || sel.Total != 2 || len(sel.Servers) != 2 {
		t.Fatalf("selection = %+v", sel)
	}
	if sel.Servers[0].Name != "Pool A" || sel.Servers[1].Name != "Pool B" ||
		sel.Servers[0].Port != upA || sel.Servers[1].Port != upB {
		t.Fatalf("pool = %+v", sel.Servers)
	}
	// No server is named until traffic identifies the outbound in use.
	if sel.Selected != nil {
		t.Fatalf("selected = %+v before any traffic identified a server", sel.Selected)
	}

	var ip struct {
		IPv4      string `json:"ipv4"`
		IPv6Error string `json:"ipv6Error"`
	}
	if err := json.Unmarshal([]byte(ev.waitFor(t, core.IPEvent, 30*time.Second)), &ip); err != nil {
		t.Fatalf("IPEvent JSON: %v", err)
	}
	if ip.IPv4 != "198.51.100.43" {
		t.Fatalf("ipv4 = %q", ip.IPv4)
	}
	if ip.IPv6Error != "disabled" {
		t.Fatalf("ipv6Error = %q, want disabled", ip.IPv6Error)
	}
}
