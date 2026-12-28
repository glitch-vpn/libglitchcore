//go:build service && windows && !no_xray && !no_mihomo

package core

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/glitch-vpn/libglitchcore/internal/documentlink"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

const echID = "00000000-0000-4000-8000-000000000001"

// echLookupLinks are the spellings of a link to server that has resolver asked
// for an ECH config list. Each asks for the name of its own that it is under.
func echLookupLinks(t *testing.T, server, resolver string) map[string]string {
	t.Helper()
	_, port, err := net.SplitHostPort(server)
	if err != nil {
		t.Fatal(err)
	}
	links := map[string]string{}
	add := func(name string, link func(list string) string) {
		links[name+".test."] = link(name + ".test+udp://" + resolver)
	}
	document := func(payload string) string {
		link, err := documentlink.Encode(documentlink.Xray, "", []byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		return link
	}
	vmess := func(more string) string {
		return "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"x","add":"127.0.0.1","port":`+port+`,"id":"`+echID+`","aid":0,"scy":"auto","tls":"tls","sni":"a.test",`+more+`}`))
	}
	download := func(list string) string {
		return `{"address":"127.0.0.1","port":` + port + `,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"d.test","echConfigList":"` + list + `"},"xhttpSettings":{"path":"/"}}`
	}
	extra := func(list string) string { return `{"downloadSettings":` + download(list) + `}` }
	// Unescaped once more, it is another object, with no download in it.
	twoWays := func(list string) string {
		return `{"headers":{"a":"%22,%22z%22:{%22y%22:%22"},"downloadSettings":` + download(list) + `,"x":"%22},%22path%22:%22"}`
	}
	quoted := func(text string) string {
		raw, _ := json.Marshal(text)
		return string(raw)
	}
	const (
		tls   = "?security=tls&sni=a.test"
		xhttp = tls + "&type=xhttp&extra="
	)
	schemes := map[string]string{"vless": "vless://" + echID, "vmess": "vmess://" + echID, "trojan": "trojan://pw", "ss": "ss://YWVzLTI1Ni1nY206cHc"}
	for scheme, link := range schemes {
		link += "@" + server
		add(scheme, func(list string) string { return link + tls + "&type=ws&ech=" + url.QueryEscape(list) })
		add(scheme+"-download", func(list string) string { return link + xhttp + url.QueryEscape(extra(list)) })
		add(scheme+"-two-ways", func(list string) string { return link + xhttp + url.QueryEscape(twoWays(list)) })
	}
	vless := schemes["vless"] + "@" + server
	add("hysteria2", func(list string) string {
		return "hysteria2://pw@" + server + "?sni=a.test&ech=" + url.QueryEscape(list)
	})
	add("escaped-key", func(list string) string { return vless + tls + "&type=tcp&%65ch=" + url.QueryEscape(list) })
	add("escaped-again", func(list string) string {
		return vless + xhttp + url.QueryEscape(url.QueryEscape(extra(list)))
	})
	for name, spelling := range map[string][2]string{
		"other-case":      {`"echConfigList"`, `"EchConfigLIST"`},
		"long-s":          {`"downloadSettings"`, `"download` + "\u017f" + `ettings"`},
		"escaped-in-json": {`"echConfigList"`, `"\u0065chConfigList"`},
		"said-twice":      {`{"downloadSettings"`, `{"DownloadSettings":{"port":` + port + `},"downloadSettings"`},
	} {
		add(name, func(list string) string {
			return vless + xhttp + url.QueryEscape(strings.Replace(extra(list), spelling[0], spelling[1], 1))
		})
	}
	// Unescaped as a query, the extra is no JSON; once more, it is.
	add("json-later", func(list string) string {
		return vless + xhttp + "%7B%22headers%22%3A%7B%22n%22%3A%22%5C%2575002D%22%2C%22s%22%3A%22%2522%7D%2C%2522downloadSettings%2522%3A" +
			url.QueryEscape(url.QueryEscape(download(list))) + "%2C%2522x%2522%3A%7B%2522y%2522%3A%2522%22%7D%7D"
	})
	add("vmess-json", func(list string) string { return vmess(`"net":"tcp","ech":"` + list + `"`) })
	add("vmess-json-object", func(list string) string { return vmess(`"net":"xhttp","type":"auto","extra":` + extra(list)) })
	add("vmess-json-text", func(list string) string { return vmess(`"net":"xhttp","type":"auto","extra":` + quoted(extra(list))) })
	add("vmess-json-two-ways", func(list string) string {
		return vmess(`"net":"xhttp","type":"auto","extra":` + quoted(twoWays(list)))
	})
	add("vmess-json-flat", func(list string) string {
		return vmess(`"net":"xhttp","type":"auto","downloadSettings":` + download(list))
	})
	outbound := func(stream string) string {
		return document(`[{"protocol":"trojan","settings":{"servers":[{"address":"127.0.0.1","password":"p","port":` + port + `}]},"streamSettings":{"security":"tls",` + stream + `}}]`)
	}
	add("document", func(list string) string {
		return outbound(`"network":"tcp","tlsSettings":{"serverName":"a.test","echConfigList":"` + list + `"}`)
	})
	add("document-long-s", func(list string) string {
		return outbound(`"network":"tcp","tls` + "\u017f" + `ettings":{"serverName":"a.test","echConfigLi` + "\u017f" + `t":"` + list + `"}`)
	})
	add("document-download", func(list string) string {
		return outbound(`"network":"xhttp","tlsSettings":{"serverName":"a.test"},"xhttpSettings":` + extra(list))
	})
	return links
}

func unansweredServer(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener.Addr().String()
}

// newResolverOfALink is a DNS server that keeps the names it was asked for.
func newResolverOfALink(t *testing.T) (address string, asked func() map[string]bool) {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	names := map[string]bool{}
	resolver := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		mu.Lock()
		names[query.Question[0].Name] = true
		mu.Unlock()
		_ = w.WriteMsg(new(dns.Msg).SetReply(query))
	})}
	go func() { _ = resolver.ActivateAndServe() }()
	t.Cleanup(func() { _ = resolver.Shutdown() })
	return socket.LocalAddr().String(), func() map[string]bool {
		mu.Lock()
		defer mu.Unlock()
		found := names
		names = map[string]bool{}
		return found
	}
}

func TestUnderTheBlockNoPingAsksADNSServerOfTheLinks(t *testing.T) {
	stands := tunnelStands
	t.Cleanup(func() { tunnelStands = stands })
	resolver, asked := newResolverOfALink(t)
	links := echLookupLinks(t, unansweredServer(t), resolver)
	for name, c := range map[string]struct{ block, tunnel bool }{
		"the block":              {block: true},
		"the block and a tunnel": {block: true, tunnel: true},
		"a tunnel":               {tunnel: true},
		"neither":                {},
	} {
		t.Run(name, func(t *testing.T) {
			rig := newPassRig(t)
			trafficBlock.on = c.block
			tunnelStands = func() bool { return c.tunnel }
			var names, pinged []string
			for name, link := range links {
				names, pinged = append(names, name), append(pinged, link)
			}
			payload, _ := json.Marshal(pinger.Request{Links: pinged, TimeoutMs: 2000})
			client := rig.connect(t, pipeCaller{user: rig.user})
			if resp := client.send(t, `{"action":"measure_pings","payload":`+string(payload)+`}`); !resp.OK {
				t.Fatalf("refused: %s", resp.Error)
			}
			results := map[string]string{}
			for range pinged {
				result := client.pingResult(t)
				results[names[result.Index]] = result.Error
			}
			client.waitClosed(t)
			queries := asked()
			for _, name := range names {
				if queries[name] == c.block || (results[name] == notMeasured) != c.block {
					t.Errorf("%s asked %v, %q", name, queries[name], results[name])
				}
			}
		})
	}
}

func TestTheServiceOpensNoRelayThatAsksADNSServerOfTheLinks(t *testing.T) {
	resolver, asked := newResolverOfALink(t)
	server := unansweredServer(t)
	links := echLookupLinks(t, server, resolver)
	// Mihomo would ask public resolvers.
	links["tuic"] = "tuic://" + echID + ":pw@" + server + "?sni=a.test&ech=1"
	links["anytls"] = "anytls://pw@" + server + "?sni=a.test&ech=1"
	host, port, _ := net.SplitHostPort(server)
	document, err := documentlink.Encode(documentlink.Mihomo, "", fmt.Appendf(nil, `[{"type":"trojan","server":%q,"port":%s,"password":"pw","sni":"a.test","ech-opts":{"enable":1}}]`, host, port))
	if err != nil {
		t.Fatal(err)
	}
	links["mihomo document"] = document
	for name, link := range links {
		rig := newPassRig(t)
		client := rig.connect(t, pipeCaller{user: rig.user})
		if resp := client.send(t, askForRelay(link)); resp.OK || resp.Error != string(owntraffic.Unsupported) {
			t.Errorf("%s: answered %+v", name, resp)
		}
		client.waitClosed(t)
	}
	if queries := asked(); len(queries) != 0 || !noLinkRelay() {
		t.Errorf("asked for %v", queries)
	}
}

func TestTheServiceOpensARelayWithTheECHListInTheLink(t *testing.T) {
	const list = "AEX+DQBBAAAgACAdd+scUi0IYFsXnUIU7ko2Nd9+F8M26pAGZVpz/KrWPgAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA="
	rig, server := newPassRig(t), newQuietServer(t)
	_, info := rig.openRelay(t, pipeCaller{user: rig.user}, "vless://"+echID+"@"+server.address+"?security=tls&sni=a.test&type=tcp&ech="+url.QueryEscape(list))
	download(t, info)
	(<-server.taken).Close()
}
