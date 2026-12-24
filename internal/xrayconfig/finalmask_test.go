//go:build !no_xray

package xrayconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

func maskVerdict(t *testing.T, link string) linkverdict.Verdict {
	t.Helper()
	laterHop, err := CheckLink(link, "")
	return linkverdict.From(laterHop, err)
}

func maskedDownload(download string) string {
	return xhttpLink(`{"downloadSettings":{"address":"down.example","port":443,"network":"xhttp","security":"tls",` + download + `}}`)
}

// maskedLinks names fm on a stream that runs it: over QUIC unless it lists TCP
// masks, as a server's own and as its XHTTP download's.
func maskedLinks(fm string) map[string]string {
	if strings.Contains(fm, `"tcp`) {
		return map[string]string{
			"root":     testVLESSLink + "type=tcp&security=tls&fm=" + url.QueryEscape(fm),
			"download": maskedDownload(`"finalmask":` + fm),
		}
	}
	return map[string]string{
		"root":     testVLESSLink + "type=xhttp&security=tls&alpn=h3&fm=" + url.QueryEscape(fm),
		"download": maskedDownload(`"tlsSettings":{"alpn":["h3"]},"finalmask":` + fm),
	}
}

// Both legs of an XHTTP server and every other transport share one list of masks.
func TestFinalMaskGate(t *testing.T) {
	const secret = "fixture-secret"
	custom := func(clients string) string {
		return `{"tcp":[{"type":"header-custom","settings":{"clients":[[` + clients + `]]}}]}`
	}
	noise := `{"type":"noise","settings":{"reset":%d,"noise":[{"rand":"10-20"}]}}`
	const (
		header = `{"type":"header-custom","settings":{"client":[{"rand":8}]}}`
		gecko  = `{"type":"salamander","settings":{"password":"long","packetSize":"512-1200"}}`
		wide   = `{"type":"noise","settings":{"noise":[{"rand":20000}]}}`
		seed   = `{"type":"mkcp-legacy","settings":{"value":"seed"}}`
		wechat = `{"type":"mkcp-legacy","settings":{"header":"wechat"}}`
		sudoku = `{"type":"sudoku","settings":{"password":"p"}}`
	)
	tables := []string{"xpxvvpvv", "xpxvvvpv", "xpxvvvvp", "xxppvvvv", "xxpvpvvv", "xxpvvpvv", "xxpvvvpv", "xxpvvvvp", "xxvppvvv"}
	many := strings.TrimSuffix(strings.Repeat(`{"type":"fragment","settings":{"length":5}},`, 17), ",")
	for name, tt := range map[string]struct{ mask, code string }{
		"fragment":                      {`{"tcp":[{"type":"Fragment","settings":{"packets":"tlshello","length":"10-20","delay":"10-20"}}]}`, ""},
		"every UDP mask":                {`{"udp":[{"type":"filter","settings":{"blockedSourceIPs":["10.0.0.0/8"]}},{"type":"salamander","settings":{"password":"long"}},{"type":"mkcp-legacy","settings":{"header":"wechat"}},{"type":"header-custom","settings":{"client":[{"rand":8}]}},{"type":"sudoku","settings":{"password":"p"}},{"type":"noise","settings":{"noise":[{"rand":"10-20","delay":"10-16"},{"type":"exp","packet":"<b 0x01><r 8>"}]}}]}`, ""},
		"gecko":                         {`{"udp":[{"type":"salamander","settings":{"password":"long","packetSize":"512-1200"}}]}`, ""},
		"expression":                    {custom(`{"packet":[1,2],"capture":"a"},{"transform":{"op":"concat","args":[{"reuse":"a"},{"transform":{"op":"be16","args":[{"u64":7}]}}]}}`), ""},
		"header around a proxy header":  {`{"tcp":[{"type":"proxy-protocol"},{"type":"header-custom","settings":{"clients":[[{"packet":[71,76]}]],"servers":[[{"packet":[111,107]}]]}}]}`, ""},
		"unknown QUIC setting":          {`{"quicParams":{"udpHop":{"ports":"443"}}}`, ""},
		"unknown mask field":            {`{"tcp":[{"type":"sudoku","setting":{"password":"` + secret + `"}}]}`, linkverdict.Invalid},
		"unknown list":                  {`{"tcps":[{"type":"sudoku","settings":{"password":"` + secret + `"}}]}`, linkverdict.Invalid},
		"unknown field inside":          {custom(`{"packet":[1],"delays":5}`), linkverdict.Invalid},
		"not an object":                 {`[]`, linkverdict.Invalid},
		"unknown mask":                  {`{"udp":[{"type":"turn"}]}`, linkverdict.Unsupported},
		"realm":                         {`{"udp":[{"type":"realm","settings":{"url":"realm://` + secret + `@r.example/id"}}]}`, linkverdict.Unsupported},
		"raw ICMP":                      {`{"udp":[{"type":"xicmp"}]}`, linkverdict.Unsupported},
		"DNS":                           {`{"udp":[{"type":"XDNS"}]}`, linkverdict.Unsupported},
		"minecraft":                     {`{"tcp":[{"type":"xmc"}]}`, linkverdict.Unsupported},
		"standalone header":             {`{"udp":[{"type":"header-custom","settings":{"mode":"standalone","client":[{"rand":8}]}}]}`, linkverdict.Unsupported},
		"unknown setting":               {`{"tcp":[{"type":"sudoku","settings":{"password":"` + secret + `","new":1}}]}`, linkverdict.Invalid},
		"misread setting":               {`{"tcp":[{"type":"sudoku","settings":{"password":98765432}}]}`, linkverdict.Invalid},
		"script":                        {`{"udp":[{"type":"noise","settings":{"ſcript":"` + secret + `.lua"}}]}`, ""},
		"UDP hop":                       {`{"udp":[{"type":"udphop","settings":{"mode":"perconnremote","remotePorts":"env:GLITCH_TEST_PORT","REMOTEPORTS":"443"}}]}`, ""},
		"QUIC debug":                    {`{"quicParams":{"DEBUG":true}}`, ""},
		"filter by a file":              {`{"tcp":[{"type":"Filter","settings":{"blockedSourceIPs":["ext:none.bin:cn"]}}]}`, ""},
		"UDP filter by a file":          {`{"udp":[{"type":"filter","settings":{"blockedSourceIPs":["geoip:cn"]}}]}`, ""},
		"longest fragment":              {`{"tcp":[{"type":"fragment","settings":{"lengths":[5,1073741824]}}]}`, ""},
		"overflowing fragment":          {`{"tcp":[{"type":"fragment","settings":{"lengths":[5,"100-2147483647"]}}]}`, ""},
		"empty fragments":               {`{"tcp":[{"type":"fragment","settings":{"lengths":[0,0,0,5],"delay":3000}}]}`, ""},
		"delays of many masks":          {`{"tcp":[{"type":"fragment","settings":{"length":5,"delay":6000}},{"type":"fragment","settings":{"length":5,"delay":6000}}]}`, ""},
		"custom sudoku tables":          {`{"tcp":[{"type":"sudoku","settings":{"password":"p","custom_tables":["` + strings.Join(tables[:8], `","`) + `"," XP XVVPVV"]}}]}`, ""},
		"too many sudoku tables":        {`{"tcp":[{"type":"sudoku","settings":{"customTables":["` + strings.Join(tables, `","`) + `"]}}]}`, linkverdict.Invalid},
		"tables of two masks":           {`{"tcp":[{"type":"sudoku","settings":{"customTables":["` + strings.Join(tables[:5], `","`) + `"]}},{"type":"sudoku","settings":{"customTables":["` + strings.Join(tables[:5], `","`) + `"]}}]}`, linkverdict.Invalid},
		"ASCII sudoku":                  {`{"tcp":[{"type":"sudoku","settings":{"ascii":"ASCII","customTable":"ignored"}}]}`, ""},
		"malformed sudoku table":        {`{"tcp":[{"type":"sudoku","settings":{"customTable":"xxxpvvvv"}}]}`, linkverdict.Invalid},
		"unknown sudoku mode":           {`{"udp":[{"type":"sudoku","settings":{"ascii":"utf8"}}]}`, linkverdict.Invalid},
		"sudoku thrice":                 {`{"tcp":[` + sudoku + `,` + sudoku + `,` + sudoku + `]}`, linkverdict.Invalid},
		"gecko thrice":                  {`{"udp":[` + gecko + `,` + gecko + `,` + gecko + `]}`, linkverdict.Invalid},
		"two noises":                    {`{"udp":[` + fmt.Sprintf(noise, 0) + `,` + fmt.Sprintf(noise, 0) + `]}`, ""},
		"repeated noise":                {`{"udp":[` + fmt.Sprintf(noise, 30) + `]}`, ""},
		"noise repeating another":       {`{"udp":[` + fmt.Sprintf(noise, 0) + `,` + fmt.Sprintf(noise, 30) + `]}`, ""},
		"wide noise under a header":     {`{"udp":[` + wide + `,` + header + `]}`, ""},
		"wide noise under gecko":        {`{"udp":[` + wide + `,` + gecko + `]}`, ""},
		"wide noise outside":            {`{"udp":[` + header + `,` + wide + `]}`, ""},
		"gecko inside a header":         {`{"udp":[` + header + `,` + gecko + `]}`, linkverdict.Invalid},
		"sudoku inside a header":        {`{"udp":[` + header + `,` + sudoku + `]}`, linkverdict.Invalid},
		"gecko around a header":         {`{"udp":[` + gecko + `,` + header + `]}`, ""},
		"seed inside a header":          {`{"udp":[` + seed + `,` + wechat + `]}`, ""},
		"header inside a seed":          {`{"udp":[` + wechat + `,` + seed + `]}`, linkverdict.Invalid},
		"endless text":                  {`{"tcp":[{"type":"fragment","settings":{"lengths":[5` + strings.Repeat(",5", 40000) + `]}}]}`, linkverdict.Invalid},
		"short salamander":              {`{"udp":[{"type":"salamander","settings":{"password":"abc"}}]}`, linkverdict.Invalid},
		"header around sudoku":          {`{"udp":[{"type":"sudoku","settings":{"password":"p"}},{"type":"header-custom","settings":{"client":[{"rand":8}]}}]}`, linkverdict.Invalid},
		"UDP header past packet":        {`{"udp":[{"type":"header-custom","settings":{"client":[{"rand":1500}]}},{"type":"header-custom","settings":{"client":[{"rand":1500}]}}]}`, linkverdict.Invalid},
		"sudoku tables":                 {`{"tcp":[{"type":"sudoku","settings":{"custom_tables":["a` + strings.Repeat(`","a`, 16) + `"]}}]}`, linkverdict.Invalid},
		"too many":                      {`{"tcp":[` + many + `]}`, ""},
		"negative fragment":             {`{"tcp":[{"type":"fragment","settings":{"lengths":["-5-3",5]}}]}`, ""},
		"endless fragment":              {`{"tcp":[{"type":"fragment","settings":{"length":5,"delay":600000}}]}`, ""},
		"endless header":                {custom(`{"rand":1,"delay":6000},{"rand":1,"delay":6000}`), linkverdict.Invalid},
		"endless noise":                 {`{"udp":[{"type":"noise","settings":{"noise":[{"rand":1,"delay":6000},{"rand":1,"delay":6000}]}}]}`, ""},
		"huge random":                   {custom(`{"rand":70000}`), linkverdict.Invalid},
		"huge noise":                    {`{"udp":[{"type":"noise","settings":{"noise":[{"type":"exp","packet":"<r 65535><r 65535>"}]}}]}`, ""},
		"negative noise":                {`{"udp":[{"type":"noise","settings":{"noise":[{"rand":"-5-3"}]}}]}`, ""},
		"doubling header":               {custom(`{"rand":40000,"capture":"a"},{"transform":{"op":"concat","args":[{"reuse":"a"},{"reuse":"a"}]}}`), linkverdict.Invalid},
		"wrapping slice":                {custom(`{"transform":{"op":"slice","args":[{"bytes":[1,2]},{"u64":18446744073709551615},{"u64":2}]}}`), linkverdict.Invalid},
		"computed pad":                  {custom(`{"transform":{"op":"pad","args":[{"bytes":[1]},{"transform":{"op":"shl","args":[{"u64":1},{"u64":40}]}},{"bytes":[0]}]}}`), linkverdict.Invalid},
		"random past an int":            {custom(`{"rand":1},{"rand":2147483647}`), linkverdict.Invalid},
		"UDP random past an int":        {`{"udp":[{"type":"header-custom","settings":{"client":[{"rand":1},{"rand":2147483647},{"rand":2147483647},{"rand":50}]}}]}`, linkverdict.Invalid},
		"noise past an int":             {`{"udp":[{"type":"noise","settings":{"noise":[{"rand":2147483647},{"rand":2147483647},{"rand":3}]}},` + header + `]}`, ""},
		"two custom headers":            {`{"tcp":[{"type":"header-custom","settings":{"servers":[[{"packet":[1]}]]}},{"type":"header-custom","settings":{"clients":[[{"packet":[1]}]]}}]}`, linkverdict.Unsupported},
		"unread fragment on a header":   {`{"tcp":[{"type":"fragment","settings":{"new":1}},{"type":"header-custom","settings":{"clients":[[{"packet":[1]}]]}}]}`, ""},
		"unread fragment by a stranger": {`{"tcp":[{"type":"fragment","settings":{"new":1}},{"type":"xmc"}]}`, linkverdict.Unsupported},
		"unknown variable":              {custom(`{"reuse":"a"}`), linkverdict.Invalid},
	} {
		for leg, link := range maskedLinks(tt.mask) {
			t.Run(name+"/"+leg, func(t *testing.T) {
				got := maskVerdict(t, link)
				if got.Carried != (tt.code == "") || got.Code != tt.code {
					t.Fatalf("verdict = %+v, want code %q", got, tt.code)
				}
				_, err := BuildConfig([]string{link}, BalancerOptions{}, RoutingProfile{}, "none")
				if text := fmt.Sprint(got.Detail, err); strings.Contains(text, secret) || strings.Contains(text, "98765432") {
					t.Fatalf("the refusal quotes the settings: %s", text)
				}
			})
		}
	}
}

// dialled is what Xray dials with for link: the server's stream, or the
// download's where it has one.
func dialled(t *testing.T, link string) *xrayConf.StreamConfig {
	t.Helper()
	ob, _, err := outboundFromLink(link, OutboundTag, keepHost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildCoreConfig(&xrayConf.Config{OutboundConfigs: []xrayConf.OutboundDetourConfig{*ob}}, nil, ""); err != nil {
		t.Fatal(err)
	}
	if xhttp := ob.StreamSetting.XHTTPSettings; xhttp != nil && xhttp.DownloadSettings != nil {
		return xhttp.DownloadSettings
	}
	return ob.StreamSetting
}

// What a stream does not run cannot cost its server the link.
func TestMasksOfTheOtherNetworkAreLeftOut(t *testing.T) {
	const tcp, udp = `"tcp":[{"type":"xmc"}]`, `"udp":[{"type":"realm","settings":{}},{"type":"mkcp-original"}],"quicParams":{"debug":true,"congestion":"cubic"}`
	for name, link := range map[string]string{
		"UDP on TCP":             testVLESSLink + "type=tcp&security=tls&fm=" + url.QueryEscape(`{`+udp+`}`),
		"UDP on a TCP download":  maskedDownload(`"finalmask":{` + udp + `}`),
		"TCP on QUIC":            testVLESSLink + "type=xhttp&security=tls&alpn=h3&fm=" + url.QueryEscape(`{`+tcp+`}`),
		"TCP on a QUIC download": maskedDownload(`"tlsSettings":{"alpn":["h3"]},"finalmask":{` + tcp + `}`),
	} {
		if got := maskVerdict(t, link); !got.Carried || !got.LaterHop {
			t.Errorf("%s: %+v", name, got)
			continue
		}
		if mask := dialled(t, link).FinalMask; len(mask.Tcp)+len(mask.Udp) != 0 || mask.QuicParams != nil {
			t.Errorf("%s: %+v", name, mask)
		}
	}
}

// A server never sees how its client cuts a stream or what noise it sends, so
// neither costs it the link.
func TestOnlyWhatTheServerNeedsIsKept(t *testing.T) {
	const (
		sudoku = `{"type":"sudoku","settings":{"password":"p"}}`
		custom = `{"type":"header-custom","settings":{"client":[{"rand":8}]}}`
		noise  = `{"type":"noise","settings":{"noise":[{"rand":20000}]}}`
	)
	for name, tt := range map[string]struct {
		mask     string
		tcp, udp []string
	}{
		"good fragment":     {`{"tcp":[{"type":"fragment","settings":{"length":5}},` + sudoku + `]}`, []string{"fragment", "sudoku"}, nil},
		"endless fragment":  {`{"tcp":[{"type":"Fragment","settings":{"length":5,"delay":600000}},` + sudoku + `]}`, []string{"sudoku"}, nil},
		"script":            {`{"udp":[{"type":"noise","settings":{"script":"x.lua"}},` + custom + `]}`, nil, []string{"header-custom"}},
		"noise in a header": {`{"udp":[` + noise + `,` + custom + `]}`, nil, []string{"header-custom"}},
		"hop":               {`{"udp":[{"type":"UDPHop","settings":{"remotePorts":"443"}},` + custom + `],"quicParams":{"congestion":"Brutal","keepAlivePeriod":10}}`, nil, []string{"header-custom"}},
	} {
		for leg, link := range maskedLinks(tt.mask) {
			if got := maskVerdict(t, link); !got.Carried {
				t.Errorf("%s/%s: %+v", name, leg, got)
				continue
			}
			mask := dialled(t, link).FinalMask
			kinds := func(masks []xrayConf.Mask) (kinds []string) {
				for _, m := range masks {
					kinds = append(kinds, m.Type)
				}
				return kinds
			}
			if tcp, udp := kinds(mask.Tcp), kinds(mask.Udp); !slices.Equal(tcp, tt.tcp) || !slices.Equal(udp, tt.udp) {
				t.Errorf("%s/%s runs %v and %v, want %v and %v", name, leg, tcp, udp, tt.tcp, tt.udp)
			}
			if params := mask.QuicParams; params != nil && (params.Congestion != "" || params.KeepAlivePeriod != 10) {
				t.Errorf("%s/%s: %+v", name, leg, params)
			}
		}
	}
}

func TestVerdictBuildsNoSudokuTable(t *testing.T) {
	links := maskedLinks(`{"tcp":[{"type":"sudoku","settings":{"password":"asked for a verdict alone"}}]}`)
	maskVerdict(t, testVLESSLink+"type=tcp&security=tls")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if got := maskVerdict(t, links["root"]); !got.Carried {
		t.Fatalf("verdict = %+v", got)
	}
	runtime.ReadMemStats(&after)
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 1<<20 {
		t.Errorf("a verdict took %d bytes", grown)
	}
}

// loopedPackets hands a mask's packets to sent and reads what it is given.
type loopedPackets struct {
	net.PacketConn
	sent func([]byte)
	read []byte
}

func (c *loopedPackets) WriteTo(p []byte, _ net.Addr) (int, error) { c.sent(p); return len(p), nil }
func (c *loopedPackets) Close() error                              { return nil }
func (c *loopedPackets) LocalAddr() net.Addr                       { return &net.UDPAddr{IP: net.IPv4zero} }
func (c *loopedPackets) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.read == nil {
		return 0, nil, net.ErrClosed
	}
	n := copy(p, c.read)
	c.read = nil
	return n, &net.UDPAddr{IP: net.IPv4zero}, nil
}

// wear wraps a connection to nowhere in the masks link runs.
func wear(t *testing.T, link string, packets *loopedPackets) (tcp, udp net.Conn) {
	t.Helper()
	mask := dialled(t, link).FinalMask
	var tcpList []finalmask.TCPMask
	for _, m := range mask.Tcp {
		built, err := m.Build(true)
		if err != nil {
			t.Fatal(err)
		}
		tcpList = append(tcpList, built.(finalmask.TCPMask))
	}
	var udpList []finalmask.UDPMask
	for _, m := range mask.Udp {
		built, err := m.Build(false)
		if err != nil {
			t.Fatal(err)
		}
		udpList = append(udpList, built.(finalmask.UDPMask))
	}
	masks := finalmask.NewFinalMask(tcpList, udpList,
		func(context.Context, xrayNet.Destination) (net.Conn, error) { return nowhereConn{}, nil }, nil,
		func(context.Context, xrayNet.Destination) (net.PacketConn, net.Addr, error) {
			return packets, &net.UDPAddr{IP: net.IPv4zero}, nil
		}, nil)
	tcp, err := masks.DialTCP(context.Background(), xrayNet.Destination{})
	if err != nil {
		t.Fatal(err)
	}
	udp, err = masks.DialUDP(context.Background(), xrayNet.Destination{})
	if err != nil {
		t.Fatal(err)
	}
	return tcp, udp
}

// Run with GOARCH=386 too: there Xray's lengths are 32 bits wide.
func TestCarriedMasksCarryAPacket(t *testing.T) {
	const (
		header = `{"type":"header-custom","settings":{"client":[{"rand":1024}]}}`
		gecko  = `{"type":"salamander","settings":{"password":"long","packetSize":"512-1200"}}`
		noise  = `{"type":"noise","settings":{"noise":[{"rand":%d}]}}`
	)
	hello := make([]byte, 205)
	hello[0], hello[4] = 22, 200
	for name, fm := range map[string]string{
		"fragment to the end":      `{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":[5,2147483647]}}]}`,
		"longest fragment":         `{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":[5,1073741824]}}]}`,
		"noise under a header":     `{"udp":[` + fmt.Sprintf(noise, 6<<10) + `,` + header + `]}`,
		"noise under gecko":        `{"udp":[` + fmt.Sprintf(noise, 6<<10) + `,` + gecko + `]}`,
		"wider noise under header": `{"udp":[` + fmt.Sprintf(noise, 9000) + `,` + header + `]}`,
		"wider noise under gecko":  `{"udp":[` + fmt.Sprintf(noise, 9000) + `,` + gecko + `]}`,
	} {
		t.Run(name, func(t *testing.T) {
			link := maskedLinks(fm)["root"]
			if !maskVerdict(t, link).Carried {
				return
			}
			tcp, udp := wear(t, link, &loopedPackets{sent: func([]byte) {}})
			defer udp.Close()
			if n, err := tcp.Write(slices.Clone(hello)); n != len(hello) || err != nil {
				t.Errorf("hello: wrote %d, %v", n, err)
			}
			if _, err := udp.Write(append([]byte{0xc0}, make([]byte, 1251)...)); err != nil {
				t.Error(err)
			}
		})
	}
}

// A packet the seed opens can be shorter than the header it is to hold.
func TestCarriedMasksReadAShortPacket(t *testing.T) {
	seed := `{"type":"mkcp-legacy","settings":{"value":"seed"}}`
	var short []byte
	_, sender := wear(t, maskedLinks(`{"udp":[` + seed + `]}`)["root"], &loopedPackets{sent: func(p []byte) { short = slices.Clone(p) }})
	if _, err := sender.Write([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	for _, around := range []string{`{"type":"mkcp-legacy","settings":{"header":"wechat"}}`, `{"type":"salamander","settings":{"password":"long"}}`, `{"type":"mkcp-legacy"}`, seed} {
		for _, fm := range []string{`{"udp":[` + around + `,` + seed + `]}`, `{"udp":[` + seed + `,` + around + `]}`} {
			link := maskedLinks(fm)["root"]
			if maskVerdict(t, link).Carried {
				_, reader := wear(t, link, &loopedPackets{read: slices.Clone(short)})
				_, _ = reader.Read(make([]byte, 1452))
			}
		}
	}
}

func TestXHTTPDownloadCannotChooseItsSocket(t *testing.T) {
	const chosen = `{"interface":"eth9","Interface":"glitch-server-socket:1","mark":7,"TPROXY":"tproxy","customſockopt":[{"type":"int","opt":"1","value":"1"}],"tcpKeepAliveInterval":25}`
	link := maskedDownload(`"SockOpt":` + chosen + `,"tlsSettings":{"serverName":"kept","echSockopt":` + chosen + `}`)
	if got := maskVerdict(t, link); !got.Carried || !got.LaterHop {
		t.Fatalf("verdict = %+v", got)
	}
	download := dialled(t, link)
	if download.Address.String() != "down.example" || download.TLSSettings.ServerName != "kept" {
		t.Errorf("download = %+v", download)
	}
	for _, socket := range []*xrayConf.SocketConfig{download.SocketSettings, download.TLSSettings.ECHSocketSettings} {
		if socket.Interface != "" || socket.Mark != 0 || socket.TProxy != "" || len(socket.CustomSockopt) != 0 || socket.TCPKeepAliveInterval != 25 {
			t.Errorf("socket = %+v", socket)
		}
	}
	for _, option := range []string{`"dialerProxy":"direct"`, `"DialerProxy":"direct"`} {
		for name, link := range map[string]string{
			"download":   maskedDownload(`"sockopt":{` + option + `}`),
			"folded":     maskedDownload(`"SockOpt":{` + option + `}`),
			"ECH lookup": maskedDownload(`"tlsSettings":{"echSockopt":{` + option + `}}`),
		} {
			if got := maskVerdict(t, link); got.Carried || got.Code != linkverdict.Unsafe {
				t.Errorf("%s with %s: %+v", name, option, got)
			}
		}
	}
	const asPanelsWrite = `{"mark":0,"TProxy":"Off","dialerProxy":"","interface":"","customSockopt":[],"tcpKeepAliveInterval":25}`
	if got := maskVerdict(t, maskedDownload(`"sockopt":`+asPanelsWrite+`,"tlsSettings":{"echSockopt":`+asPanelsWrite+`}`)); !got.Carried {
		t.Errorf("socket settings that choose nothing: %+v", got)
	}
}

func TestXHTTPDownloadLeavesItsNameToTheSession(t *testing.T) {
	for _, lookup := range []string{
		`{"domainStrategy":"ForceIPv6","addressPortStrategy":"SrvPortOnly","tcpKeepAliveInterval":25}`,
		`{"DomainStrategy":"UseIP","ADDRESSPORTSTRATEGY":"TxtPortAndAddress","tcpKeepAliveInterval":25}`,
	} {
		link := maskedDownload(`"SockOpt":` + lookup + `,"tlsSettings":{"echSockopt":` + lookup + `}`)
		if got := maskVerdict(t, link); !got.Carried || !got.LaterHop {
			t.Errorf("%s: %+v", lookup, got)
			continue
		}
		download := dialled(t, link)
		for _, socket := range []*xrayConf.SocketConfig{download.SocketSettings, download.TLSSettings.ECHSocketSettings} {
			if socket.DomainStrategy != "" || socket.AddressPortStrategy != "" || socket.TCPKeepAliveInterval != 25 {
				t.Errorf("socket = %+v", socket)
			}
		}
	}
}

// Xray never dials a download's own download, so nothing in it is read.
func TestDownloadOfADownloadIsLeftOut(t *testing.T) {
	const deep = `"downloadSettings":{"address":"deep.example","port":443,"network":"xhttp","sockopt":{"mark":7},"finalmask":{"udp":[{"type":"realm"}]}}`
	for _, settings := range []string{`"xhttpSettings":{` + deep + `}`, `"splithttpSettings":{"extra":{` + deep + `}}`} {
		link := maskedDownload(settings)
		if got := maskVerdict(t, link); !got.Carried || !got.LaterHop {
			t.Errorf("%s: %+v", settings, got)
			continue
		}
		download := dialled(t, link)
		for _, xhttp := range []*xrayConf.SplitHTTPConfig{download.XHTTPSettings, download.SplitHTTPSettings} {
			if xhttp != nil && (xhttp.DownloadSettings != nil || xhttp.Extra != nil) {
				t.Errorf("%s: %+v", settings, xhttp)
			}
		}
	}
}

func TestXHTTPSizesThatStopTheProcess(t *testing.T) {
	const padding = `"xPaddingBytes":"1-2147483647"`
	for _, extra := range []string{`{` + padding + `}`, `{"downloadSettings":{"address":"down.example","port":443,"network":"xhttp","xhttpSettings":{` + padding + `}}}`} {
		if got := maskVerdict(t, xhttpLink(extra)); got.Carried || got.Code != linkverdict.Invalid {
			t.Errorf("%s: %+v", extra, got)
		}
	}
	timed := dialled(t, xhttpLink(`{"scMinPostsIntervalMs":"2147483000-2147483647","scMaxEachPostBytes":"1000000-2147483647"}`)).XHTTPSettings
	if wait := timed.ScMinPostsIntervalMs; wait.From != 10_000 || wait.To != 10_000 {
		t.Errorf("posts wait for %s", wait)
	}
	if post := timed.ScMaxEachPostBytes; post.From != 1_000_000 || post.To != 4<<20 {
		t.Errorf("posts hold %s", post)
	}
	for value, from := range map[string]int32{`"0-100"`: 0, `"-5--1"`: 0, `-1`: 0, `"1000-2000"`: 1000} {
		link := xhttpLink(`{"SCMAXEACHPOSTBYTES":` + value + `}`)
		if got := maskVerdict(t, link); !got.Carried {
			t.Errorf("posts of %s: %+v", value, got)
		} else if got := dialled(t, link).XHTTPSettings.ScMaxEachPostBytes; got.From != from || got.To < from {
			t.Errorf("posts of %s run as %s", value, got)
		}
	}
}

func TestXHTTPHostThatCannotBeWritten(t *testing.T) {
	const host = "%EF%BF%BD.example"
	for name, link := range map[string]string{
		"host":           testVLESSLink + "type=xhttp&security=tls&host=" + host,
		"server's name":  "vless://" + testVMessUUID + "@" + host + ":443?type=xhttp&security=tls",
		"download":       maskedDownload(`"xhttpSettings":{"host":"\ufffd.example"}`),
		"VMess and HTTP": "vmess://" + testVMessUUID + "@127.0.0.1:443?type=xhttp&host=" + host,
	} {
		if got := maskVerdict(t, link); got.Code != linkverdict.Invalid {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := maskVerdict(t, testVLESSLink+"type=xhttp&security=tls&host=b%C3%BCcher.example:8443"); !got.Carried {
		t.Errorf("a name in letters: %+v", got)
	}
}

func TestQUICParamsHoldNoMoreThanTheirLimit(t *testing.T) {
	const huge = `{"quicParams":{"debug":true,"initStreamReceiveWindow":18446744073709551615,"maxStreamReceiveWindow":8388608,"initConnectionReceiveWindow":18446744073709551615,"maxConnectionReceiveWindow":18446744073709551615,"maxIncomingStreams":1000000,"keepAlivePeriod":10}}`
	want, _ := json.Marshal(xrayConf.QuicParamsConfig{
		InitStreamReceiveWindow: 64 << 20, MaxStreamReceiveWindow: 8 << 20,
		InitConnectionReceiveWindow: 64 << 20, MaxConnectionReceiveWindow: 64 << 20, KeepAlivePeriod: 10,
	})
	for leg, link := range maskedLinks(huge) {
		if got := maskVerdict(t, link); !got.Carried {
			t.Errorf("%s: %+v", leg, got)
			continue
		}
		if got, _ := json.Marshal(dialled(t, link).FinalMask.QuicParams); string(got) != string(want) {
			t.Errorf("%s: %s, want %s", leg, got, want)
		}
	}
}

func TestQUICParamsReachOnlyQUIC(t *testing.T) {
	brutal := "&fm=" + url.QueryEscape(`{"quicParams":{"congestion":"brutal"}}`)
	windows := "&fm=" + url.QueryEscape(`{"quicParams":{"maxIdleTimeout":20}}`)
	h3 := testVLESSLink + "type=xhttp&security=tls&alpn=h3"
	for link, want := range map[string]int64{h3 + windows: 20, testVLESSLink + "type=tcp&security=tls" + windows: 0, testVLESSLink + "type=xhttp&security=tls&alpn=h2" + brutal: 0} {
		ob, _, err := outboundFromLink(link, OutboundTag, keepHost)
		if err != nil {
			t.Fatal(err)
		}
		var got int64
		if params := ob.StreamSetting.FinalMask.QuicParams; params != nil {
			got = params.MaxIdleTimeout
		}
		if got != want {
			t.Errorf("idle timeout = %d, want %d", got, want)
		}
	}
}

// Xray refuses an idle timeout under four seconds wherever it reads one.
func TestDownloadWithoutQUICRunsWithoutItsSettings(t *testing.T) {
	const mask = `"FinalMask":{"udp":[{"type":"noise"}],"QuicParams":{"maxIdleTimeout":2}}`
	if got := maskVerdict(t, maskedDownload(mask)); !got.Carried || !got.LaterHop {
		t.Errorf("over TCP: %+v", got)
	}
	if got := maskVerdict(t, maskedDownload(`"tlsSettings":{"alpn":["h3"]},`+mask)); got.Carried {
		t.Error("over HTTP/3 the settings vanished")
	}
	ob, _, err := outboundFromLink(maskedDownload(mask), OutboundTag, keepHost)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := resolveXHTTPExtra(ob.StreamSetting.XHTTPSettings)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.DownloadSettings; got.Address.String() != "down.example" || len(got.FinalMask.Udp) != 0 || got.FinalMask.QuicParams != nil {
		t.Errorf("download = %+v", got)
	}
}

func TestLinkCannotSwitchOnDebugOutput(t *testing.T) {
	key := strings.Repeat("A", 43)
	for name, settings := range map[string]string{
		"TLS key log":     `"security":"tls","tlsSettings":{"serverName":"kept","MASTERKEYLOG":"fixture.log"}`,
		"REALITY key log": `"security":"reality","realitySettings":{"serverName":"kept","fingerprint":"chrome","publicKey":"` + key + `","masterKeyLog":"a","masterkeylog":"fixture.log"}`,
		"REALITY output":  `"security":"reality","RealitySettings":{"serverName":"kept","fingerprint":"chrome","publicKey":"` + key + `","ſhow":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			link := xhttpLink(`{"downloadSettings":{"address":"down.example","port":443,"network":"xhttp",` + settings + `}}`)
			if got := maskVerdict(t, link); !got.Carried || !got.LaterHop {
				t.Fatalf("verdict = %+v", got)
			}
			download := dialled(t, link)
			if tls := download.TLSSettings; tls != nil && (tls.MasterKeyLog != "" || tls.ServerName != "kept") {
				t.Errorf("TLS = %+v", tls)
			}
			if r := download.REALITYSettings; r != nil && (r.Show || r.MasterKeyLog != "" || r.ServerName != "kept") {
				t.Errorf("REALITY = %+v", r)
			}
		})
	}
}

func TestCustomHeaderNeedsTLSUnderGRPC(t *testing.T) {
	const custom = `{"type":"Header-Custom","settings":{"clients":[[{"packet":[1]}]]}}`
	header := "&fm=" + url.QueryEscape(`{"tcp":[{"type":"fragment","settings":{"length":5}},`+custom+`]}`)
	proxied := "&fm=" + url.QueryEscape(`{"tcp":[{"type":"proxy-protocol"},`+custom+`]}`)
	proxiedInside := "&fm=" + url.QueryEscape(`{"tcp":[`+custom+`,{"type":"proxy-protocol"}]}`)
	for query, code := range map[string]string{
		"type=grpc&security=none" + header:        linkverdict.Unsupported,
		"type=grpc&security=none" + proxiedInside: linkverdict.Unsupported,
		"type=grpc&security=none" + proxied:       "",
		"type=grpc&security=tls" + header:         "",
		"type=grpc&security=reality&sni=a.example&fp=chrome&pbk=" + strings.Repeat("A", 43) + header: "",
		"type=ws&security=none" + header: "",
	} {
		got := maskVerdict(t, testLocalVLESS+query)
		if got.Carried != (code == "") || got.Code != code {
			t.Errorf("%s: %+v, want code %q", query, got, code)
		}
	}
}

func TestOlderFragmentAndNoises(t *testing.T) {
	const base = testVLESSLink + "type=tcp&security=tls"
	for name, tt := range map[string]struct{ query, tcp, udp string }{
		"fragment":        {"fragment=10-20,5-10,tlshello", `{"delay":"5-10","length":"10-20","packets":"tlshello"}`, ""},
		"fragment splits": {"fragment=3,1,tlshello,4", `{"delay":"1","length":"3","maxSplit":"4","packets":"tlshello"}`, ""},
		"noises":          {"noises=rand,50-150,10-50,ip", "", `{"noise":[{"delay":"10-50","rand":"50-150"}]}`},
		"two noises": {"noises=" + url.QueryEscape("rand:5-10,1&base64:AAEC,2"), "",
			`{"noise":[{"delay":"1","rand":"5-10"},{"delay":"2","packet":"AAEC","type":"base64"}]}`},
		"unread":        {"fragment=1&noises=rand", "", ""},
		"out of bounds": {"fragment=10,600000,tlshello&noises=lua,x,1", "", ""},
		"beside fm":     {"fragment=3,1,tlshello&fm=" + url.QueryEscape(`{"udp":[{"type":"noise"}]}`), "", "<nil>"},
	} {
		t.Run(name, func(t *testing.T) {
			stream := base
			if tt.udp != "" {
				stream = testVLESSLink + "type=xhttp&security=tls&alpn=h3"
			}
			ob, _, err := outboundFromLink(stream+"&"+tt.query, OutboundTag, keepHost)
			if err != nil {
				t.Fatal(err)
			}
			mask := ob.StreamSetting.FinalMask
			if mask == nil {
				mask = &xrayConf.FinalMask{}
			}
			settings := func(masks []xrayConf.Mask) string {
				if len(masks) == 0 {
					return ""
				}
				if masks[0].Settings == nil {
					return "<nil>"
				}
				return string(*masks[0].Settings)
			}
			if tcp, udp := settings(mask.Tcp), settings(mask.Udp); tcp != tt.tcp || udp != tt.udp {
				t.Errorf("mask settings = %q and %q, want %q and %q", tcp, udp, tt.tcp, tt.udp)
			}
		})
	}
}
