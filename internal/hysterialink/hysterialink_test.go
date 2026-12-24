package hysterialink

import (
	"net/url"
	"strings"
	"testing"
)

func parse(t *testing.T, query string) Link {
	t.Helper()
	l, err := Parse("hy2://pw@server.example:443?" + query)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return l
}

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		address string
		port    int
		ports   string
	}{
		{"server.example", 443, ""},
		{"server.example:8443", 8443, ""},
		{"server.example:20000-20100", 20000, "20000-20100"},
		{"server.example:8443,443", 8443, "443,8443"},
		{"server.example:443,", 443, ""},
	} {
		l, err := Parse("hy2://user:p%40ss@" + tc.address + "/?sni=edge.example#name")
		if err != nil || l.Host != "server.example" || l.Port != tc.port || l.Ports != tc.ports || l.Password != "user:p@ss" || l.SNI != "edge.example" {
			t.Errorf("failed to parse %s", tc.address)
		}
	}
}

func TestParseFinalMask(t *testing.T) {
	raw := `{"udp":[{"type":"salamander","settings":{"password":"fixture","packetSize":720}}],"quicParams":{"udpHop":{"ports":5000,"interval":"10"}}}`
	l := parse(t, "obfs=salamander&fm="+url.QueryEscape(raw))
	if l.Obfs != "gecko" || l.ObfsPassword != "fixture" || l.MinPacketSize != 720 || l.MaxPacketSize != 720 || l.Ports != "5000" || l.HopMin != 10 || l.HopMax != 10 || l.Query.Get("fm") != raw {
		t.Errorf("missing final mask settings: %+v", l)
	}
}

func TestParseKeepsMasks(t *testing.T) {
	raw := `{"tcp":[{"type":"header-custom"}],"udp":[{"type":"noise","settings":{"noise":[]}},{"type":"salamander","settings":{"password":"fixture"}}]}`
	l := parse(t, "fragment=x&noises=y&fm="+url.QueryEscape(raw)+"&fm=second")
	if l.Obfs != "salamander" || l.Query.Get("fragment") != "x" || l.Query.Get("noises") != "y" || l.Query.Get("fm") != raw || len(l.Query["fm"]) != 2 {
		t.Fatal("missing original masks or obfuscation")
	}
	if len(l.OtherMasks) != 1 || string(l.OtherMasks[0]) != `{"type":"noise","settings":{"noise":[]}}` {
		t.Fatal("missing UDP noise settings")
	}
}

func TestParseErrors(t *testing.T) {
	for _, link := range []string{
		"hysteria://private@host", "hy2://private@host:nope", "hy2://private@host:0", "hy2://private@host:nope,443",
		"hy2://private@host?fm=%7Bprivate", "hy2://private@host?obfs=private", "hy2://private@host?obfs=gecko",
	} {
		if _, err := Parse(link); err == nil || strings.Contains(err.Error(), "private") {
			t.Errorf("%s: expected a refusal without credentials", link)
		}
	}
}

// Xray, whose the mask is, reads a bare number as bits.
func TestBareRates(t *testing.T) {
	mask := func(rate string) string {
		return "fm=" + url.QueryEscape(`{"quicParams":{"brutalUp":`+rate+`,"brutalDown":`+rate+`}}`)
	}
	for query, want := range map[string]uint64{
		mask(`"100000000"`): 100e6, mask(`100000000`): 100e6, mask(`100`): 0, mask(`"100 mbps"`): 100e6,
		"up=100&down=100": 100e6, "upmbps=100&downmbps=100&" + mask(`"5 mbps"`): 100e6,
	} {
		if l := parse(t, query); l.Up != want || l.Down != want {
			t.Errorf("%s: %d up, %d down", query, l.Up, l.Down)
		}
	}
}

func TestHopIsTheFirstThatReads(t *testing.T) {
	mask := "&fm=" + url.QueryEscape(`{"udp":[{"type":"udphop","settings":{"remotePorts":"4000-4100","interval":"5-10"}}],
		"quicParams":{"udpHop":{"ports":"5000-5100","interval":30}}}`)
	for query, want := range map[string]string{
		"mport=1000&ports=2000" + mask: "1000",
		"mport=junk&ports=2000" + mask: "2000",
		"mport=junk" + mask:            "4000-4100",
		"mport=junk":                   "",
	} {
		if l := parse(t, query); l.Ports != want || l.Port != 443 {
			t.Errorf("%s: %s", query, l.Ports)
		}
	}
	if l := parse(t, mask); l.HopMin != 5 || l.HopMax != 10 {
		t.Errorf("the mask's interval: %d-%d", l.HopMin, l.HopMax)
	}
	if l := parse(t, "hop-interval=20"+mask); l.HopMin != 20 || l.HopMax != 20 {
		t.Errorf("the link's interval: %d-%d", l.HopMin, l.HopMax)
	}
}
