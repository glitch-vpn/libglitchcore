package linkcheck

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/routing"
)

type linkCase struct {
	Name          string
	Link          string
	Fingerprint   string
	XrayCarried   *bool
	MihomoCarried *bool
	XrayCode      string
	MihomoCode    string
}

func cases(t testing.TB) []linkCase {
	t.Helper()
	data, err := os.ReadFile("testdata/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []linkCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	names := make(map[string]bool, len(cases))
	for _, c := range cases {
		if c.Name == "" || names[c.Name] {
			t.Fatalf("empty or duplicate case name %q", c.Name)
		}
		names[c.Name] = true
	}
	for i := 1; i <= 107; i++ {
		if name := fmt.Sprintf("b0666-%03d", i); !names[name] {
			t.Fatalf("missing B-0666 review case %s", name)
		}
	}
	return cases
}

func testStartParity(t *testing.T, engine string, build func(string, string) error) {
	t.Helper()
	inputs := cases(t)
	results := make([]Result, len(inputs))
	for i, c := range inputs {
		results[i] = Check(Request{Links: []string{c.Link}, Fingerprint: c.Fingerprint}).Results[0]
	}
	for i, c := range inputs {
		t.Run(c.Name, func(t *testing.T) {
			got, pinned, code := results[i].Xray, c.XrayCarried, c.XrayCode
			if engine == "mihomo" {
				got, pinned, code = results[i].Mihomo, c.MihomoCarried, c.MihomoCode
			}
			want := linkverdict.From(false, build(c.Link, c.Fingerprint))
			if got.Carried != want.Carried || got.Code != want.Code {
				t.Errorf("check = %+v, start build = %+v", got, want)
			}
			if pinned != nil && got.Carried != *pinned {
				t.Errorf("check = %+v, fixture expects carried = %t", got, *pinned)
			}
			if code != "" && got.Code != code {
				t.Errorf("check = %+v, fixture expects code %q", got, code)
			}
			assertVerdict(t, got)
		})
	}
}

const chainPoolLink = "ss://chacha20-ietf-poly1305:fixture-password@192.0.2.10:8388#pool"

func chainProfile(first, later string) routing.Profile {
	return routing.Profile{
		Tiers: []routing.Tier{{Routes: []routing.Route{{To: "chain", Match: []string{"full:chain.example"}}}}},
		Targets: &routing.Targets{
			Version: routing.TargetsVersion,
			Servers: []routing.TargetServer{{ID: "first", Link: first}, {ID: "later", Link: later}},
			Chains:  []routing.TargetChain{{ID: "chain", Hops: []string{"first", "later"}}},
		},
	}
}

func testLaterHopParity(t *testing.T, verdict func(Result) linkverdict.Verdict, build func(string, string) error) {
	t.Helper()
	for _, c := range cases(t) {
		t.Run(c.Name, func(t *testing.T) {
			got := verdict(Check(Request{Links: []string{c.Link}, Fingerprint: c.Fingerprint}).Results[0])
			if err := build(c.Link, c.Fingerprint); got.LaterHop != (err == nil) {
				t.Errorf("check = %+v, chain start build error = %v", got, err)
			}
		})
	}
}

func assertVerdict(t *testing.T, v linkverdict.Verdict) {
	t.Helper()
	if v.Carried {
		if v.Code != "" || v.Detail != "" {
			t.Errorf("accepted link has refusal: %+v", v)
		}
		return
	}
	codes := []string{linkverdict.NotInBuild, linkverdict.Protocol, linkverdict.Malformed, linkverdict.Unsupported,
		linkverdict.Unsafe, linkverdict.Invalid, linkverdict.Engine}
	if !slices.Contains(codes, v.Code) || v.Detail == "" || v.Code == linkverdict.NotInBuild && v.LaterHop {
		t.Errorf("invalid refusal: %+v", v)
	}
	first, _ := utf8.DecodeRuneInString(v.Detail)
	if !unicode.IsLower(first) || strings.HasSuffix(v.Detail, ".") {
		t.Errorf("core detail is not in Go error style: %q", v.Detail)
	}
}

func TestJSONPreservesOrderAndDoesNotEchoInput(t *testing.T) {
	refused := "vless://not-a-uuid-secret@server-secret.example:443?security=tls&fp=bad-fingerprint-secret"
	accepted := "socks5://proxy.example:1080"
	request, err := json.Marshal(Request{Links: []string{refused, accepted, refused}})
	if err != nil {
		t.Fatal(err)
	}
	out := JSON(request)
	if strings.Contains(out, "secret") {
		t.Fatal("verdict echoed an input value")
	}
	var response Response
	if err := json.Unmarshal([]byte(out), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Results) != 3 || response.Results[0] != response.Results[2] {
		t.Fatalf("result order or length changed: %+v", response)
	}
	first, second := response.Results[0], response.Results[1]
	for _, pair := range [][2]linkverdict.Verdict{{first.Xray, second.Xray}, {first.Mihomo, second.Mihomo}} {
		if pair[0].Carried || (pair[0].Code != linkverdict.NotInBuild && !pair[1].Carried) {
			t.Errorf("expected a refusal followed by an acceptance (or two missing-engine verdicts): %+v", pair)
		}
	}
	for _, r := range response.Results {
		assertVerdict(t, r.Xray)
		assertVerdict(t, r.Mihomo)
	}
	if got := JSON([]byte(`{"links":[]}`)); got != `{"results":[]}` {
		t.Errorf("empty results = %s", got)
	}
	for _, bad := range []string{`{"secret":`, `{"links":{"secret":"secret"}}`, `null`} {
		if got := JSON([]byte(bad)); got != `{"error":"Invalid link check request."}` {
			t.Error("malformed request did not return the fixed error")
		}
	}
}

func benchmarkCheck(b *testing.B, check func(string, string) (bool, error)) {
	corpus := cases(b)
	b.Run("case-file", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			c := corpus[i%len(corpus)]
			_ = linkverdict.From(check(c.Link, c.Fingerprint))
		}
	})
	b.Run("accepted-vless", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			v := linkverdict.From(check("vless://00000000-0000-4000-8000-000000000001@server.example:443?security=tls&encryption=none", "chrome"))
			if !v.Carried {
				b.Fatal(v)
			}
		}
	})
}
