package sharelink

import "testing"

func TestParseShadowsocksReadsTheSameServerFromEveryForm(t *testing.T) {
	for link, want := range map[string]Shadowsocks{
		"ss://2022-blake3-aes-256-gcm:a%2Bb%2Fc%3D@192.0.2.1:8888/#n":  {"2022-blake3-aes-256-gcm", "a+b/c=", "192.0.2.1", 8888},
		"ss://2022-blake3-aes-128-gcm:server:user@[2001:db8::1]:443":   {"2022-blake3-aes-128-gcm", "server:user", "2001:db8::1", 443},
		"ss://YWVzLTI1Ni1nY206aHVudGVyMg%3D%3D@192.0.2.1:8388/?x=1#%z": {"aes-256-gcm", "hunter2", "192.0.2.1", 8388},
		"ss://YWVzLTI1Ni1nY206YWE/eA==@192.0.2.1:8388":                 {"aes-256-gcm", "aa?x", "192.0.2.1", 8388},
		"ss://aes-256-gcm:a/b@192.0.2.1:8388/#n":                       {"aes-256-gcm", "a/b", "192.0.2.1", 8388},
		"ss://aes-256-gcm:pw@2001:db8::1:8388#n":                       {"aes-256-gcm", "pw", "2001:db8::1", 8388},
	} {
		got, err := ParseShadowsocks(link)
		if err != nil || got != want {
			t.Errorf("%s: %+v, %v; want %+v", link, got, err, want)
		}
	}
}

func TestRemark(t *testing.T) {
	for link, want := range map[string]string{
		"ss://x@h:1#Paris+%2B+%F0%9F%8C%8D": "Paris + \U0001F30D",
		"ss://x@h:1#A%20B+C":                "A B+C",
		"ss://x@h:1#50%":                    "50%",
		"ss://x@h:1#50%%20off%2":            "50% off%2",
		"ss://x@h:1":                        "",
	} {
		if got := Remark(link); got != want {
			t.Errorf("%s: %q, want %q", link, got, want)
		}
	}
}
