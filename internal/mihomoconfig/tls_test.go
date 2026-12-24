package mihomoconfig

import "testing"

func TestRealityFingerprint(t *testing.T) {
	const reality = testVLESSLink + "security=reality&pbk=" + trojanRealityPublicKey + "&fp="
	for _, tt := range []struct{ name, link, session, want string }{
		{"modern", reality + "firefox", "", "firefox"},
		{"old in the link", reality + "ios", "", "chrome"},
		{"old in the session", reality + "firefox", "edge", "chrome"},
		{"random", reality + "random", "", "chrome"},
		{"plain TLS keeps the link's", testVLESSLink + "security=tls&fp=ios", "", "ios"},
		{"plain TLS keeps the session's", testVLESSLink + "security=tls&fp=chrome", "edge", "edge"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, err := standaloneProxyMap(tt.link, tt.session)
			if err != nil {
				t.Fatal(err)
			}
			wantFields(t, p, map[string]any{"client-fingerprint": tt.want})
		})
	}
}
