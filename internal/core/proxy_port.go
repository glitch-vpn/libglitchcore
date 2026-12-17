package core

import (
	"encoding/base64"
	"net/url"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
)

// portInUseError is why a proxy-mode start stops when another socket holds the
// address: the caller reads it as the reason of the failed start, with the
// address that was asked for.
type portInUseError struct{ address string }

func (e *portInUseError) Error() string { return "port in use: " + e.address }

// beginProxySession runs under coreMutex, after the preceding engine has
// closed. The proxy-session flag belongs to the session that runs; its login,
// once registered, is removed from the log for the life of the process.
func (x *CoreController) beginProxySession(o engineOpts) {
	proxy := o.proxyPort > 0
	x.proxySession.Store(proxy)
	user, pass := o.proxyUser, o.proxyPass
	if !proxy || user == "" || pass == "" {
		return
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	logfmt.AddSessionSecrets(user, pass, url.User(user).String(),
		strings.TrimPrefix(url.UserPassword("", pass).String(), ":"), encoded, strings.TrimRight(encoded, "="))
}

func (x *CoreController) endProxySession() {
	x.proxySession.Store(false)
}
