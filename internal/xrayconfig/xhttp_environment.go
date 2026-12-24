package xrayconfig

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/xhttplink"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"golang.org/x/net/http/httpguts"
)

// resolveXHTTPExtra folds a link's extra into the settings as Xray does, and
// leaves out of the download what the core decides or its server never sees.
// Every config Xray builds has passed here (BuildCoreConfig).
func resolveXHTTPExtra(cfg *xrayConf.SplitHTTPConfig) (*xrayConf.SplitHTTPConfig, error) {
	raw := cfg.Extra
	cfg, err := foldXHTTPExtra(cfg)
	if err != nil {
		return nil, err
	}
	// Xray panics on a post it cannot fill, in the one mode that posts.
	if cfg.ScMaxEachPostBytes.From < 1 {
		cfg.ScMaxEachPostBytes = xrayConf.Int32Range{}
	}
	// The client's own pace: what it holds of a post, and how long it sleeps
	// before the next one whatever happened to its connection.
	cfg.ScMaxEachPostBytes = atMost(cfg.ScMaxEachPostBytes, maxXHTTPPost)
	cfg.ScMinPostsIntervalMs = atMost(cfg.ScMinPostsIntervalMs, maxMaskDelayMs)
	download := cfg.DownloadSettings
	if download == nil {
		return cfg, nil
	}
	if raw != nil && json.Unmarshal(raw, new(strictDownloadMasks)) != nil {
		return nil, errMaskInvalid
	}
	for _, settings := range []**xrayConf.SplitHTTPConfig{&download.XHTTPSettings, &download.SplitHTTPSettings} {
		if *settings == nil {
			continue
		}
		if *settings, err = foldXHTTPExtra(*settings); err != nil {
			return nil, err
		}
		// Xray builds a download's own download and never dials it.
		(*settings).DownloadSettings = nil
	}
	if tls := download.TLSSettings; tls != nil {
		tls.MasterKeyLog = ""
		leaveOutLookups(tls.ECHSocketSettings)
		if strings.EqualFold(download.Security, "tls") {
			name := tls.ServerName
			if name == "" && download.Address != nil {
				name = download.Address.String()
			}
			if tls.ECHConfigList, err = echConfigList(tls.ECHConfigList, name); err != nil {
				return nil, err
			}
		}
	}
	if reality := download.REALITYSettings; reality != nil {
		reality.Show, reality.MasterKeyLog = false, ""
	}
	leaveOutLookups(download.SocketSettings)
	leaveOutUnused(download.FinalMask, xhttpRunsQUIC(download))
	return cfg, nil
}

func atMost(r xrayConf.Int32Range, most int32) xrayConf.Int32Range {
	r.Left, r.Right, r.From, r.To = min(r.Left, most), min(r.Right, most), min(r.From, most), min(r.To, most)
	return r
}

func foldXHTTPExtra(cfg *xrayConf.SplitHTTPConfig) (*xrayConf.SplitHTTPConfig, error) {
	if cfg.Extra == nil {
		return cfg, nil
	}
	var extra xrayConf.SplitHTTPConfig
	if err := json.Unmarshal(cfg.Extra, &extra); err != nil {
		return nil, linkverdict.Wrap(linkverdict.Invalid, "invalid xhttp settings", err)
	}
	extra.Host, extra.Path, extra.Mode = cfg.Host, cfg.Path, cfg.Mode
	extra.Extra = nil
	return &extra, nil
}

// leaveOutLookups leaves a server's name to the session's resolver: by these
// Xray looks it up before the dial, SRV and TXT records with the system's.
func leaveOutLookups(socket *xrayConf.SocketConfig) {
	if socket != nil {
		socket.DomainStrategy, socket.AddressPortStrategy = "", ""
	}
}

// leaveOutSocketChoices takes out of an extra's download the options that say
// which socket to dial with: the core chooses it, and no server sees which.
func leaveOutSocketChoices(extra json.RawMessage) json.RawMessage {
	for _, path := range [][]string{{"downloadSettings", "sockopt"}, {"downloadSettings", "tlsSettings", "echSockopt"}} {
		extra = withoutFields(extra, path, "interface", "mark", "tproxy", "customSockopt")
	}
	return extra
}

// withoutFields drops names from the object at path.
func withoutFields(raw json.RawMessage, path []string, names ...string) json.RawMessage {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return raw
	}
	for key, value := range fields {
		if len(path) == 0 {
			if slices.ContainsFunc(names, func(name string) bool { return strings.EqualFold(key, name) }) {
				delete(fields, key)
			}
		} else if strings.EqualFold(key, path[0]) {
			fields[key] = withoutFields(value, path[1:], names...)
		}
	}
	raw, _ = json.Marshal(fields)
	return raw
}

// xhttpDownloadStreamOf is the stream an XHTTP download opens for itself, nil
// without one. It folds the link's extra into the settings, so that a change to
// the stream reaches xray.
func xhttpDownloadStreamOf(stream *xrayConf.StreamConfig) (*xrayConf.StreamConfig, error) {
	xhttp := &stream.XHTTPSettings
	if *xhttp == nil {
		xhttp = &stream.SplitHTTPSettings
	}
	if *xhttp == nil {
		return nil, nil
	}
	cfg, err := resolveXHTTPExtra(*xhttp)
	if err != nil {
		return nil, err
	}
	*xhttp = cfg
	return cfg.DownloadSettings, nil
}

// Every request holds its padding in memory. Go's servers take no longer header.
const maxXHTTPPadding = 1 << 20

// A stalled upload holds a post for each connection.
const maxXHTTPPost = 4 << 20

func checkXHTTPBuild(cfg *xrayConf.SplitHTTPConfig) error {
	cfg, err := resolveXHTTPExtra(cfg)
	if err != nil {
		return err
	}
	// Xray enumerates this range with big integers during Build.
	if l := cfg.SessionIDLength; cfg.SessionIDTable != "" && (l.From < 1 || l.To > 1024 || l.To < l.From) {
		return linkverdict.New(linkverdict.Invalid, "xhttp session ID length must be between 1 and 1024")
	}
	// Xray panics on a request it cannot write.
	if _, err := httpguts.PunycodeHostPort(cfg.Host); err != nil {
		return linkverdict.New(linkverdict.Invalid, "invalid xhttp host")
	}
	if cfg.XPaddingBytes.To > maxXHTTPPadding {
		return linkverdict.New(linkverdict.Invalid, "xhttp padding is too long")
	}
	download := cfg.DownloadSettings
	if download == nil {
		return nil
	}
	if download.RAWSettings != nil || download.TCPSettings != nil || download.KCPSettings != nil ||
		download.GRPCSettings != nil || download.WSSettings != nil || download.HTTPUPGRADESettings != nil ||
		download.HysteriaSettings != nil || download.MASQUESettings != nil || download.XDRIVESettings != nil {
		return linkverdict.New(linkverdict.Unsupported, "xhttp download settings cannot configure another transport")
	}
	if strings.EqualFold(download.Security, "tls") {
		if err := checkXHTTPTLS(download.TLSSettings); err != nil {
			return err
		}
	}
	if reality := download.REALITYSettings; strings.EqualFold(download.Security, "reality") && reality != nil {
		if reality.Target != nil || reality.Dest != nil {
			return linkverdict.New(linkverdict.Unsafe, "xhttp download cannot use REALITY server settings")
		}
	}
	if err := checkXHTTPSocket(download.SocketSettings); err != nil {
		return err
	}
	if err := checkFinalMask(download.FinalMask); err != nil {
		return err
	}
	settings := download.XHTTPSettings
	if settings == nil {
		settings = download.SplitHTTPSettings
	}
	if settings != nil {
		return checkXHTTPBuild(settings)
	}
	return nil
}

// xhttpRunsQUIC follows Xray's choice of HTTP/3 for an XHTTP stream.
func xhttpRunsQUIC(stream *xrayConf.StreamConfig) bool {
	return strings.EqualFold(stream.Security, "tls") && stream.TLSSettings != nil && stream.TLSSettings.ALPN != nil &&
		slices.Equal(*stream.TLSSettings.ALPN, xrayConf.StringList{"h3"})
}

func checkXHTTPSocket(s *xrayConf.SocketConfig) error {
	if s == nil {
		return nil
	}
	// Xray reads any other tproxy as off.
	transparent := strings.EqualFold(s.TProxy, "tproxy") || strings.EqualFold(s.TProxy, "redirect")
	if s.Interface != "" || s.DialerProxy != "" || s.Mark != 0 || transparent || len(s.CustomSockopt) != 0 {
		return linkverdict.New(linkverdict.Unsafe, "xhttp download cannot choose the socket it dials with")
	}
	return nil
}

func checkXHTTPTLS(tls *xrayConf.TLSConfig) error {
	if tls == nil {
		return nil
	}
	if tls.AllowInsecure {
		return linkverdict.New(linkverdict.Unsafe, "xhttp download cannot skip certificate verification")
	}
	for _, cert := range tls.Certs {
		if cert == nil {
			return linkverdict.New(linkverdict.Invalid, "xhttp download certificate is missing")
		}
		if cert.CertFile != "" || cert.KeyFile != "" {
			return linkverdict.New(linkverdict.Unsafe, "xhttp download cannot load certificates or keys from files")
		}
	}
	if err := checkXHTTPSocket(tls.ECHSocketSettings); err != nil {
		return err
	}
	_, err := certificatePin(tls.PinnedPeerCertSha256)
	return err
}

type xhttpDownloadEndpoint struct {
	Address xhttpDownloadAddress `json:"address"`
	Port    uint16               `json:"port"`
	Method  *string              `json:"method"`
	Network *string              `json:"network"`
}

func (d *xhttpDownloadEndpoint) validate() error {
	return xhttplink.ValidateEndpoint(string(d.Address), d.Port, d.Network, d.Method)
}

type xhttpDownloadAddress string

func (a *xhttpDownloadAddress) UnmarshalJSON(raw []byte) error {
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	normalized, err := xhttplink.NormalizeAddress(value)
	*a = xhttpDownloadAddress(normalized)
	return err
}
