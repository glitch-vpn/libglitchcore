package xrayconfig

import (
	"encoding/json"
	"os"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet/browser_dialer"
)

type ServerDialTarget struct {
	Tag  string
	Link string
	Host string
	Via  string // previous hop's outbound tag; "" = dial from the device
}

// A standalone managed probe has no session to dispatch Via. Keep its
// internal hops on the probe and bind only the physical dial to the route.
func BuildManagedProbe(link string) (*BuildResult, error) {
	res, err := BuildConfigWithManagedServerDials([]string{link}, BalancerOptions{}, RoutingProfile{}, "none")
	if err != nil {
		return nil, err
	}
	for i := range res.Config.OutboundConfigs {
		ob := &res.Config.OutboundConfigs[i]
		target, ok := res.ServerDials[ob.Tag]
		if !ok {
			continue
		}
		if target.Via == "" {
			res.Servers[0] = target.Host
			continue
		}
		if err := setDialerProxy(ob, target.Via); err != nil {
			return nil, err
		}
		delete(res.ServerDials, ob.Tag)
	}
	return res, nil
}

func (res *BuildResult) recordServerDial(ob *xrayConf.OutboundDetourConfig, link, host, via string) {
	if res.ServerDials != nil {
		res.ServerDials[ob.Tag] = ServerDialTarget{Tag: ob.Tag, Link: link, Host: host, Via: via}
	}
}

type xhttpDownloadFinalMask struct {
	FinalMask *xrayConf.FinalMask `json:"finalmask"`
}

type xhttpDownloadStream struct {
	xhttpDownloadEndpoint
	xhttpDownloadFinalMask
	Security string `json:"security"`
}

func parseXHTTPDownloadSettings(extra json.RawMessage) (doc, download map[string]json.RawMessage, stream *xhttpDownloadStream, err error) {
	if err := json.Unmarshal(extra, &doc); err != nil || hasFoldedKey(doc, "downloadSettings") {
		return nil, nil, nil, owntraffic.Unsupported
	}
	rawDownload, ok := doc["downloadSettings"]
	if !ok || strings.TrimSpace(string(rawDownload)) == "null" {
		return doc, nil, nil, nil
	}
	if err := json.Unmarshal(rawDownload, &download); err != nil ||
		hasFoldedKey(download, "address", "port", "method", "network", "finalmask", "security", "tlsSettings", "sockopt") {
		return nil, nil, nil, owntraffic.Unsupported
	}
	var address string
	if json.Unmarshal(download["address"], &address) != nil || strings.HasPrefix(strings.TrimSpace(address), "env:") {
		return nil, nil, nil, owntraffic.Unsupported
	}
	// Match the keys that survive when the marked download is marshaled again.
	canonical, _ := json.Marshal(download)
	var settings xhttpDownloadStream
	if json.Unmarshal(canonical, &settings) != nil || settings.validate() != nil || hasTransportMask(settings.FinalMask) {
		return nil, nil, nil, owntraffic.Unsupported
	}
	if tls, ok := download["tlsSettings"]; ok && strings.TrimSpace(string(tls)) != "null" {
		var fields map[string]json.RawMessage
		var settings struct {
			ECHConfigList string `json:"echConfigList"`
		}
		if json.Unmarshal(tls, &fields) != nil || hasFoldedKey(fields, "echConfigList") ||
			json.Unmarshal(tls, &settings) != nil || echQueries(settings.ECHConfigList) {
			return nil, nil, nil, owntraffic.Unsupported
		}
	}
	return doc, download, &settings, nil
}

// Some xray masks open their own sockets.
func hasTransportMask(mask *xrayConf.FinalMask) bool {
	return mask != nil && (len(mask.Tcp) != 0 || len(mask.Udp) != 0)
}

// xray decodes struct fields case-insensitively, including keys we replace or remove.
func hasFoldedKey(fields map[string]json.RawMessage, names ...string) bool {
	for key := range fields {
		for _, name := range names {
			if key != name && strings.EqualFold(key, name) {
				return true
			}
		}
	}
	return false
}

func XHTTPDownloadDial(ob *xrayConf.OutboundDetourConfig) (host string, secure bool, mask *xrayConf.FinalMask, err error) {
	if ob.StreamSetting == nil || ob.StreamSetting.Network == nil || string(*ob.StreamSetting.Network) != "xhttp" {
		return "", false, nil, nil
	}
	if ob.StreamSetting.XHTTPSettings == nil {
		return "", false, nil, nil
	}
	if download := ob.StreamSetting.XHTTPSettings.DownloadSettings; download != nil {
		if download.Address == nil || download.Port == 0 {
			return "", false, nil, owntraffic.Unsupported
		}
		host = download.Address.String()
		if download.Address.Family().IsIP() {
			host = download.Address.IP().String()
		}
		return host, download.Security == "tls" || download.Security == "reality", download.FinalMask, nil
	}
	if len(ob.StreamSetting.XHTTPSettings.Extra) == 0 {
		return "", false, nil, nil
	}
	_, _, stream, err := parseXHTTPDownloadSettings(ob.StreamSetting.XHTTPSettings.Extra)
	if err != nil || stream == nil {
		return "", false, nil, err
	}
	host = string(stream.Address)
	security := strings.ToLower(stream.Security)
	return host, security == "tls" || security == "reality", stream.FinalMask, nil
}

func markManagedXHTTPExtra(extra json.RawMessage, downloadMarker string) (json.RawMessage, error) {
	doc, download, stream, err := parseXHTTPDownloadSettings(extra)
	if err != nil {
		return nil, err
	}
	if stream == nil {
		return extra, nil
	}
	sockopt := map[string]json.RawMessage{}
	if raw, ok := download["sockopt"]; ok && strings.TrimSpace(string(raw)) != "null" {
		if json.Unmarshal(raw, &sockopt) != nil ||
			hasFoldedKey(sockopt, "dialerProxy", "domainStrategy", "addressPortStrategy", "penetrate", "interface") {
			return nil, owntraffic.Unsupported
		}
	}
	if downloadMarker == "" {
		return extra, nil
	}
	delete(sockopt, "dialerProxy")
	delete(sockopt, "domainStrategy")
	delete(sockopt, "addressPortStrategy")
	delete(sockopt, "penetrate")
	sockopt["interface"], _ = json.Marshal(downloadMarker)
	download["sockopt"], _ = json.Marshal(sockopt)
	doc["downloadSettings"], _ = json.Marshal(download)
	return json.Marshal(doc)
}

func browserDialerEnabled() bool {
	return browser_dialer.HasBrowserDialer() || os.Getenv("xray.browser.dialer") != "" || os.Getenv("XRAY_BROWSER_DIALER") != ""
}

func MarkManagedServerDial(ob *xrayConf.OutboundDetourConfig, marker, downloadMarker string) error {
	if ob.StreamSetting == nil {
		ob.StreamSetting = &xrayConf.StreamConfig{}
	}
	stream := ob.StreamSetting
	if hasTransportMask(stream.FinalMask) && checkFinalMask(stream.FinalMask) != nil {
		return owntraffic.Unsupported
	}
	if stream.TLSSettings != nil && echQueries(stream.TLSSettings.ECHConfigList) {
		return owntraffic.Unsupported
	}
	if stream.Network != nil {
		switch string(*stream.Network) {
		case "tcp", "raw", "grpc", "httpupgrade", "kcp", hysteriaTransport:
		case "websocket":
			if browserDialerEnabled() {
				return owntraffic.Unsupported
			}
		case "xhttp":
			if browserDialerEnabled() || stream.XHTTPSettings == nil {
				return owntraffic.Unsupported
			}
			if child := stream.XHTTPSettings.DownloadSettings; child != nil {
				if checkFinalMask(child.FinalMask) != nil || child.TLSSettings != nil && echQueries(child.TLSSettings.ECHConfigList) {
					return owntraffic.Unsupported
				}
				if child.SocketSettings == nil {
					child.SocketSettings = &xrayConf.SocketConfig{}
				}
				child.SocketSettings.Interface = downloadMarker
				child.SocketSettings.DialerProxy = ""
				child.SocketSettings.Penetrate = false
				leaveOutLookups(child.SocketSettings)
			}
			if len(stream.XHTTPSettings.Extra) != 0 {
				extra, err := markManagedXHTTPExtra(stream.XHTTPSettings.Extra, downloadMarker)
				if err != nil {
					return err
				}
				stream.XHTTPSettings.Extra = extra
			}
		default:
			return owntraffic.Unsupported
		}
	}
	if stream.SocketSettings == nil {
		stream.SocketSettings = &xrayConf.SocketConfig{}
	}
	stream.SocketSettings.Interface = marker
	stream.SocketSettings.DialerProxy = ""
	leaveOutLookups(stream.SocketSettings)
	stream.SocketSettings.Penetrate = false
	return nil
}

// DisableManagedOutbound replaces an unmanageable outbound in place so it fails
// closed through marker without doing DNS, TLS, or ECH lookups.
func DisableManagedOutbound(ob *xrayConf.OutboundDetourConfig, marker string) {
	settings := json.RawMessage(`{"address":"127.0.0.1","port":1}`)
	ob.Protocol = "socks"
	ob.Settings = &settings
	ob.StreamSetting = &xrayConf.StreamConfig{
		SocketSettings: &xrayConf.SocketConfig{Interface: marker},
	}
}

// IsolateManagedHTTPProxy prevents cache hits in xray's destination-keyed HTTP/2 pool.
func IsolateManagedHTTPProxy(ob *xrayConf.OutboundDetourConfig, host, alias string) error {
	var settings map[string]json.RawMessage
	if ob.Settings == nil || json.Unmarshal(*ob.Settings, &settings) != nil || settings == nil {
		return owntraffic.Unsupported
	}
	settings["address"], _ = json.Marshal(alias)
	raw, err := json.Marshal(settings)
	if err != nil {
		return owntraffic.Unsupported
	}
	wire := json.RawMessage(raw)
	ob.Settings = &wire
	if ob.StreamSetting != nil && ob.StreamSetting.TLSSettings != nil {
		tls := ob.StreamSetting.TLSSettings
		if tls.ServerName == "" {
			tls.ServerName = host
		}
		// xray's global HTTP/2 pool does not evict closed destination entries.
		tls.ALPN = &xrayConf.StringList{"http/1.1"}
	}
	return nil
}
