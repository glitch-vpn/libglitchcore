package xrayconfig

import (
	"encoding/json"
	"net"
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

func (res *BuildResult) recordServerDial(ob *xrayConf.OutboundDetourConfig, link, host, dialIP, physicalInterface, via string) {
	if res.ServerDials != nil {
		res.ServerDials[ob.Tag] = ServerDialTarget{Tag: ob.Tag, Link: link, Host: host, Via: via}
		return
	}
	if via == "" {
		bindServerDial(ob, host, physicalInterface)
		if dialIP != "" {
			res.DialIPv4s = append(res.DialIPv4s, dialIP)
		}
	}
}

func parseXHTTPDownloadSettings(extra json.RawMessage) (doc, download map[string]json.RawMessage, host string, hasDownload bool, err error) {
	if err := json.Unmarshal(extra, &doc); err != nil || hasFoldedKey(doc, "downloadSettings") {
		return nil, nil, "", false, owntraffic.Unsupported
	}
	rawDownload, ok := doc["downloadSettings"]
	if !ok || strings.TrimSpace(string(rawDownload)) == "null" {
		return doc, nil, "", false, nil
	}
	if err := json.Unmarshal(rawDownload, &download); err != nil ||
		hasFoldedKey(download, "address", "port", "method", "network", "finalmask", "tlsSettings", "sockopt") {
		return nil, nil, "", true, owntraffic.Unsupported
	}
	var stream struct {
		Address   string              `json:"address"`
		Port      uint16              `json:"port"`
		Method    *string             `json:"method"`
		Network   string              `json:"network"`
		FinalMask *xrayConf.FinalMask `json:"finalmask"`
	}
	// Match the keys that survive when the marked download is marshaled again.
	canonical, _ := json.Marshal(download)
	if json.Unmarshal(canonical, &stream) != nil || stream.Port == 0 || hasTransportMask(stream.FinalMask) {
		return nil, nil, "", true, owntraffic.Unsupported
	}
	if stream.Method != nil {
		stream.Network = *stream.Method
	}
	switch strings.ToLower(stream.Network) {
	case "xhttp", "splithttp":
	default:
		return nil, nil, "", true, owntraffic.Unsupported
	}
	host = strings.TrimSpace(stream.Address)
	if host == "" || strings.HasPrefix(host, "env:") {
		return nil, nil, "", true, owntraffic.Unsupported
	}
	if tls, ok := download["tlsSettings"]; ok && strings.TrimSpace(string(tls)) != "null" {
		var fields map[string]json.RawMessage
		var settings struct {
			ECHConfigList string `json:"echConfigList"`
		}
		if json.Unmarshal(tls, &fields) != nil || hasFoldedKey(fields, "echConfigList") ||
			json.Unmarshal(tls, &settings) != nil || echQueries(settings.ECHConfigList) {
			return nil, nil, "", true, owntraffic.Unsupported
		}
	}
	return doc, download, host, true, nil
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

func XHTTPDownloadHost(ob *xrayConf.OutboundDetourConfig) (host string, hasDownload bool, err error) {
	if ob.StreamSetting == nil || ob.StreamSetting.Network == nil || string(*ob.StreamSetting.Network) != "xhttp" {
		return "", false, nil
	}
	if ob.StreamSetting.XHTTPSettings == nil || len(ob.StreamSetting.XHTTPSettings.Extra) == 0 {
		return "", false, nil
	}
	_, _, host, hasDownload, err = parseXHTTPDownloadSettings(ob.StreamSetting.XHTTPSettings.Extra)
	return host, hasDownload, err
}

func markManagedXHTTPExtra(extra json.RawMessage, downloadMarker string) (json.RawMessage, error) {
	doc, download, _, hasDownload, err := parseXHTTPDownloadSettings(extra)
	if err != nil {
		return nil, err
	}
	if !hasDownload {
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

func MarkManagedServerDial(ob *xrayConf.OutboundDetourConfig, marker, downloadMarker string) error {
	if ob.StreamSetting == nil {
		ob.StreamSetting = &xrayConf.StreamConfig{}
	}
	stream := ob.StreamSetting
	if hasTransportMask(stream.FinalMask) {
		return owntraffic.Unsupported
	}
	if stream.TLSSettings != nil && echQueries(stream.TLSSettings.ECHConfigList) {
		return owntraffic.Unsupported
	}
	browser := func() bool {
		return browser_dialer.HasBrowserDialer() || os.Getenv("xray.browser.dialer") != "" || os.Getenv("XRAY_BROWSER_DIALER") != ""
	}
	if stream.Network != nil {
		switch string(*stream.Network) {
		case "tcp", "raw", "grpc", "httpupgrade":
		case "websocket":
			if browser() {
				return owntraffic.Unsupported
			}
		case "xhttp":
			if browser() || stream.XHTTPSettings == nil {
				return owntraffic.Unsupported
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
	stream.SocketSettings.DomainStrategy = ""
	stream.SocketSettings.AddressPortStrategy = ""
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

// bindServerDial sends an outbound's own dial to its server through the
// physical adapter, like the direct outbound: on Windows the TUN holds both
// families' default routes, and a dial to a server no host route pinned (an
// IPv6 one) would otherwise enter the tunnel it carries. A loopback server
// is reached by no adapter and stays unbound; a hop after the first dials
// through the hop before it and never comes here.
func bindServerDial(ob *xrayConf.OutboundDetourConfig, serverHost, physicalInterface string) {
	if physicalInterface == "" || serverHost == "localhost" {
		return
	}
	if ip := net.ParseIP(serverHost); ip != nil && ip.IsLoopback() {
		return
	}
	if ob.StreamSetting == nil {
		ob.StreamSetting = &xrayConf.StreamConfig{}
	}
	if ob.StreamSetting.SocketSettings == nil {
		ob.StreamSetting.SocketSettings = &xrayConf.SocketConfig{}
	}
	ob.StreamSetting.SocketSettings.Interface = physicalInterface
}
