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
	Link string
	Host string
	Via  string // previous hop's outbound tag; "" = dial from the device
}

func (res *BuildResult) recordServerDial(ob *xrayConf.OutboundDetourConfig, link, host, dialIP, physicalInterface, via string) {
	if res.ServerDials != nil {
		res.ServerDials[ob.Tag] = ServerDialTarget{Link: link, Host: host, Via: via}
		return
	}
	if via == "" {
		bindServerDial(ob, host, physicalInterface)
		if dialIP != "" {
			res.DialIPv4s = append(res.DialIPv4s, dialIP)
		}
	}
}

func MarkManagedServerDial(ob *xrayConf.OutboundDetourConfig, marker string) error {
	if ob.StreamSetting == nil {
		ob.StreamSetting = &xrayConf.StreamConfig{}
	}
	stream := ob.StreamSetting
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
			if browser() || stream.XHTTPSettings == nil || len(stream.XHTTPSettings.Extra) != 0 {
				return owntraffic.Unsupported
			}
			if tls := stream.TLSSettings; tls != nil && tls.ALPN != nil {
				for _, proto := range *tls.ALPN {
					if strings.EqualFold(proto, "h3") {
						return owntraffic.Unsupported
					}
				}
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
	return nil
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
