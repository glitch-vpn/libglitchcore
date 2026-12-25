package mihomoconfig

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/glitch-vpn/libglitchcore/internal/sharelink"
)

func addSSPlugin(p map[string]any, server sharelink.Shadowsocks) error {
	key, settings, err := server.Plugin()
	if err != nil || key == "" {
		return err
	}
	var fields []string
	if key == "plugin" {
		fields, err = pluginFields(settings)
	} else {
		fields, err = jsonPluginFields(key, settings, server)
	}
	if err != nil {
		return err
	}
	p["plugin"], p["plugin-opts"], err = ssPlugin(fields)
	return err
}

// Shadowrocket writes a separate base64 JSON object, sometimes with a
// literal plus. Keep its password intact even when it contains separators.
func jsonPluginFields(plugin, encoded string, server sharelink.Shadowsocks) ([]string, error) {
	encoded = strings.NewReplacer(" ", "+", "-", "+", "_", "/").Replace(strings.TrimRight(encoded, "="))
	data, err := base64.RawStdEncoding.DecodeString(encoded)
	var opts map[string]any
	if err != nil || json.Unmarshal(data, &opts) != nil || len(opts) == 0 {
		return nil, unsupportedPlugin(plugin)
	}
	fields := []string{plugin}
	for key, value := range opts {
		if !pluginIdentifier.MatchString(key) {
			return nil, unsupportedPlugin(plugin)
		}
		switch value.(type) {
		case string:
		case float64:
			if key != "version" && key != "port" && key != "mux" {
				return nil, unsupportedPlugin(key)
			}
		case bool:
			if key != "skip-cert-verify" && key != "tls" && key != "mux" {
				return nil, unsupportedPlugin(key)
			}
		default:
			return nil, unsupportedPlugin(key)
		}
		v := fmt.Sprint(value)
		switch {
		case key == "address" || key == "port":
			if key == "address" && v != server.Host || key == "port" && v != strconv.Itoa(server.Port) {
				return nil, unsupportedPlugin(key)
			}
		case plugin == "gost" && key == "route":
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "wss":
				fields = append(fields, "tls=true")
			case "ws", "websocket":
				fields = append(fields, "tls=false")
			default:
				return nil, unsupportedPlugin("route")
			}
			fields = append(fields, "mode=websocket")
		default:
			fields = append(fields, key+"="+v)
		}
	}
	return fields, nil
}

var pluginIdentifier = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,39}$`)

func unsupportedPlugin(field string) error {
	if !pluginIdentifier.MatchString(field) {
		return unsupportedOption("Shadowsocks plugin setting")
	}
	return unsupportedOption("Shadowsocks plugin setting " + field)
}

// SIP002 backslash escaping applies after URL decoding. In particular a path
// can contain a semicolon, a comma or an equals sign.
func pluginFields(raw string) ([]string, error) {
	var fields []string
	var field strings.Builder
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case ';':
			fields = append(fields, field.String())
			field.Reset()
			continue
		case '\\':
			i++
			if i == len(raw) {
				return nil, unsupportedOption("Shadowsocks plugin escape")
			}
		}
		field.WriteByte(raw[i])
	}
	return append(fields, field.String()), nil
}

func ssPlugin(fields []string) (string, map[string]any, error) {
	plugin := fields[0]
	switch plugin {
	case "simple-obfs", "obfs-local", "obfs":
		plugin = "obfs"
	case "gost":
		plugin = "gost-plugin"
	case "v2ray-plugin", "shadow-tls":
	default:
		return "", nil, unsupportedPlugin(plugin)
	}
	ws := plugin == "v2ray-plugin" || plugin == "gost-plugin"
	opts := map[string]any{}
	for _, field := range fields[1:] {
		if field == "" {
			continue
		}
		key, value, assigned := strings.Cut(field, "=")
		key = strings.TrimSpace(key)
		k := key
		switch key {
		case "obfs":
			k = "mode"
		case "obfs-host":
			k = "host"
		case "obfs-uri":
			k = "path"
		}
		bad := func() (string, map[string]any, error) { return "", nil, unsupportedPlugin(key) }
		if _, dup := opts[k]; dup || strings.ContainsAny(value, "\r\n\x00") {
			return bad()
		}
		switch {
		case k == "host":
			if !assigned || strings.ContainsAny(value, " /?#@") {
				return bad()
			}
			opts[k] = value
		case k == "mode" && plugin == "obfs":
			if value != "http" && value != "tls" {
				return bad()
			}
			opts[k] = value
		case k == "mode" && ws:
			if value != "websocket" && value != "ws" {
				return bad()
			}
			opts[k] = "websocket"
		case plugin == "obfs" && k == "path" && value == "/":
			opts[k] = value
		case plugin == "v2ray-plugin" && k == "fast-open" && !assigned:
			continue
		case k == "path" && ws:
			if !assigned {
				return bad()
			}
			opts[k] = value
		case ws && (k == "tls" || k == "mux") || k == "skip-cert-verify" && plugin != "obfs":
			on := true
			if assigned {
				var err error
				on, err = strconv.ParseBool(value)
				if err != nil && k == "mux" {
					var count uint64
					count, err = strconv.ParseUint(value, 10, 32)
					on = count > 0
				}
				if err != nil {
					return bad()
				}
			}
			opts[k] = on
		case plugin != "obfs" && (k == "fingerprint" || k == "name-cert-verify"):
			if value == "" {
				return bad()
			}
			opts[k] = value
		case plugin == "shadow-tls" && k == "version":
			if value != "1" && value != "2" && value != "3" {
				return bad()
			}
			opts[k] = int(value[0] - '0')
		case plugin == "shadow-tls" && k == "password":
			opts[k] = value
		case plugin == "shadow-tls" && k == "alpn":
			opts[k] = strings.Split(value, ",")
		default:
			return bad()
		}
	}
	if ws {
		opts["mode"] = "websocket"
		if opts["mux"] == nil {
			opts["mux"] = true
		}
		if opts["tls"] != true {
			for _, k := range []string{"fingerprint", "name-cert-verify", "skip-cert-verify"} {
				if opts[k] != nil {
					return "", nil, unsupportedPlugin(k)
				}
			}
		}
	}
	if plugin == "obfs" && opts["path"] != nil {
		if opts["mode"] != "http" {
			return "", nil, unsupportedPlugin("path")
		}
		delete(opts, "path")
	}
	if plugin == "obfs" && opts["mode"] == nil {
		return "", nil, unsupportedPlugin("obfs")
	}
	if plugin == "shadow-tls" {
		if opts["host"] == nil || opts["host"] == "" {
			return "", nil, unsupportedPlugin("host")
		}
		if opts["version"] != 1 && (opts["password"] == nil || opts["password"] == "") {
			return "", nil, unsupportedPlugin("password")
		}
	}
	if opts["host"] == "" {
		delete(opts, "host")
	}
	if plugin == "v2ray-plugin" {
		if opts["host"] == nil {
			opts["host"] = "cloudfront.com"
		}
		if opts["path"] == nil || opts["path"] == "" {
			opts["path"] = "/"
		}
	}
	if err := validateCertPin(opts); err != nil {
		return "", nil, err
	}
	return plugin, opts, nil
}
