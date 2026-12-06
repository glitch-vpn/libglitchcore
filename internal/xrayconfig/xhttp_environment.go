package xrayconfig

import (
	"encoding/json"
	"errors"
	"strings"
)

var (
	errXHTTPAddressEnv = errors.New("xhttp download settings address does not support environment references")
	errXHTTPPortEnv    = errors.New("xhttp UDP hop remotePorts does not support environment references")
)

type xhttpExtraConfig struct {
	DownloadSettings *xhttpExtraDownload `json:"downloadSettings"`
	Extra            json.RawMessage     `json:"extra"`
}

type xhttpExtraDownload struct {
	xhttpDownloadEndpoint
	xhttpDownloadFinalMask
	XHTTPSettings     *xhttpExtraConfig `json:"xhttpSettings"`
	SplitHTTPSettings *xhttpExtraConfig `json:"splithttpSettings"`
}

func decodeXHTTPExtra(raw json.RawMessage, config *xhttpExtraConfig) error {
	if err := json.Unmarshal(raw, config); err != nil {
		if errors.Is(err, errXHTTPAddressEnv) {
			return err
		}
		return errors.New("invalid xhttp download settings")
	}
	return nil
}

func (d *xhttpExtraDownload) validateEnvironment() error {
	if d.FinalMask != nil {
		for _, mask := range d.FinalMask.Udp {
			if mask.Settings == nil || !strings.EqualFold(mask.Type, "udphop") {
				continue
			}
			var settings struct {
				RemotePorts xhttpUDPHopPorts `json:"remotePorts"`
			}
			if err := json.Unmarshal(*mask.Settings, &settings); errors.Is(err, errXHTTPPortEnv) {
				return err
			}
		}
	}
	next := d.XHTTPSettings
	if next == nil {
		next = d.SplitHTTPSettings
	}
	if next != nil && next.Extra != nil {
		// xray decodes a nested extra only when building that transport.
		var config xhttpExtraConfig
		if err := decodeXHTTPExtra(next.Extra, &config); err != nil {
			return err
		}
		next = &config
	}
	if next != nil && next.DownloadSettings != nil {
		return next.DownloadSettings.validateEnvironment()
	}
	return nil
}

type xhttpUDPHopPorts struct{}

func (*xhttpUDPHopPorts) UnmarshalJSON(data []byte) error {
	var ports string
	if json.Unmarshal(data, &ports) == nil {
		for port := range strings.SplitSeq(ports, ",") {
			if strings.HasPrefix(strings.TrimSpace(port), "env:") {
				return errXHTTPPortEnv
			}
		}
	}
	return nil
}
