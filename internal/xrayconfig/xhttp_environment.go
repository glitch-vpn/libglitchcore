package xrayconfig

import (
	"encoding/json"

	"github.com/glitch-vpn/libglitchcore/internal/xhttplink"
	xrayConf "github.com/xtls/xray-core/infra/conf"
)

func checkXHTTPFinalMask(raw []byte) error {
	var mask xrayConf.FinalMask
	return json.Unmarshal(raw, &mask)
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
