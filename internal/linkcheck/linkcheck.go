// Package linkcheck checks whether the linked engines can build each share link.
package linkcheck

import (
	"encoding/json"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
	"github.com/glitch-vpn/libglitchcore/internal/vmesslink"
)

type Request struct {
	Links       []string `json:"links"`
	Fingerprint string   `json:"fingerprint"`
}

type Result struct {
	Xray   linkverdict.Verdict `json:"xray"`
	Mihomo linkverdict.Verdict `json:"mihomo"`
}

type Response struct {
	Results []Result `json:"results"`
}

func Check(req Request) Response {
	results := make([]Result, len(req.Links))
	for i, link := range req.Links {
		results[i] = Result{
			Xray:   linkverdict.From(checkXray(link, req.Fingerprint)),
			Mihomo: linkverdict.From(checkMihomo(link, req.Fingerprint)),
		}
		if xray := &results[i].Xray; xray.Carried && vmesslink.IsLink(link) {
			if l, err := vmesslink.Parse(link); err == nil && l.ChecksCertificateAnyway() {
				xray.Detail = "the certificate is checked; no engine can skip that for VMess over XHTTP"
			}
		}
	}
	return Response{Results: results}
}

func JSON(request []byte) string {
	var req *Request
	if err := json.Unmarshal(request, &req); err != nil || req == nil {
		return `{"error":"Invalid link check request."}`
	}
	data, _ := json.Marshal(Check(*req))
	return string(data)
}
