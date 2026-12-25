package core

import "github.com/glitch-vpn/libglitchcore/internal/pinger"

const (
	// measurePingsAction asks the service for a pinger.Request, which it answers
	// with a pinger.Result a line, one for each link, in the order they come.
	measurePingsAction = "measure_pings"

	servicePingRuns  = 2 // at a time
	servicePingLinks = 1000
	servicePingBytes = 8 << 20 // of the links of one run
)

// servicePingPart is how many of links fit in one run of the service's.
func servicePingPart(links []string) int {
	bytes := 0
	for i, link := range links {
		if bytes += len(link); i > 0 && bytes > servicePingBytes || i == servicePingLinks {
			return i
		}
	}
	return len(links)
}

// servicePingRequest is what of req the service is told.
func servicePingRequest(req pinger.Request, links []string) pinger.Request {
	return pinger.Request{
		Engine: req.Engine, Links: links, ProbeURL: req.ProbeURL, TimeoutMs: req.TimeoutMs, Concurrency: req.Concurrency,
		SessionSettings: pinger.SessionSettings{Fingerprint: req.Fingerprint, MuxConcurrency: req.MuxConcurrency},
	}
}
