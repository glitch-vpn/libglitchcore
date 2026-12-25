// Package mierulink reads the selected server of a mieru share link.
package mierulink

import "strings"

// MaxPorts is how many ports one server may name: the client lays every one out.
const MaxPorts = 16384

type Server struct {
	Name, Host, Username, Password          string
	Multiplexing, Handshake, TrafficPattern string
	// Port is where PortRange starts, if there is one.
	Port                 int
	PortRange, Transport string
}

func IsLink(link string) bool {
	scheme, _, ok := strings.Cut(link, "://")
	return ok && (strings.EqualFold(scheme, "mieru") || strings.EqualFold(scheme, "mierus"))
}
