package core

import (
	"context"

	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
)

// OpenLinkRelay opens the relay in the Windows service where that one may carry
// it: a traffic block holds this process's own sockets. Otherwise it is opened
// here, and under a block Windows refuses its sockets.
func OpenLinkRelay(req linkrelay.Request) (linkrelay.Info, error) {
	if info, answered, err := openServiceLinkRelay(req); answered {
		return info, err
	}
	return linkrelay.Open(context.Background(), req, nil)
}

// CloseLinkRelay returns once the relay's link is released.
func CloseLinkRelay(id string) {
	if !closeServiceLinkRelay(id) {
		linkrelay.Close(id)
	}
}
