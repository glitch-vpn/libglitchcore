package core

import (
	"context"

	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
)

// OpenLinkRelay opens the relay in the Windows service where that one may carry
// it: a traffic block holds this process's own sockets. Otherwise it is opened
// here, and under a block Windows refuses its sockets. A link with the keys of a
// WireGuard tunnel is held to what a ping of it is (admitPing): a relay to the
// session's own server goes through the session. It is admitted before the service
// is asked: a start or a change that comes in from then on ends the relay, whichever
// process has it, and waits for it.
func OpenLinkRelay(req linkrelay.Request) (linkrelay.Info, error) {
	admitted, err := admitPing(context.Background(), req.Link)
	if err != nil {
		return linkrelay.Info{}, owntraffic.Unavailable
	}
	if admitted == nil || admitted.Through == nil {
		if info, answered, err := openServiceLinkRelay(req, admitted); answered {
			return info, err
		}
	}
	if admitted == nil {
		return linkrelay.Open(context.Background(), req, nil)
	}
	var info linkrelay.Info
	if admitted.Through == nil && admitted.Void() {
		admitted.Done() // a start overtook the service's answer
		return linkrelay.Info{}, owntraffic.Unavailable
	}
	if admitted.Through != nil {
		info, err = linkrelay.OpenThrough(admitted.Within, admitted.Through, req)
	} else {
		info, err = linkrelay.Open(admitted.Within, req, nil)
	}
	if err != nil {
		admitted.Done()
		return linkrelay.Info{}, err
	}
	go func() {
		linkrelay.Wait(info.ID)
		admitted.Done()
	}()
	return info, nil
}

// CloseLinkRelay returns once the relay's link is released.
func CloseLinkRelay(id string) {
	if !closeServiceLinkRelay(id) {
		linkrelay.Close(id)
	}
}
