//go:build windows && !service

package core

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
	"github.com/glitch-vpn/libglitchcore/internal/pinger"
)

const (
	linkRelayPipeLimit   = 2 * time.Second
	linkRelayAnswerLimit = 12 * time.Second // the service may look the server's name up first
	linkRelayCloseLimit  = 2 * time.Second
)

// serviceLinkRelayPipe is a command pipe whose close ends the relay the service
// opened for it.
type serviceLinkRelayPipe struct {
	net.Conn
	ended chan struct{}
}

var serviceLinkRelayPipes sync.Map // *serviceLinkRelayPipe by the relay's id

// openServiceLinkRelay is not answered where the relay is this process's to open:
// there is no service, it is an older one, it did not take the command, or it says
// that its block is not what holds this process. A link with the keys of a tunnel is
// not opened here where the service may have a session with them, and did not say:
// admitted is not nil for it, and done with once the service has closed the pipe, or
// here where the request is answered with an error.
func openServiceLinkRelay(req linkrelay.Request, admitted *pinger.Admission) (info linkrelay.Info, answered bool, err error) {
	if !useServiceIPC || sessionOfThisProcess() {
		return info, false, nil
	}
	if _, err := lookUpServiceProcessID(); err != nil {
		return info, false, nil
	}
	leave := func() {}
	if admitted != nil {
		leave = admitted.Done
	}
	defer func() {
		if answered && err != nil {
			leave()
		}
	}()
	unanswered := func() (linkrelay.Info, bool, error) {
		if admitted != nil {
			return linkrelay.Info{}, true, owntraffic.Unavailable
		}
		return linkrelay.Info{}, false, nil
	}
	conn, _, err := dialServiceCommand(commandPipeValueName, linkRelayPipeLimit)
	if err != nil {
		return unanswered()
	}
	_ = conn.SetDeadline(time.Now().Add(linkRelayAnswerLimit))
	pipe := &serviceLinkRelayPipe{Conn: conn, ended: make(chan struct{})}
	if admitted != nil {
		context.AfterFunc(admitted.Within, pipe.end)
	}
	var answer serviceResponse
	if json.NewEncoder(conn).Encode(map[string]any{"action": "link_relay", "payload": req}) != nil ||
		json.NewDecoder(conn).Decode(&answer) != nil {
		conn.Close()
		return unanswered()
	}
	if !answer.OK {
		conn.Close()
		switch answer.Error {
		case string(owntraffic.NoEligibleRoute):
			return info, false, nil
		case "too many connections", "access denied": // to the caller, whatever it asks and with the block off too
			return unanswered()
		}
		if strings.HasPrefix(answer.Error, "unknown action") {
			return info, false, nil
		}
		return info, true, errors.New(answer.Error)
	}
	if json.Unmarshal(answer.Data, &info) != nil || info.ID == "" {
		conn.Close()
		return linkrelay.Info{}, true, owntraffic.Unavailable
	}
	_ = conn.SetDeadline(time.Time{})
	serviceLinkRelayPipes.Store(info.ID, pipe)
	go func() {
		defer close(pipe.ended)
		_, _ = conn.Read(make([]byte, 1)) // the service writes no more, and closes it with the relay
		serviceLinkRelayPipes.Delete(info.ID)
		conn.Close()
		leave()
	}()
	return info, true, nil
}

// end has the service end the relay, and close the pipe once the link is released.
func (p *serviceLinkRelayPipe) end() {
	_ = p.SetDeadline(time.Now().Add(linkRelayCloseLimit))
	_, _ = p.Write([]byte{'\n'})
}

// closeServiceLinkRelay is false for a relay the service does not hold.
func closeServiceLinkRelay(id string) bool {
	held, ok := serviceLinkRelayPipes.Load(id)
	if !ok {
		return false
	}
	pipe := held.(*serviceLinkRelayPipe)
	pipe.end()
	<-pipe.ended
	return true
}
