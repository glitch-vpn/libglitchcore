//go:build windows && !service

package core

import (
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/linkrelay"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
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
// that its block is not what holds this process.
func openServiceLinkRelay(req linkrelay.Request) (info linkrelay.Info, answered bool, err error) {
	if !useServiceIPC || sessionOfThisProcess() {
		return info, false, nil
	}
	if _, err := lookUpServiceProcessID(); err != nil {
		return info, false, nil
	}
	conn, _, err := dialServiceCommand(commandPipeValueName, linkRelayPipeLimit)
	if err != nil {
		return info, false, nil
	}
	_ = conn.SetDeadline(time.Now().Add(linkRelayAnswerLimit))
	var answer serviceResponse
	if json.NewEncoder(conn).Encode(map[string]any{"action": "link_relay", "payload": req}) != nil ||
		json.NewDecoder(conn).Decode(&answer) != nil {
		conn.Close()
		return info, false, nil
	}
	if !answer.OK {
		conn.Close()
		// The last two refuse the caller, whatever it asks and with the block off too.
		switch answer.Error {
		case string(owntraffic.NoEligibleRoute), "too many connections", "access denied":
			return info, false, nil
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
	pipe := &serviceLinkRelayPipe{Conn: conn, ended: make(chan struct{})}
	serviceLinkRelayPipes.Store(info.ID, pipe)
	go func() {
		defer close(pipe.ended)
		_, _ = conn.Read(make([]byte, 1)) // the service writes no more, and closes it with the relay
		serviceLinkRelayPipes.Delete(info.ID)
		conn.Close()
	}()
	return info, true, nil
}

// closeServiceLinkRelay is false for a relay the service does not hold. A byte
// ends the relay, and the service closes the pipe once the link is released.
func closeServiceLinkRelay(id string) bool {
	held, ok := serviceLinkRelayPipes.Load(id)
	if !ok {
		return false
	}
	pipe := held.(*serviceLinkRelayPipe)
	_ = pipe.SetDeadline(time.Now().Add(linkRelayCloseLimit))
	_, _ = pipe.Write([]byte{'\n'})
	<-pipe.ended
	return true
}
