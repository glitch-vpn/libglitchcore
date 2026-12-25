//go:build !no_xray && !no_mihomo

package main

import (
	"fmt"
	"strings"
	"sync"
	"syscall"
	"time"

	mihomoDialer "github.com/metacubex/mihomo/component/dialer"
	"github.com/xtls/xray-core/transport/internet"
)

// carried is what a TCP socket has carried, without its headers.
type carried struct {
	up, down uint64
	// upPackets and downPackets are packets with data. Where the system does not
	// count them they are 0, and packet is the most one can hold.
	upPackets, downPackets uint64
	packet                 uint64
}

type socket struct {
	raw syscall.RawConn
	carried
}

// socketCount counts what the sockets opened since its start have carried, up
// to the last byte that came back: what is sent after that is only repeated.
type socketCount struct {
	mu       sync.Mutex
	sockets  []*socket
	udp      bool
	heard    carried
	stopped  chan struct{}
	finished chan struct{}
}

var counting struct {
	sync.Mutex
	*socketCount
}

// watchSockets hands every socket the engines open to the running count.
func watchSockets() {
	opened := func(network, _ string, raw syscall.RawConn) error {
		counting.Lock()
		defer counting.Unlock()
		if count := counting.socketCount; count != nil {
			count.mu.Lock()
			defer count.mu.Unlock()
			if strings.HasPrefix(network, "tcp") {
				count.sockets = append(count.sockets, &socket{raw: raw})
			} else {
				count.udp = true
			}
		}
		return nil
	}
	mihomoDialer.DefaultSocketHook = opened
	// The error says that the dialer is not xray's own; ours asks the controllers too.
	_ = internet.RegisterDialerController(opened)
}

func countSockets() *socketCount {
	count := &socketCount{stopped: make(chan struct{}), finished: make(chan struct{})}
	counting.Lock()
	counting.socketCount = count
	counting.Unlock()
	go func() {
		defer close(count.finished)
		// Requests go one at a time, a round trip apart, so what a short
		// interval adds in one direction is one message.
		for ticker := time.NewTicker(2 * time.Millisecond); ; {
			select {
			case <-count.stopped:
				ticker.Stop()
				return
			case <-ticker.C:
				count.read()
			}
		}
	}()
	return count
}

func (c *socketCount) stop() {
	close(c.stopped)
	<-c.finished
}

func (c *socketCount) read() {
	c.mu.Lock()
	defer c.mu.Unlock()
	var sum carried
	for _, s := range c.sockets {
		if now, ok := readSocket(s.raw); ok {
			if now.packet > 0 {
				now.upPackets = s.upPackets + packetsIn(now.up, s.up, now.packet)
				now.downPackets = s.downPackets + packetsIn(now.down, s.down, now.packet)
			}
			s.carried = now
		}
		sum.up += s.up
		sum.down += s.down
		sum.upPackets += s.upPackets
		sum.downPackets += s.downPackets
	}
	if sum.down > c.heard.down {
		c.heard = sum
	}
}

func packetsIn(now, before, packet uint64) uint64 {
	if now <= before {
		return 0
	}
	return (now - before + packet - 1) / packet
}

func (c *socketCount) total() string {
	c.read()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.sockets) == 0 {
		if c.udp {
			return "over UDP, not counted"
		}
		return "not counted"
	}
	text := fmt.Sprintf("%.1f KB down and %.1f KB up, %d packets down and %d up",
		float64(c.heard.down)/1000, float64(c.heard.up)/1000, c.heard.downPackets, c.heard.upPackets)
	if len(c.sockets) > 1 {
		text += fmt.Sprintf(" over %d connections", len(c.sockets))
	}
	return text
}
