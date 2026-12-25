package core

import (
	"io"
	"net"
	"sync"
)

type sessionFlow = io.Closer

// flowBook holds a session's flows from their opening to their close, so that a
// session can end some of them, or all.
type flowBook struct {
	mu   sync.Mutex
	open map[sessionFlow]struct{}
	// refuses includes every flow a previous end retired.
	refuses func(sessionFlow) bool
	done    chan struct{}
}

// add takes a flow in. False is a flow the session no longer carries, one
// whose dial was under way as the rule changed among them: the caller ends it.
func (b *flowBook) add(flow sessionFlow) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.refuses != nil && b.refuses(flow) {
		return false
	}
	if b.open == nil {
		b.open = map[sessionFlow]struct{}{}
	}
	b.open[flow] = struct{}{}
	return true
}

func (b *flowBook) forget(flow sessionFlow) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.open, flow)
	if b.done != nil && len(b.open) == 0 {
		close(b.done)
		b.done = nil
	}
}

// end closes the open flows selected by refuses, all at once: the close of one
// can wait a second for a server that does not answer. It must also reject
// flows that the book has already retired.
func (b *flowBook) end(refuses func(sessionFlow) bool) {
	b.mu.Lock()
	b.refuses = refuses
	var ended []sessionFlow
	for flow := range b.open {
		if refuses(flow) {
			ended = append(ended, flow)
		}
	}
	b.mu.Unlock()
	var closing sync.WaitGroup
	for _, flow := range ended {
		closing.Go(func() {
			closeSocketBeneath(flow)
			_ = flow.Close()
		})
	}
	closing.Wait()
}

// closeSocketBeneath spares the close of a flow its goodbye to the server: a
// WebSocket and a TLS connection each wait five seconds for one that takes
// nothing more.
func closeSocketBeneath(flow any) {
	for flow != nil {
		switch conn := flow.(type) {
		case *net.TCPConn:
			_ = conn.Close()
			return
		case interface{ Upstream() any }:
			flow = conn.Upstream()
		case interface{ NetConn() net.Conn }:
			flow = conn.NetConn()
		default:
			return
		}
	}
}

func everyFlow(sessionFlow) bool { return true }

// waitClosed joins ingress handlers after end has refused every new flow.
func (b *flowBook) waitClosed() {
	b.mu.Lock()
	if len(b.open) == 0 {
		b.mu.Unlock()
		return
	}
	if b.done == nil {
		b.done = make(chan struct{})
	}
	done := b.done
	b.mu.Unlock()
	<-done
}
