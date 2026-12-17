package core

import (
	"io"
	"sync"
)

// sessionFlow is one connection or one socket's datagrams that a session
// carries. direct is true once its route has taken it outside every server.
type sessionFlow interface {
	io.Closer
	direct() bool
}

// flowBook holds a session's flows from their opening to their close, so that a
// session can end some of them, or all, and knows when none is left.
type flowBook struct {
	mu   sync.Mutex
	open map[sessionFlow]struct{}
	// refuses are what the session no longer carries: each end adds its own.
	refuses []func(sessionFlow) bool
	// empty is closed once a session that takes no more flows has none.
	empty chan struct{}
}

// add takes a flow in. False is a flow the session no longer carries, one
// whose dial was under way as the rule changed among them: the caller ends it.
func (b *flowBook) add(flow sessionFlow) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, refuses := range b.refuses {
		if refuses(flow) {
			return false
		}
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
	b.settleLocked()
}

// end closes the open flows that refuses picks, and refuses such ones from now
// on.
func (b *flowBook) end(refuses func(sessionFlow) bool) {
	b.mu.Lock()
	b.refuses = append(b.refuses, refuses)
	var ended []sessionFlow
	for flow := range b.open {
		if refuses(flow) {
			ended = append(ended, flow)
		}
	}
	b.mu.Unlock()
	for _, flow := range ended {
		_ = flow.Close()
	}
}

func everyFlow(sessionFlow) bool { return true }

func serverFlow(flow sessionFlow) bool { return !flow.direct() }

// emptied is closed once no flow is left. The session is to take no more.
func (b *flowBook) emptied() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.empty == nil {
		b.empty = make(chan struct{})
	}
	b.settleLocked()
	return b.empty
}

func (b *flowBook) settleLocked() {
	if b.empty == nil || len(b.open) > 0 {
		return
	}
	select {
	case <-b.empty:
	default:
		close(b.empty)
	}
}
