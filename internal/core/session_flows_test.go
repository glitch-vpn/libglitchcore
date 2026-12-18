package core

import (
	"testing"
)

type bookedFlow struct {
	book     *flowBook
	toServer bool
	closed   bool
}

func (f *bookedFlow) Close() error {
	f.closed = true
	f.book.forget(f)
	return nil
}

func TestFlowBook_EndsWhatASessionNoLongerCarries(t *testing.T) {
	book := &flowBook{}
	server, direct := &bookedFlow{book: book, toServer: true}, &bookedFlow{book: book}
	if !book.add(server) || !book.add(direct) {
		t.Fatal("a running session refused a flow")
	}
	book.end(func(flow sessionFlow) bool { return flow.(*bookedFlow).toServer })
	if !server.closed || direct.closed {
		t.Fatalf("the flow to a server closed = %v, the direct one = %v", server.closed, direct.closed)
	}
	if book.add(&bookedFlow{book: book, toServer: true}) {
		t.Error("a dial to a server that came back late was taken in")
	}
	book.end(everyFlow)
	if !direct.closed || book.add(&bookedFlow{book: book}) {
		t.Error("a flow survived the end of the session")
	}
}
