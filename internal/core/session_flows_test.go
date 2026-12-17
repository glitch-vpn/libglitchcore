package core

import (
	"testing"
)

type bookedFlow struct {
	book     *flowBook
	toServer bool
	closed   bool
}

func (f *bookedFlow) direct() bool { return !f.toServer }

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
	emptied := func() bool {
		select {
		case <-book.emptied():
			return true
		default:
			return false
		}
	}

	book.end(serverFlow)
	if !server.closed || direct.closed {
		t.Fatalf("the flow to a server closed = %v, the direct one = %v", server.closed, direct.closed)
	}
	if book.add(&bookedFlow{book: book, toServer: true}) {
		t.Error("a dial to a server that came back late was taken in")
	}
	if emptied() {
		t.Error("the book reads empty while a direct flow is open")
	}
	_ = direct.Close()
	if !emptied() {
		t.Error("the book does not read empty once its last flow is gone")
	}
	_ = direct.Close() // a second close of a flow is no second end of the book
}
