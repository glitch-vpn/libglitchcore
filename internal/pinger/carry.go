package pinger

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// Some networks let only the first packets, or the first 16 to 20 KB, of a
// connection to a server through and then drop the rest in silence. Such a
// server answers a small ping, and no page loads through it.

const (
	// carriedBytes is how much one connection through a server has to bring back
	// to be past the cut. cmd/cutcount counts where a cut falls.
	carriedBytes = 20 << 10

	// askedAtOnce requests go out before their answers are read. One at a time,
	// the check would take some seventy round trips.
	askedAtOnce = 8

	// sameStop is how far apart two connections cut by one rule may stop. One
	// that counts packets lets through more bytes when small ones are sent together.
	sameStop = 8 << 10

	// firstByteWait covers the handshakes, which take several round trips.
	firstByteWait = 5 * time.Second

	carryCheckLimit = 30 * time.Second
)

// carrySilence only starts the next step: an answer that comes later still
// clears the server. A test with running engines shortens it.
var carrySilence = 3 * time.Second

// steadyPages answer every request of a long connection in order, also when
// several are sent at once (each measured to 60 KB, 24 December 2026). Any other
// page may close, slow down or fall silent by a rule of its own, which looks
// like a cut, so it is asked for the delay alone.
var steadyPages = map[string]bool{
	"https://cp.cloudflare.com/generate_204": true,
	"https://www.gstatic.com/generate_204":   true,
	"https://www.google.com/generate_204":    true,
}

type carryVerdict int

const (
	carryUnknown carryVerdict = iota
	carryPassed
	carryCut
)

// ErrCut is a link that answers and whose every connection then falls silent.
var ErrCut = errors.New("the server stops carrying a connection after its first kilobytes")

// openLink opens the link anew, on a server connection shared with no earlier
// opening of it: gRPC and mux carry every dial of one opening on one connection.
type openLink func(ctx context.Context) (dialFunc, func(), error)

// checkCarry says carryCut only when two connections stopped at the same place
// after answers, a third was answered later, and both still say nothing. A lost
// network, a slow server or a busy one comes back within that time, since a
// sender repeats a lost packet after waits that double.
func checkCarry(ctx context.Context, open openLink, page string, silence time.Duration) carryVerdict {
	ctx, cancel := context.WithTimeout(ctx, carryCheckLimit)
	var asked []*pageConnection
	defer func() {
		cancel()
		for _, connection := range asked {
			<-connection.done
		}
	}()
	ask := func(enough int64) *pageConnection {
		connection := askPage(ctx, open, page, enough)
		asked = append(asked, connection)
		return connection
	}

	first := ask(carriedBytes)
	switch first.wait(silence) {
	case pagePassed:
		return carryPassed
	case pageEnded:
		return carryUnknown
	}
	firstStop := first.received.Load()

	second := ask(carriedBytes)
	if second.wait(silence) != pageSilent {
		return carryUnknown
	}
	secondStop := second.received.Load()
	stillStopped := func() bool {
		return first.received.Load() == firstStop && second.received.Load() == secondStop
	}
	if first.answers.Load() == 0 || second.answers.Load() == 0 ||
		max(firstStop, secondStop)-min(firstStop, secondStop) > sameStop || !stillStopped() {
		return carryUnknown
	}

	if ask(1).wait(silence) != pagePassed || !stillStopped() {
		return carryUnknown
	}
	select {
	case <-ctx.Done():
		return carryUnknown
	case <-time.After(second.quiet() + time.Second):
	}
	if !stillStopped() {
		return carryUnknown
	}
	return carryCut
}

type pageState int

const (
	pagePassed pageState = iota
	pageSilent
	pageEnded
)

// pageConnection asks the ping page over one connection of its own until it has
// brought back enough bytes.
type pageConnection struct {
	net.Conn
	received atomic.Int64
	answers  atomic.Int32
	heard    atomic.Int64 // the time of the last byte, in Unix nanoseconds
	done     chan struct{}
	err      error // set before done closes
}

func askPage(ctx context.Context, open openLink, page string, enough int64) *pageConnection {
	p := &pageConnection{done: make(chan struct{})}
	p.heard.Store(time.Now().UnixNano())
	go func() {
		defer close(p.done)
		p.err = p.ask(ctx, open, page, enough)
	}()
	return p
}

func (p *pageConnection) Read(b []byte) (int, error) {
	n, err := p.Conn.Read(b)
	if n > 0 {
		p.heard.Store(time.Now().UnixNano())
		p.received.Add(int64(n))
	}
	return n, err
}

func (p *pageConnection) quiet() time.Duration {
	return time.Since(time.Unix(0, p.heard.Load()))
}

func (p *pageConnection) wait(silence time.Duration) pageState {
	left := silence
	for {
		select {
		case <-p.done:
			if p.err != nil {
				return pageEnded
			}
			return pagePassed
		case <-time.After(left):
		}
		allowed := silence
		if p.received.Load() == 0 {
			allowed = max(silence, firstByteWait)
		}
		if left = allowed - p.quiet(); left <= 0 {
			return pageSilent
		}
	}
}

func (p *pageConnection) ask(ctx context.Context, open openLink, page string, enough int64) error {
	address, err := url.Parse(page)
	if err != nil {
		return err
	}
	dial, release, err := open(ctx)
	if err != nil {
		return err
	}
	defer release()
	port := address.Port()
	if port == "" {
		port = "80"
		if address.Scheme == "https" {
			port = "443"
		}
	}
	raw, err := dial(ctx, "tcp", net.JoinHostPort(address.Hostname(), port))
	if err != nil {
		return err
	}
	defer raw.Close()
	defer context.AfterFunc(ctx, func() { _ = raw.Close() })()

	p.Conn = raw
	conn := net.Conn(p)
	if address.Scheme == "https" {
		conn = tls.Client(conn, &tls.Config{ServerName: address.Hostname()})
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
	if err != nil {
		return err
	}
	var text strings.Builder
	if err := request.Write(&text); err != nil {
		return err
	}
	answers := bufio.NewReader(conn)
	// The first answer comes alone: a stop before it is a dead server, not a cut.
	for burst := 1; ; burst = askedAtOnce {
		for range burst {
			if _, err := io.WriteString(conn, text.String()); err != nil {
				return err
			}
		}
		for range burst {
			response, err := http.ReadResponse(answers, request)
			if err != nil {
				return err
			}
			if _, err := io.Copy(io.Discard, response.Body); err != nil {
				return err
			}
			_ = response.Body.Close()
			p.answers.Add(1)
			if p.received.Load() >= enough {
				return nil
			}
			if response.Close {
				return io.ErrUnexpectedEOF
			}
		}
	}
}
