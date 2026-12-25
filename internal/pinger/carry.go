package pinger

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math"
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

	// answeredWell is the first answer and all of the next requests, sent at
	// once. A connection silent before that may have met a page, or something on
	// the way to it, that does not take requests sent so.
	answeredWell = 1 + askedAtOnce

	// sameStop is how far apart two connections cut by one rule may stop. One
	// that counts packets lets through more bytes when small ones are sent together.
	sameStop = 8 << 10

	// firstByteWait covers the handshakes, which take several round trips.
	firstByteWait = 5 * time.Second

	carryCheckLimit = 35 * time.Second
)

// carrySilence only starts the next step: an answer that comes later still
// clears the server. A test with running engines shortens it.
var carrySilence = 3 * time.Second

// steadyPages answer every request of a long connection in order, also when
// several are sent at once (each measured to 60 KB, 24 December 2026). Any other
// page may close, slow down or fall silent by a rule of its own, which looks
// like a cut, so it is asked for the delay alone. Cloudflare's page is left out:
// nine of its answers take 12.5 KB, so a cut at 16 KB on a server with TLS of its
// own falls before answeredWell, and a network behind a good server that cuts
// Cloudflare would make the server look cut.
var steadyPages = map[string]bool{
	"https://www.gstatic.com/generate_204": true,
	"https://www.google.com/generate_204":  true,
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

// wallClock goes on while the device sleeps. Tests replace it.
var wallClock = func() time.Time { return time.Now().Round(0) }

// pageRoots are who a page's certificate has to come from, nil for the system's.
var pageRoots *x509.CertPool

// waitAwake waits for done, or for as long as it is told. It is not awake where
// the device slept meanwhile or its clock was set: connections die in a sleep.
func waitAwake(ctx context.Context, wait time.Duration, done <-chan struct{}) (timedOut, awake bool) {
	from := wallClock()
	select {
	case <-ctx.Done():
	case <-done:
	case <-time.After(wait):
		timedOut = true
	}
	waited := wallClock().Sub(from)
	return timedOut, ctx.Err() == nil && waited > -time.Second && waited < wait+time.Second
}

// checkCarry says carryCut only when two connections stopped at the same place
// after answers, a third asked in the same way was answered later, and both are
// still open and say nothing. A lost network, a slow server or a busy one comes back within that time, since a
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
	ask := func(answers int32) *pageConnection {
		connection := askPage(ctx, open, page, answers)
		asked = append(asked, connection)
		return connection
	}

	first := ask(math.MaxInt32)
	switch first.wait(silence) {
	case pagePassed:
		return carryPassed
	case pageEnded:
		return carryUnknown
	}
	firstStop := first.received.Load()
	if first.answers.Load() < answeredWell {
		return carryUnknown
	}

	second := ask(math.MaxInt32)
	if second.wait(silence) != pageSilent {
		return carryUnknown
	}
	secondStop := second.received.Load()
	stillStopped := func() bool {
		return first.received.Load() == firstStop && second.received.Load() == secondStop && !first.ended() && !second.ended()
	}
	if second.answers.Load() < answeredWell || max(firstStop, secondStop)-min(firstStop, secondStop) > sameStop || !stillStopped() {
		return carryUnknown
	}

	if ask(answeredWell).wait(silence) != pagePassed || !stillStopped() {
		return carryUnknown
	}
	if _, awake := waitAwake(ctx, second.quiet()+time.Second, nil); !awake || !stillStopped() {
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
// brought back carriedBytes, or as many answers as it was told.
type pageConnection struct {
	net.Conn
	received atomic.Int64
	answers  atomic.Int32
	begun    time.Time
	heard    atomic.Int64 // when the last byte came, in nanoseconds after begun
	done     chan struct{}
	err      error // set before done closes
}

func askPage(ctx context.Context, open openLink, page string, answers int32) *pageConnection {
	p := &pageConnection{begun: time.Now(), done: make(chan struct{})}
	go func() {
		defer close(p.done)
		p.err = p.ask(ctx, open, page, answers)
	}()
	return p
}

func (p *pageConnection) Read(b []byte) (int, error) {
	n, err := p.Conn.Read(b)
	if n > 0 {
		p.heard.Store(int64(time.Since(p.begun)))
		p.received.Add(int64(n))
	}
	return n, err
}

func (p *pageConnection) quiet() time.Duration {
	return time.Since(p.begun) - time.Duration(p.heard.Load())
}

func (p *pageConnection) ended() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *pageConnection) wait(silence time.Duration) pageState {
	left := silence
	for {
		timedOut, awake := waitAwake(context.Background(), left, p.done)
		switch {
		case !awake || !timedOut && p.err != nil:
			return pageEnded
		case !timedOut:
			return pagePassed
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

func (p *pageConnection) ask(ctx context.Context, open openLink, page string, answers int32) (err error) {
	defer catchPanic(&err, ErrNotMeasured)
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
	raw = caughtConn{raw}
	defer raw.Close()
	defer context.AfterFunc(ctx, func() { _ = raw.Close() })()

	p.Conn = raw
	conn := net.Conn(p)
	if address.Scheme == "https" {
		conn = tls.Client(conn, &tls.Config{ServerName: address.Hostname(), RootCAs: pageRoots})
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
	if err != nil {
		return err
	}
	var text strings.Builder
	if err := request.Write(&text); err != nil {
		return err
	}
	incoming := bufio.NewReader(conn)
	// The first answer comes alone: a stop before it is a dead server, not a cut.
	for burst := 1; ; burst = askedAtOnce {
		// In one write: a cut that counts packets has to leave room for the answers.
		if _, err := io.WriteString(conn, strings.Repeat(text.String(), burst)); err != nil {
			return err
		}
		for range burst {
			response, err := http.ReadResponse(incoming, request)
			if err != nil {
				return err
			}
			if _, err := io.Copy(io.Discard, response.Body); err != nil {
				return err
			}
			_ = response.Body.Close()
			if p.answers.Add(1) >= answers || p.received.Load() >= carriedBytes {
				return nil
			}
			if response.Close {
				return io.ErrUnexpectedEOF
			}
		}
	}
}
