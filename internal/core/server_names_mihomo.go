//go:build !no_mihomo

package core

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	mihomoDNS "github.com/metacubex/mihomo/dns"
	"github.com/miekg/dns"
)

const (
	// deviceHeadStart is how long mihomo's servers are asked of the encrypted
	// resolvers, or in the clear, before the device's resolver joins.
	deviceHeadStart = time.Second

	// deviceHeadStartLong is the same while the link reads down, when the answer
	// the device gave may be the false one, and where an encrypted resolver took a
	// connection, so that its answer is only slow.
	deviceHeadStartLong = 3 * time.Second

	// plainLead is how much sooner than the device's the plain questions go out
	// where the encrypted resolvers cannot be reached.
	plainLead = 250 * time.Millisecond

	mihomoLookupLimit = 5 * time.Second
)

// encryptedReached is replaced by tests that stand in for the resolvers.
var encryptedReached = func() bool { return encryptedDNS.reached(publicEncryptedResolvers) }

// dialLikeMihomo leaves the machine the way mihomo's servers are dialed: beside
// the core's tunnel by the interface that leads out, and in proxy mode wherever the
// system's routes go, inside another program's VPN too.
func dialLikeMihomo(ctx context.Context, network, address string) (net.Conn, error) {
	return dialer.DialContext(ctx, network, address, dialer.WithResolver(new(mihomoDNS.Resolver)))
}

// mihomoServer is where a server of a mihomo session that names no resolver is
// dialed. A network can answer the plain questions itself, so they are asked only
// where the encrypted resolvers cannot be reached, and first for a server that
// does not prove who it is, whose address may be the network's own to give.
func (n *serverNames) mihomoServer(ctx context.Context, host string, record uint16) (nameAnswer, error) {
	proves, known := n.proves(host)
	if !known { // a ping's, which the next press asks for again
		return n.askForMihomo(ctx, host, record, false)
	}
	key := "clear " + dns.TypeToString[record] + " " + canonicalHost(host)
	if proves {
		key = dns.TypeToString[record] + " " + canonicalHost(host)
	}
	return n.answer(ctx, key, func(ctx context.Context) (nameAnswer, error) {
		return n.askForMihomo(ctx, host, record, proves)
	})
}

func (n *serverNames) askForMihomo(ctx context.Context, host string, record uint16, proves bool) (nameAnswer, error) {
	ctx, cancel := context.WithTimeout(askingThrough(ctx, dialLikeMihomo), mihomoLookupLimit)
	defer cancel()
	type reply struct {
		encrypted bool
		answer    nameAnswer
		err       error
	}
	replies := make(chan reply, 3)
	running := 0
	start := func(encrypted bool, look func(context.Context) (nameAnswer, error)) {
		running++
		go func() {
			answer, err := look(ctx)
			replies <- reply{encrypted, answer, err}
		}()
	}
	askPlain := func() {
		start(false, func(ctx context.Context) (nameAnswer, error) {
			return askInTurn(ctx, 0, false, publicPlainResolvers, host, record)
		})
	}

	began := time.Now()
	var plainDue, deviceDue <-chan time.Time
	headStart := deviceHeadStart
	if proves {
		if n.linkIsDown() {
			headStart = deviceHeadStartLong
		}
		start(true, func(ctx context.Context) (nameAnswer, error) {
			return askInTurn(ctx, nextResolverWait, false, publicEncryptedResolvers, host, record)
		})
		plainDue = time.After(headStart - plainLead)
	} else {
		askPlain()
	}
	deviceDue = time.After(headStart)

	err := errResolverSilent
	for running > 0 || plainDue != nil || deviceDue != nil {
		select {
		case <-ctx.Done():
			return nameAnswer{}, err
		case <-plainDue:
			if left := deviceHeadStartLong - time.Since(began); left > plainLead && encryptedReached() {
				plainDue = time.After(left - plainLead)
				if deviceDue != nil {
					deviceDue = time.After(left)
				}
				continue
			}
			plainDue = nil
			askPlain()
		case <-deviceDue:
			deviceDue = nil
			start(false, func(ctx context.Context) (nameAnswer, error) {
				ips, err := lookupDevice(ctx, host, record)
				if err != nil {
					return nameAnswer{}, lookupVerdict(err)
				}
				if ips, _ = serverAddresses(ips); len(ips) == 0 {
					return nameAnswer{}, errNameRefused
				}
				return nameAnswer{ips: ips, life: serverNameLife}, nil
			})
		case got := <-replies:
			running--
			if got.err == nil || !proves && len(got.answer.ips) != 0 {
				got.answer.life = max(got.answer.life, time.Second)
				got.answer.keep = proves
				return got.answer, nil
			}
			if record == dns.TypeAAAA && errors.Is(got.err, errNoSuchRecord) {
				return nameAnswer{}, got.err // most names have none, and the device is not asked about each
			}
			refused := errors.Is(got.err, errNameRefused)
			if !errors.Is(err, errNameDenied) && (refused || !errors.Is(err, errNameRefused)) {
				err = got.err
			}
			// Whoever was to be heard first has nothing to say.
			switch {
			case got.encrypted && !refused && plainDue != nil:
				plainDue = time.After(0)
				if deviceDue != nil {
					deviceDue = time.After(plainLead)
				}
			case got.encrypted || !proves:
				plainDue = nil
				if deviceDue != nil {
					deviceDue = time.After(0)
				}
			}
		}
	}
	return nameAnswer{}, err
}
