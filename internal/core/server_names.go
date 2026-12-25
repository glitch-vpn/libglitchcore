package core

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/dnsconfig"
	"github.com/miekg/dns"
)

const (
	// deviceLookupLimit bounds what the device's own resolvers get for a name.
	deviceLookupLimit = 3 * time.Second

	// secondLookupLimit bounds what the resolvers asked after them get.
	secondLookupLimit = 2 * time.Second

	// serverNameLife is how long an address that came with no life of its own
	// serves the dials to its name: some outbounds dial by name for every flow.
	serverNameLife = time.Minute

	// A name that gave no address, or whose server does not answer, is asked for
	// again after one second, then after twice as long each time.
	longestNameWait = 15 * time.Minute

	// longestDoubtWait is the longest of those waits unless an encrypted resolver
	// gave or denied the address. A portal nobody has signed in to and a router
	// whose line is down answer for names too, and nothing tells the core when
	// they stop.
	longestDoubtWait = time.Minute

	// deviceSecondChance is what the device's resolvers get for a pool's next name
	// after they were silent for one: the silence can be that name's own servers'.
	deviceSecondChance = time.Second

	// oldAddressLife is how long an address serves on while its name brings
	// nothing. A machine that slept may have woken on another network untold.
	oldAddressLife = 10 * time.Minute
)

// nameAnswer is where a name leads.
type nameAnswer struct {
	ips    []net.IP
	life   time.Duration
	second bool // the device's own resolver did not give it
	proven bool // the network could not have made it up
	keep   bool // it may serve on while its name brings nothing
}

// serverNames are the names of one session's servers: what each led to, and when
// it may be asked for again. The dials, the engine's retries and its resets share
// them. The zero value is ready.
type serverNames struct {
	mu       sync.Mutex
	entries  map[string]*serverNameEntry
	proven   map[string]bool
	linkDown bool
	lookups  context.Context // of the network the machine is on
	leave    context.CancelFunc
	closed   bool
}

type serverNameEntry struct {
	underWay chan struct{} // closed with the answer, nil when nobody asks
	answer   nameAnswer
	err      error
	asked    time.Time // by the wall clock, as is found, which runs on in a sleep
	found    time.Time // when answer came
	missed   bool      // the last question brought nothing, and answer is an older one
	proven   bool      // the network could not have made up what the last one brought
	rounds   int       // questions in a row that led to no working server
}

// note records whether every link that names host has its server prove who it is,
// by a certificate that is checked or by a key. Only such a server is looked for
// past the resolvers it is looked for by default: another one would take the
// credentials wherever a wrong address led.
func (n *serverNames) note(host string, proves bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.proven == nil {
		n.proven = map[string]bool{}
	}
	host = canonicalHost(host)
	before, known := n.proven[host]
	n.proven[host] = proves && (before || !known)
}

func (n *serverNames) proves(host string) (proves, known bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	proves, known = n.proven[canonicalHost(host)]
	return
}

func canonicalHost(host string) string { return strings.ToLower(strings.TrimSuffix(host, ".")) }

// close ends the lookups for good, with the session or with a start given up.
func (n *serverNames) close() {
	n.mu.Lock()
	n.closed = true
	n.mu.Unlock()
	n.forget()
}

// forget ends the lookups under way and drops what earlier ones brought: the
// machine is on another network.
func (n *serverNames) forget() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.entries = nil
	if n.leave != nil {
		n.leave()
		n.lookups, n.leave = nil, nil
	}
	encryptedDNS.closeAll()
}

// linkReads is told what the liveness loop reads. While the link is down a name
// is asked for again though it has an address, which may be the wrong one.
func (n *serverNames) linkReads(down bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.linkDown && !down {
		for _, entry := range n.entries {
			if entry.err == nil && !entry.missed {
				entry.rounds = 0
			}
		}
	}
	n.linkDown = down
}

func (n *serverNames) linkIsDown() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.linkDown
}

// answer is what look says of key, or said within the time that serves for. Who
// comes while it is asked for waits for the same answer.
func (n *serverNames) answer(ctx context.Context, key string, look func(context.Context) (nameAnswer, error)) (nameAnswer, error) {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nameAnswer{}, errSessionEnded
	}
	entry := n.entries[key]
	if entry == nil {
		if n.entries == nil {
			n.entries = map[string]*serverNameEntry{}
		}
		entry = &serverNameEntry{}
		n.entries[key] = entry
	}
	if entry.underWay == nil && !entry.serves(n.linkDown) {
		if n.lookups == nil {
			n.lookups, n.leave = context.WithCancel(context.Background())
		}
		entry.underWay = make(chan struct{})
		go n.ask(n.lookups, entry, look)
	}
	if underWay := entry.underWay; underWay != nil {
		n.mu.Unlock()
		select {
		case <-ctx.Done():
			return nameAnswer{}, ctx.Err()
		case <-underWay:
		}
		n.mu.Lock()
	}
	defer n.mu.Unlock()
	answer := entry.answer
	answer.life = max(time.Second, answer.life-time.Since(entry.found))
	return answer, entry.err
}

func (n *serverNames) ask(ctx context.Context, entry *serverNameEntry, look func(context.Context) (nameAnswer, error)) {
	answer, err := look(ctx)
	n.mu.Lock()
	defer n.mu.Unlock()
	close(entry.underWay)
	entry.underWay = nil
	entry.asked = time.Now().Round(0)
	entry.missed = err != nil
	entry.proven = answer.proven || errors.Is(err, errNameDenied)
	switch {
	case err == nil:
		entry.answer, entry.err, entry.found = answer, nil, entry.asked
	case len(entry.answer.ips) == 0 || !entry.answer.keep || time.Since(entry.found) > oldAddressLife:
		entry.answer, entry.err = nameAnswer{}, err
	}
	if err != nil || n.linkDown {
		entry.rounds++
	} else {
		entry.rounds = 0
	}
}

func (e *serverNameEntry) serves(linkDown bool) bool {
	if e.asked.IsZero() {
		return false
	}
	wait := e.answer.life
	if e.missed || linkDown {
		longest := longestDoubtWait
		if e.proven {
			longest = longestNameWait
		}
		wait = nameWait(e.rounds-1, longest)
	}
	age := time.Since(e.asked)
	return age >= 0 && age < wait
}

// nameWait is one second, doubled that many times.
func nameWait(doublings int, longest time.Duration) time.Duration {
	if doublings >= 10 {
		return longest
	}
	return min(longest, time.Second<<max(doublings, 0))
}

// given is what the session last heard of a server that proves who it is.
func (n *serverNames) given(host string) (nameAnswer, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	entry := n.entries[canonicalHost(host)]
	if entry == nil || len(entry.answer.ips) == 0 {
		return nameAnswer{}, false
	}
	return entry.answer, true
}

// silentResolvers remembers, over the names of one pool, which are asked for one
// after another under coreMutex, who is not to be waited for again.
type silentResolvers struct {
	device atomic.Int32 // names it was silent for in a row
	second atomic.Bool
}

// xrayServer is where a server of an xray session is dialed: the device's
// resolvers are asked first, and the second one when they give no address.
func (n *serverNames) xrayServer(ctx context.Context, host string, session dnsconfig.Config, silent *silentResolvers) (nameAnswer, error) {
	proves, _ := n.proves(host)
	key := "clear " + canonicalHost(host)
	if proves {
		key = canonicalHost(host)
	}
	return n.answer(ctx, key, func(ctx context.Context) (nameAnswer, error) {
		var err error = errResolverSilent
		var given []net.IP
		if silences := silent.device.Load(); silences < 2 {
			limit := deviceLookupLimit
			if silences > 0 {
				limit = deviceSecondChance
			}
			given, err = askDeviceForServer(ctx, host, proves, limit)
			if errors.Is(err, errResolverSilent) {
				silent.device.Add(1)
			} else {
				silent.device.Store(0)
			}
			if err == nil {
				return nameAnswer{ips: given, life: serverNameLife, keep: proves}, nil
			}
		}
		if ctx.Err() != nil {
			return nameAnswer{}, ctx.Err()
		}
		if proves && !silent.second.Load() {
			answer, secondErr := n.askSecondResolver(ctx, host, session)
			if secondErr == nil {
				log.Println("[DNS] the device's resolvers gave no address for a server's name, the second resolver did")
				answer.life, answer.second, answer.keep = serverNameLife, true, true
				return answer, nil
			}
			if errors.Is(secondErr, errNameRefused) {
				err = secondErr
			} else {
				silent.second.Store(true)
			}
		}
		if len(given) != 0 {
			return nameAnswer{ips: given, life: serverNameLife}, nil
		}
		return nameAnswer{}, err
	})
}

// askDeviceForServer asks for the name's IPv4 addresses, then for its IPv6 ones,
// which get a second though a resolver that stayed silent used the time up.
// Beside an error the addresses are those of no server, such as 127.0.0.1: a
// server that does not prove who it is stays at one, wherever its name leads
// elsewhere.
func askDeviceForServer(ctx context.Context, host string, proves bool, limit time.Duration) ([]net.IP, error) {
	deadline := time.Now().Add(limit)
	var nowhere []net.IP
	var err error
	for _, record := range []uint16{dns.TypeA, dns.TypeAAAA} {
		if least := time.Now().Add(deviceSecondChance); record == dns.TypeAAAA && deadline.Before(least) {
			deadline = least
		}
		asking, cancel := context.WithDeadline(ctx, deadline)
		var ips []net.IP
		ips, err = lookupDevice(asking, host, record)
		cancel()
		if err == nil {
			usable, rest := serverAddresses(ips)
			if len(usable) != 0 {
				return usable, nil
			}
			nowhere = append(nowhere, rest...)
			if len(rest) != 0 && !proves {
				return nowhere, nil
			}
			err = errNameRefused
		}
		if err = lookupVerdict(err); !errors.Is(err, errNameRefused) {
			break
		}
	}
	return nowhere, err
}

// lookupVerdict tells a system resolver that said something from one that was
// silent. Go hands on Windows' «the name is there, with no such record» as an
// error of no kind, so only a timeout counts as silence.
func lookupVerdict(err error) error {
	var lookup *net.DNSError
	switch {
	case !errors.As(err, &lookup), errors.Is(err, errNameRefused), errors.Is(err, errResolverSilent):
		return err
	case lookup.IsNotFound:
		return joinedError{errNameRefused, err}
	case lookup.IsTimeout:
		return joinedError{errResolverSilent, err}
	default:
		return joinedError{errServerFailure, err}
	}
}

type joinedError struct{ verdict, cause error }

func (e joinedError) Error() string   { return e.verdict.Error() + ": " + e.cause.Error() }
func (e joinedError) Unwrap() []error { return []error{e.verdict, e.cause} }

// serverAddresses parts the addresses a server can have from those a network
// answers with for a name it blocks. An address a tunnel made up for a name is
// neither.
func serverAddresses(ips []net.IP) (usable, nowhere []net.IP) {
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		addr = addr.Unmap()
		if _, fake := fakeAddressName(addr); !ok || fake {
			continue
		}
		if addr.IsUnspecified() || addr.IsLoopback() {
			nowhere = append(nowhere, ip)
		} else {
			usable = append(usable, ip)
		}
	}
	return usable, nowhere
}
