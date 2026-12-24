package core

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/owntraffic"
)

const (
	// nameLookupLimit is how long a flow waits for the addresses its rules are
	// to read, however many resolvers are asked.
	nameLookupLimit = 1500 * time.Millisecond
	// nameLookupDoubt is how long a lookup may take before the resolvers are
	// asked whether it is they who say nothing, or only the name's own servers.
	nameLookupDoubt = 500 * time.Millisecond
	// knownAnswerLimit is enough for an answer the engine already holds.
	knownAnswerLimit = 20 * time.Millisecond
	// silentLookups is how many lookups go on at once while the resolvers are
	// silent.
	silentLookups = 8
)

// quicPort is the one port on which a UDP flow meets the rules by address. A
// browser gives each site a socket of its own there. A call or a game sends
// from one socket to many hosts, and would change its way in the middle. It is
// a variable for the tests, whose echo cannot take the port.
var quicPort uint16 = 443

// nameAddresses finds the addresses of the names no rule by name took, for the
// rules by address. The engine asks, and keeps the answers.
//
// Once the resolvers are found silent no flow waits for them: names go as they
// would with no rule by address, lookups go on behind them, and the first that
// is answered in time ends the silence. A name without an answer is no silence:
// a web page can plant one. The resolvers are then asked for a name no zone
// holds, which any of them refuses at once.
type nameAddresses struct {
	life context.Context
	// lookup asks the engine for a name's IPv4 addresses. answered is false
	// when no resolver could say anything about the name.
	lookup func(host string) (addresses []netip.Addr, answered bool)

	mu     sync.Mutex
	asking map[string]*nameLookup
	// heard is when a resolver last said anything.
	heard    time.Time
	doubting bool
	silent   bool
	// silence is closed as the resolvers fall silent, so that the flows that
	// wait already stop too.
	silence chan struct{}
}

// nameLookup is one question under way, whichever flows wait for it.
type nameLookup struct {
	done      chan struct{}
	addresses []netip.Addr
}

func newNameAddresses(life context.Context, lookup func(host string) ([]netip.Addr, bool)) *nameAddresses {
	return &nameAddresses{life: life, lookup: lookup, asking: map[string]*nameLookup{}, silence: make(chan struct{})}
}

// of is the public IPv4 addresses of host, none when they are not known in
// time. An address of the local networks is left out: whoever answers for a
// name could otherwise lead a web page into them.
func (n *nameAddresses) of(host string) []netip.Addr {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	limit, silence := nameLookupLimit, n.silence
	if n.silent {
		limit, silence = knownAnswerLimit, nil
	}
	asked := n.asking[host]
	if asked == nil {
		if n.silent && len(n.asking) >= silentLookups {
			n.mu.Unlock()
			return nil
		}
		asked = &nameLookup{done: make(chan struct{})}
		n.asking[host] = asked
		go n.ask(host, asked)
	}
	n.mu.Unlock()

	limited := time.NewTimer(limit)
	defer limited.Stop()
	select {
	case <-asked.done:
		return asked.addresses
	case <-limited.C:
	case <-silence:
	case <-n.life.Done():
	}
	return nil
}

func (n *nameAddresses) ask(host string, asked *nameLookup) {
	doubt := time.AfterFunc(nameLookupDoubt, n.doubt)
	began := time.Now()
	addresses, answered := n.lookup(host)
	took := time.Since(began)
	doubt.Stop()
	for _, address := range addresses {
		if address = address.Unmap(); address.Is4() && owntraffic.AllowedAddress(address, false) {
			asked.addresses = append(asked.addresses, address)
		}
	}
	n.mu.Lock()
	delete(n.asking, host)
	// A quicker answer may be one the engine held, and says nothing of the
	// resolvers.
	if answered && took > knownAnswerLimit && took < nameLookupLimit {
		n.heard = time.Now()
		if n.silent {
			n.silent, n.silence = false, make(chan struct{})
		}
	}
	n.mu.Unlock()
	close(asked.done)
}

// resolverSpoke notes that something came back from a resolver, whatever it
// was: a server that answers beside one that does not is not silence.
func (n *nameAddresses) resolverSpoke() {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.heard = time.Now()
	n.mu.Unlock()
}

// doubt finds the resolvers silent when nothing at all comes from them until
// the lookup it is for runs out of time.
func (n *nameAddresses) doubt() {
	n.mu.Lock()
	since, needless := time.Now(), n.silent || n.doubting || n.life.Err() != nil
	n.doubting = n.doubting || !needless
	n.mu.Unlock()
	if needless {
		return
	}
	go func() {
		if _, answered := n.lookup(strconv.FormatUint(rand.Uint64(), 36) + ".invalid"); answered {
			n.resolverSpoke()
		}
	}()
	select {
	case <-time.After(nameLookupLimit - nameLookupDoubt):
	case <-n.life.Done():
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.doubting = false
	if n.heard.Before(since) && n.life.Err() == nil {
		n.silent = true
		close(n.silence)
		logfmt.Warnf("[DNS] No answer in time: names are routed without their addresses until the DNS server answers")
	}
}
