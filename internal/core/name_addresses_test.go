package core

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// resolverStandIn answers every name after delay, or says nothing: at all, or
// of a name that begins with "dead".
type resolverStandIn struct {
	delay  time.Duration
	silent bool
	asked  atomic.Int32
}

func (r *resolverStandIn) lookup(host string) ([]netip.Addr, bool) {
	r.asked.Add(1)
	if r.silent || strings.HasPrefix(host, "dead") {
		time.Sleep(4 * time.Second)
		return nil, false
	}
	time.Sleep(r.delay)
	return []netip.Addr{netip.MustParseAddr("9.9.9.7")}, true
}

// settle lets every lookup under way end.
func settle() {
	time.Sleep(10 * time.Second)
	synctest.Wait()
}

// requireWait looks host up and fails unless it took want.
func requireWait(t *testing.T, names *nameAddresses, host string, found bool, want time.Duration) {
	t.Helper()
	asked := time.Now()
	if addresses := names.of(host); (len(addresses) > 0) != found {
		t.Fatalf("%s: addresses %v, want found %v", host, addresses, found)
	}
	if took := time.Since(asked); took != want {
		t.Fatalf("%s: waited %s, want %s", host, took, want)
	}
	// The silence is found at the same moment the last wait runs out.
	synctest.Wait()
}

// A resolver that says nothing costs the first name its limit and the next ones
// next to nothing, however many they are, and the names meet their addresses
// again once it answers.
func TestNameAddresses_SilenceIsWaitedOutOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resolver := &resolverStandIn{silent: true}
		names := newNameAddresses(t.Context(), resolver.lookup)
		go names.of("early.test")
		time.Sleep(time.Second)
		requireWait(t, names, "site.test", false, nameLookupLimit-time.Second)
		for i := range 200 {
			go names.of(fmt.Sprintf("site-%d.test", i))
		}
		synctest.Wait()
		// The early name, the one no zone holds and what the silence allows.
		if asked := resolver.asked.Load(); asked != 1+silentLookups {
			t.Fatalf("asked %d times", asked)
		}
		settle()

		requireWait(t, names, "site.test", false, knownAnswerLimit)
		settle()
		resolver.silent, resolver.delay = false, 100*time.Millisecond
		requireWait(t, names, "site.test", false, knownAnswerLimit)
		time.Sleep(time.Second)
		requireWait(t, names, "site.test", true, resolver.delay)
	})
}

// Names that are never answered cost their own flows the limit and the others
// nothing, while they are looked up and after.
func TestNameAddresses_ADeadNameIsNoSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resolver := &resolverStandIn{delay: 100 * time.Millisecond}
		names := newNameAddresses(t.Context(), resolver.lookup)
		for i := range 30 {
			go names.of(fmt.Sprintf("dead-%d.test", i%3))
			time.Sleep(200 * time.Millisecond)
			requireWait(t, names, fmt.Sprintf("site-%d.test", i), true, resolver.delay)
		}
		settle()
		requireWait(t, names, "dead.test", false, nameLookupLimit)
		requireWait(t, names, "site.test", true, resolver.delay)
		settle()
	})
}

// A server that answers beside one that does not may leave a lookup without an
// outcome, and is no silence.
func TestNameAddresses_AResolverThatSpokeIsNotSilent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		names := newNameAddresses(t.Context(), (&resolverStandIn{silent: true}).lookup)
		time.AfterFunc(nameLookupDoubt+100*time.Millisecond, names.resolverSpoke)
		requireWait(t, names, "first.test", false, nameLookupLimit)
		requireWait(t, names, "second.test", false, nameLookupLimit)
		requireWait(t, names, "third.test", false, knownAnswerLimit)
		settle()
	})
}

// The flows to one name wait for one question.
func TestNameAddresses_OneQuestionForOneName(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resolver := &resolverStandIn{delay: 100 * time.Millisecond}
		names := newNameAddresses(t.Context(), resolver.lookup)
		for range 20 {
			go names.of("site.test")
		}
		requireWait(t, names, "site.test", true, resolver.delay)
		if asked := resolver.asked.Load(); asked != 1 {
			t.Fatalf("asked %d times", asked)
		}
	})
}

// A resolver that always answers too late would cost every name the limit if
// its late answers ended the silence, and so would answers the engine held.
func TestNameAddresses_LateAndHeldAnswersDoNotEndTheSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resolver := &resolverStandIn{delay: 4 * time.Second}
		names := newNameAddresses(t.Context(), resolver.lookup)
		requireWait(t, names, "site.test", false, nameLookupLimit)
		settle()
		requireWait(t, names, "site.test", false, knownAnswerLimit)
		settle()

		resolver.delay = 0
		requireWait(t, names, "site.test", true, 0)
		resolver.delay = 4 * time.Second
		requireWait(t, names, "site.test", false, knownAnswerLimit)
		settle()
	})
}

func TestNameAddresses_StopsWithItsSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		life, end := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer end()
		names := newNameAddresses(life, (&resolverStandIn{silent: true}).lookup)
		requireWait(t, names, "site.test", false, 100*time.Millisecond)
		settle()
	})
}

func TestNameAddresses_KeepsPublicIPv4Only(t *testing.T) {
	var answer []netip.Addr
	for _, address := range []string{"192.168.1.1", "9.9.9.7", "10.0.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "198.18.0.5", "0.0.0.0", "2620:fe::fe", "fc00::1", "::ffff:192.168.1.1", "9.9.9.8"} {
		answer = append(answer, netip.MustParseAddr(address))
	}
	names := newNameAddresses(t.Context(), func(string) ([]netip.Addr, bool) { return answer, true })
	want := []netip.Addr{netip.MustParseAddr("9.9.9.7"), netip.MustParseAddr("9.9.9.8")}
	if got := names.of("site.test"); !slices.Equal(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
	if got := (*nameAddresses)(nil).of("site.test"); got != nil {
		t.Fatalf("with no resolver to ask: %v", got)
	}
}
