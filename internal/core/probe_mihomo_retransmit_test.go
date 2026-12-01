//go:build !no_mihomo

package core

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	D "github.com/miekg/dns"
	"github.com/metacubex/mihomo/dns"
)

// A lookup sent before an AmneziaWG handshake is lost. mihomo's resolver joins
// a repeated question to the one in flight and waits out its own five seconds,
// so the probe's retransmit must leave through a resolver of its own (B-0487).
func TestLookupIPv4Retransmitting_SendsANewQueryAfterTheFirstIsLost(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	started := time.Now()
	var mu sync.Mutex
	var arrivals []time.Duration
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			arrivals = append(arrivals, time.Since(started))
			first := len(arrivals) == 1
			mu.Unlock()
			if first {
				continue
			}
			var query D.Msg
			if query.Unpack(buf[:n]) != nil {
				continue
			}
			reply := new(D.Msg)
			reply.SetReply(&query)
			answer, _ := D.NewRR(query.Question[0].Name + " 60 IN A 192.0.2.7")
			reply.Answer = append(reply.Answer, answer)
			packed, _ := reply.Pack()
			pc.WriteTo(packed, from)
		}
	}()
	nameServers, err := dns.ParseNameServer([]string{"udp://" + pc.LocalAddr().String()})
	if err != nil {
		t.Fatal(err)
	}
	var sharedCalls, freshCalls int
	var resets []*countingResolver
	sharedResolver := &countingResolver{Resolver: dns.NewResolver(dns.Config{Main: nameServers}).Resolver}
	shared := func() (probeResolver, error) { sharedCalls++; return sharedResolver, nil }
	fresh := func() (probeResolver, error) {
		freshCalls++
		resolver := &countingResolver{Resolver: dns.NewResolver(dns.Config{Main: nameServers}).Resolver}
		resets = append(resets, resolver)
		return resolver, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	addr, err := lookupIPv4Retransmitting(ctx, 200*time.Millisecond, shared, fresh, "ping.example.")
	if want := netip.MustParseAddr("192.0.2.7"); err != nil || addr != want {
		t.Fatalf("lookup = %v, %v; want %v", addr, err, want)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("answered after %v, want about the first retransmit at 200ms", elapsed)
	}
	if sharedCalls != 1 || freshCalls != 1 {
		t.Fatalf("shared resolver asked %d times, fresh %d, want 1 and 1", sharedCalls, freshCalls)
	}
	if sharedResolver.resets != 0 || len(resets) != 1 || resets[0].resets != 1 {
		t.Fatalf("resets: shared %d, retransmit's resolver %v; want 0 and one reset", sharedResolver.resets, len(resets))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(arrivals) < 2 || arrivals[1] > 600*time.Millisecond {
		t.Fatalf("query arrivals = %v, want the second near 200ms", arrivals)
	}
}

type countingResolver struct {
	*dns.Resolver
	resets int
}

func (r *countingResolver) ResetConnection() {
	r.resets++
	r.Resolver.ResetConnection()
}
