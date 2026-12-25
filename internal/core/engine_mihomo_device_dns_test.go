//go:build !no_mihomo

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/mihomoconfig"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/dns"
	D "github.com/miekg/dns"
)

func stubDeviceDNS(t *testing.T, lookup func(context.Context, string) ([]net.IP, error)) {
	t.Helper()
	old := lookupIPv4
	lookupIPv4 = lookup
	t.Cleanup(func() { lookupIPv4 = old })
}

func TestMihomoDeviceDNSCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		defer close(release)
		stubDeviceDNS(t, func(context.Context, string) ([]net.IP, error) {
			close(started)
			<-release
			return nil, nil
		})
		client := deviceDNSClient{}
		q := new(D.Msg).SetQuestion("server.test.", D.TypeA)
		ctx, cancel := context.WithTimeout(t.Context(), 999*time.Millisecond)
		defer cancel()
		if _, err := client.ExchangeContext(ctx, q); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("before delay: %v", err)
		}
		select {
		case <-started:
			t.Fatal("asked the device before one second")
		default:
		}

		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		done := make(chan error, 1)
		go func() {
			_, err := client.ExchangeContext(ctx, q)
			done <- err
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("device lookup never started")
		}
		stop()
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("during lookup: %v", err)
			}
		default:
			t.Fatal("exchange waited for the blocked device lookup")
		}
	})
}

func TestMihomoDeviceDNSAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fake := netip.MustParseAddr("198.18.0.8")
		books := fakeAddressBooks
		fakeAddressBooks = append(books, func(ip netip.Addr) (string, bool) {
			return "fake.test", ip == fake
		})
		defer func() { fakeAddressBooks = books }()
		var calls int
		stubDeviceDNS(t, func(_ context.Context, host string) ([]net.IP, error) {
			calls++
			switch host {
			case "fake.test":
				return []net.IP{fake.AsSlice()}, nil
			case "mixed.test":
				return []net.IP{net.IPv4(192, 0, 2, 1), fake.AsSlice(), net.IPv4zero, net.IPv4(192, 0, 2, 2)}, nil
			case "empty.test":
				return nil, nil
			case "blocked.test":
				return []net.IP{net.IPv4zero, net.IPv4(127, 0, 0, 1)}, nil
			default:
				t.Errorf("unexpected device lookup %q", host)
				return nil, errors.New("unexpected lookup")
			}
		})
		client := deviceDNSClient{}
		start := time.Now()
		for _, q := range []*D.Msg{
			{}, new(D.Msg).SetQuestion("server.test.", D.TypeAAAA),
			new(D.Msg).SetQuestion("server.test.", D.TypeHTTPS),
			{Question: []D.Question{{Qtype: D.TypeA}, {Qtype: D.TypeA}}},
		} {
			if _, err := client.ExchangeContext(t.Context(), q); err == nil {
				t.Errorf("accepted %v", q.Question)
			}
		}
		if calls != 0 || time.Since(start) != 0 {
			t.Fatal("unsupported questions waited or reached the device")
		}
		for _, host := range []string{"fake.test.", "empty.test.", "blocked.test."} {
			if _, err := client.ExchangeContext(t.Context(), new(D.Msg).SetQuestion(host, D.TypeA)); err == nil {
				t.Errorf("empty answer for %s could win the race", host)
			}
		}
		q := new(D.Msg).SetQuestion("mixed.test.", D.TypeA)
		start = time.Now()
		reply, err := client.ExchangeContext(t.Context(), q)
		if err != nil || reply == nil || !reply.Response || reply.Id != q.Id || len(reply.Answer) != 2 || time.Since(start) != time.Second {
			t.Fatalf("after %v: %v, %v", time.Since(start), reply, err)
		}
		for i, want := range []string{"192.0.2.1", "192.0.2.2"} {
			a, ok := reply.Answer[i].(*D.A)
			if !ok || a.A.String() != want || a.Hdr.Name != "mixed.test." || a.Hdr.Ttl != 60 {
				t.Errorf("answer %d = %v", i, reply.Answer[i])
			}
		}
	})
}

func TestMihomoDeviceDNSEndsWithTheSessionsLookups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls int
		silent := true
		stubDeviceDNS(t, func(ctx context.Context, _ string) ([]net.IP, error) {
			calls++
			if silent {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return []net.IP{net.IPv4(192, 0, 2, 1)}, nil
		})
		device := func() []dns.NameServer {
			return []dns.NameServer{{Net: "easytier", Addr: mihomoconfig.DeviceResolverName}}
		}
		run := newMihomoRun(&engineSession{})
		run.config = &config.Config{DNS: &config.DNS{ProxyServerNameserver: device()}}
		if err := run.bindDNS(run.config); err != nil {
			t.Fatal(err)
		}
		session := dns.NewResolver(dns.Config{Main: run.config.DNS.ProxyServerNameserver}).Resolver
		outside := dns.NewResolver(dns.Config{Main: device()}).Resolver
		lookup := func(r *dns.Resolver, host string) error {
			_, err := r.LookupIPv4(t.Context(), host)
			return err
		}
		endDuringLookup := func(host string, end func(), wantCalls int) {
			t.Helper()
			result := make(chan error, 1)
			go func() { result <- lookup(session, host) }()
			time.Sleep(deviceLookupDelay + time.Millisecond)
			synctest.Wait()
			start := time.Now()
			end()
			if err := <-result; err == nil {
				t.Errorf("%s: the lookup outlived the session's DNS work", host)
			}
			if waited := time.Since(start); waited != 0 {
				t.Errorf("%s: waited %v for the lookup", host, waited)
			}
			// Mihomo tries a failed lookup again after its caller has the error.
			time.Sleep(10 * time.Second)
			synctest.Wait()
			if calls != wantCalls {
				t.Errorf("%s: device asked %d times, want %d", host, calls, wantCalls)
			}
		}

		endDuringLookup("reset.test", run.dns.pause, 1)
		run.dns.resume()
		silent = false
		if err := lookup(session, "after-reset.test"); err != nil || calls != 2 {
			t.Errorf("after a reset: %v, device asked %d times", err, calls)
		}
		silent = true
		endDuringLookup("stop.test", func() {
			run.endLife()
			run.dns.pause()
		}, 3)
		silent = false
		if err := lookup(session, "after-stop.test"); err == nil || calls != 3 {
			t.Errorf("after a stop: %v, device asked %d times", err, calls)
		}
		if err := lookup(outside, "ping.test"); err != nil || calls != 4 {
			t.Errorf("without a session: %v, device asked %d times", err, calls)
		}
	})
}

func TestMihomoDeviceDNSRace(t *testing.T) {
	listen := func() net.PacketConn {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	}
	deviceAsked, noteDeviceAsked := context.WithCancel(t.Context())
	defer noteDeviceAsked()
	pc := listen()
	public := &D.Server{PacketConn: pc, Handler: D.HandlerFunc(func(w D.ResponseWriter, q *D.Msg) {
		name := q.Question[0].Name
		switch name {
		case "silent.test.":
			return
		case "late.test.":
			<-deviceAsked.Done()
		}
		reply := new(D.Msg).SetReply(q)
		rr, _ := D.NewRR(name + " 60 IN A 192.0.2.1")
		reply.Answer = []D.RR{rr}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = public.ActivateAndServe() }()
	t.Cleanup(func() { _ = public.Shutdown() })
	servers, err := dns.ParseNameServer([]string{pc.LocalAddr().String(), listen().LocalAddr().String(), "easytier://device"})
	if err != nil {
		t.Fatal(err)
	}
	r := dns.NewResolver(dns.Config{ProxyServer: servers}).ProxyResolver
	var calls atomic.Int32
	release := make(chan struct{})
	defer close(release)
	stubDeviceDNS(t, func(_ context.Context, host string) ([]net.IP, error) {
		calls.Add(1)
		if host == "late.test" {
			noteDeviceAsked()
			<-release
		}
		return []net.IP{net.IPv4(192, 0, 2, 2)}, nil
	})
	check := func(host, want string, minWait time.Duration, wantCalls int32) {
		t.Helper()
		// Less than mihomo's own five seconds, after which a silent server lets go.
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		start := time.Now()
		ips, err := r.LookupIPv4(ctx, host)
		elapsed := time.Since(start)
		if err != nil || len(ips) != 1 || ips[0].String() != want || elapsed < minWait || calls.Load() != wantCalls {
			t.Fatalf("%s: %v, %v after %v, device calls %d, want %s after %v with %d calls", host, ips, err, elapsed, calls.Load(), want, minWait, wantCalls)
		}
	}
	check("fast.test", "192.0.2.1", 0, 0)
	check("silent.test", "192.0.2.2", time.Second, 1)
	check("silent.test", "192.0.2.2", 0, 1)
	check("late.test", "192.0.2.1", time.Second, 2)
}

// A network that lies answers plain questions. mihomo's servers are asked for
// over HTTPS, and the device only where that brings nothing within a second.
func TestMihomoServer_AFalseAnswerLosesToHTTPS(t *testing.T) {
	stubDeviceDNS(t, func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("188.0.2.66")}, nil })
	open, _ := aDNSOverHTTPSServer(t)
	closed, _ := aDNSOverHTTPSServer(t)
	closed.Close()
	for _, test := range []struct{ name, server, want string }{
		{"HTTPS open", open.URL, "203.0.113.7"},
		{"HTTPS closed", closed.URL, "188.0.2.66"},
	} {
		var asked []string
		for _, resolver := range mihomoconfig.DefaultServerResolvers("android") {
			for _, public := range []string{"https://1.1.1.1", "https://8.8.8.8"} {
				if path, ok := strings.CutPrefix(resolver, public); ok {
					resolver = test.server + path + "#skip-cert-verify=true"
				}
			}
			asked = append(asked, resolver)
		}
		servers, err := dns.ParseNameServer(asked)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		ips, err := dns.NewResolver(dns.Config{Main: servers}).LookupIPv4(ctx, "server.test")
		cancel()
		if err != nil || len(ips) != 1 || ips[0].String() != test.want {
			t.Errorf("%s: %v, %v, want %s", test.name, ips, err, test.want)
		}
	}
}
