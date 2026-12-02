package core

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const traceBody = "fl=1f1\nh=1.1.1.1\nip=203.0.113.7\nts=1764000000.123\nvisit_scheme=https\nuag=Go-http-client/1.1\ncolo=FRA\nsliver=none\nhttp=http/1.1\nloc=DE\ntls=TLSv1.3\nsni=off\nwarp=off\ngateway=off\nrbi=off\nkex=X25519\n"

func countingServer(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestParseEchoBody(t *testing.T) {
	for _, c := range []struct {
		name, body, addr, country string
	}{
		{"trace", traceBody, "203.0.113.7", "DE"},
		{"trace v6", "ip=2001:db8::1\nloc=nl\n", "2001:db8::1", "NL"},
		{"crlf", "ip=203.0.113.7\r\nloc=DE\r\n", "203.0.113.7", "DE"},
		{"unknown country", "ip=203.0.113.7\nloc=XX\n", "203.0.113.7", ""},
		{"tor", "ip=203.0.113.7\nloc=T1\n", "203.0.113.7", ""},
		{"digits", "ip=203.0.113.7\nloc=D1\n", "203.0.113.7", ""},
		{"three letters", "ip=203.0.113.7\nloc=DEU\n", "203.0.113.7", ""},
		{"empty", "ip=203.0.113.7\nloc=\n", "203.0.113.7", ""},
		{"no loc", "ip=203.0.113.7\n", "203.0.113.7", ""},
		{"plain address", "203.0.113.7\n", "203.0.113.7", ""},
	} {
		addr, country := parseEchoBody(c.body)
		if addr != c.addr || country != c.country {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", c.name, addr, country, c.addr, c.country)
		}
	}
}

func TestFetchIPEcho_ReadsTheTrace(t *testing.T) {
	srv, _ := countingServer(t, http.StatusOK, traceBody)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ip, country, err := fetchIPEcho(ctx, srv.URL, directTestDial, false)
	if err != nil || ip != "203.0.113.7" || country != "DE" {
		t.Fatalf("got (%q, %q, %v)", ip, country, err)
	}
	if _, _, err := fetchIPEcho(ctx, srv.URL, directTestDial, true); err == nil {
		t.Fatal("a v4 trace accepted as IPv6")
	}
}

func TestFetchIPEcho_TraceWithNoCountry(t *testing.T) {
	for _, loc := range []string{"XX", "T1"} {
		srv, _ := countingServer(t, http.StatusOK, "ip=203.0.113.7\nloc="+loc+"\n")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ip, country, err := fetchIPEcho(ctx, srv.URL, directTestDial, false)
		cancel()
		if err != nil || ip != "203.0.113.7" || country != "" {
			t.Errorf("loc=%s: got (%q, %q, %v), want the address and no country", loc, ip, country, err)
		}
	}
}

func TestFetchIPEchoRetrying_AnsweringTraceSpendsNoFallbackRequest(t *testing.T) {
	trace, traceHits := countingServer(t, http.StatusOK, traceBody)
	fallback, fallbackHits := countingServer(t, http.StatusOK, "203.0.113.7")
	ip, country, err := fetchIPEchoRetrying(context.Background(), []string{trace.URL, fallback.URL}, directTestDial, false)
	if err != nil || ip != "203.0.113.7" || country != "DE" {
		t.Fatalf("got (%q, %q, %v)", ip, country, err)
	}
	if traceHits.Load() != 1 || fallbackHits.Load() != 0 {
		t.Fatalf("requests: trace %d, fallback %d, want 1 and 0", traceHits.Load(), fallbackHits.Load())
	}
}

func TestFetchIPEchoRetrying_FallsBackAfterATraceFailure(t *testing.T) {
	fallback, fallbackHits := countingServer(t, http.StatusOK, "203.0.113.7")
	badStatus, _ := countingServer(t, http.StatusServiceUnavailable, "")
	badBody, _ := countingServer(t, http.StatusOK, "<html>blocked</html>")
	unreachable := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "trace.example:443" {
			return nil, errors.New("dial tcp: connect: network is unreachable")
		}
		return directTestDial(ctx, network, addr)
	}
	for name, c := range map[string]struct {
		trace string
		dial  tunnelDialFunc
	}{
		"status":      {badStatus.URL, directTestDial},
		"body":        {badBody.URL, directTestDial},
		"unreachable": {"https://trace.example", unreachable},
	} {
		before := fallbackHits.Load()
		ip, country, err := fetchIPEchoRetrying(context.Background(), []string{c.trace, fallback.URL}, c.dial, false)
		if err != nil || ip != "203.0.113.7" || country != "" {
			t.Errorf("%s: got (%q, %q, %v), want the fallback's address and no country", name, ip, country, err)
		}
		if got := fallbackHits.Load() - before; got != 1 {
			t.Errorf("%s: %d fallback requests, want 1", name, got)
		}
	}
}

func TestFetchIPEchoRetrying_HangingTraceLeavesTheFallbackItsTime(t *testing.T) {
	prev := echoRoundBudget
	echoRoundBudget = 2 * time.Second
	t.Cleanup(func() { echoRoundBudget = prev })
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(hang.Close)
	fallback, _ := countingServer(t, http.StatusOK, "203.0.113.7")
	ip, _, err := fetchIPEchoRetrying(context.Background(), []string{hang.URL, fallback.URL}, directTestDial, false)
	if err != nil || ip != "203.0.113.7" {
		t.Fatalf("got (%q, %v)", ip, err)
	}
}

// The default hosts are the trace by address, then ipify: each address is asked
// once per round.
func TestFetchExternalIPs_AsksTheTraceThenIpify(t *testing.T) {
	var mu sync.Mutex
	counts := map[string]int{}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		counts[addr]++
		mu.Unlock()
		return nil, errors.New("dial tcp: connect: network is unreachable")
	}
	fetchExternalIPs(ipResolveConfig{enabled: true, dial: dial}, nil, nil)
	mu.Lock()
	defer mu.Unlock()
	for _, want := range []string{"1.1.1.1:443", "api.ipify.org:443", "[2606:4700:4700::1111]:443", "api6.ipify.org:443"} {
		if counts[want] != 1 {
			t.Errorf("%s asked %d times, want 1 (all: %v)", want, counts[want], counts)
		}
	}
}

func TestFetchExternalIPs_CarriesTheCountryPerFamily(t *testing.T) {
	v4, _ := countingServer(t, http.StatusOK, "ip=203.0.113.7\nloc=DE\n")
	v6, _ := countingServer(t, http.StatusOK, "ip=2001:db8::1\nloc=T1\n")
	st := fetchExternalIPs(ipResolveConfig{enabled: true, urlV4: v4.URL, urlV6: v6.URL, dial: directTestDial}, nil, nil)
	if st.IPv4 != "203.0.113.7" || st.IPv4Country != "DE" || st.IPv6 != "2001:db8::1" || st.IPv6Country != "" {
		t.Fatalf("state = %+v", st)
	}
	v6WithCountry := externalIPState{IPv6: "2001:db8::1", IPv6Country: "NL"}
	again := fetchExternalIPs(ipResolveConfig{enabled: true, urlV4: v4.URL, dial: directTestDial}, &v6WithCountry, nil)
	if again.IPv6 != "2001:db8::1" || again.IPv6Country != "NL" {
		t.Fatalf("carried IPv6 = %+v", again)
	}
}

// A family's echo reached its host when either of its hosts answered; both
// failing on the way is no answer.
func TestFetchIPEchoRetrying_ReachedHostWithTwoHosts(t *testing.T) {
	status, _ := countingServer(t, http.StatusServiceUnavailable, "")
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch addr {
		case "trace6.example:443", "ipify6.example:443":
			return nil, errors.New("dial tcp: connect: network is unreachable")
		}
		return directTestDial(ctx, network, addr)
	}
	for _, c := range []struct {
		name    string
		hosts   []string
		reached bool
	}{
		{"trace answered, ipify unreachable", []string{status.URL, "https://ipify6.example"}, true},
		{"trace unreachable, ipify answered", []string{"https://trace6.example", status.URL}, true},
		{"both unreachable", []string{"https://trace6.example", "https://ipify6.example"}, false},
	} {
		_, _, err := fetchIPEchoRetrying(context.Background(), c.hosts, dial, true)
		if err == nil || reachedHost(err) != c.reached {
			t.Errorf("%s: err = %v, reachedHost = %v, want %v", c.name, err, reachedHost(err), c.reached)
		}
	}
}

// A trace that failed on the way is not erased by a fallback host whose name
// does not resolve: the round reads as it would have without the fallback.
func TestFetchExternalIPs_TraceFailureOnTheWayIsKeptWhenTheFallbackDoesNotResolve(t *testing.T) {
	ok4, _ := countingServer(t, http.StatusOK, "203.0.113.7")
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch addr {
		case "[2606:4700:4700::1111]:443":
			return nil, errors.New("dial tcp: connect: network is unreachable")
		case "api6.ipify.org:443":
			return nil, &net.DNSError{Err: "no such host", Name: "api6.ipify.org", IsNotFound: true}
		}
		return directTestDial(ctx, network, addr)
	}
	prev := echoResolveRetryDelay
	prevBudget := echoRoundBudget
	echoResolveRetryDelay, echoRoundBudget = time.Millisecond, time.Second
	t.Cleanup(func() { echoResolveRetryDelay, echoRoundBudget = prev, prevBudget })
	got := make(chan echoV6Outcome, 1)
	fetchExternalIPs(ipResolveConfig{enabled: true, urlV4: ok4.URL, dial: dial}, nil,
		func(outcome echoV6Outcome) { got <- outcome })
	if outcome := <-got; outcome != echoV6Unreachable {
		t.Fatalf("outcome = %d, want %d (unreachable)", outcome, echoV6Unreachable)
	}
}
