package owntraffic

import (
	"errors"
	"net/netip"
	"testing"
)

func TestPolicyIsVersionedAndStrict(t *testing.T) {
	const good = `{"version":1,"revision":4,"scope":"owner","kind":"physicalDirect"}`
	if _, err := DecodePolicy([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`{"version":2,"revision":4,"scope":"owner","kind":"physicalDirect"}`,
		`{"version":1,"revision":4,"scope":"owner","kind":"automatic"}`,
		`{"version":1,"revision":4,"scope":"owner","kind":"server"}`,
		`{"version":1,"revision":4,"scope":"owner","kind":"server","candidates":[{"engine":"xray","link":"fixture","bogus":true}]}`,
		`{"version":1,"revision":4,"scope":"owner","kind":"physicalDirect","kind":"server"}`,
		`{"version":1,"revision":4,"scope":"owner","kind":"physicalDirect","systemDNS":true,"dns":{"transport":"dot","address":"[3000::1]:853","tlsName":"user.test"}}`,
		`{"version":1,"revision":4,"scope":"owner","ſcope":"other","kind":"physicalDirect"}`,
		good + good,
	} {
		if _, err := DecodePolicy([]byte(raw)); !errors.Is(err, InvalidPolicy) {
			t.Errorf("expected policy refusal, got %v", err)
		}
	}
}

func TestBootstrapPrecedence(t *testing.T) {
	dot := &DNS{Transport: "dot", Address: "[3000::1]:853", TLSName: "user.test"}
	doh := &DNS{Transport: "doh", Address: "[3000::2]:443", TLSName: "provider.test"}
	p := Policy{DNS: dot}
	c := Candidate{BootstrapDNS: doh}
	if got, err := p.BootstrapResolver(c); got != dot || err != nil {
		t.Fatalf("user DNS = %v, %v", got, err)
	}
	p.DNS = &DNS{Transport: "dot", Address: "named.test:853", TLSName: "named.test"}
	if got, err := p.BootstrapResolver(c); got != doh || err != nil {
		t.Fatalf("subscription DNS = %v, %v", got, err)
	}
	c.BootstrapDNS = nil
	if _, err := p.BootstrapResolver(c); !errors.Is(err, BootstrapRefused) {
		t.Fatalf("bootstrap error = %v", err)
	}
	p.DNS, p.SystemDNS = nil, true
	if got, err := p.BootstrapResolver(c); got != nil || err != nil {
		t.Fatalf("System DNS = %v, %v", got, err)
	}
	c.BootstrapDNS = doh
	if got, err := p.BootstrapResolver(c); got != doh || err != nil {
		t.Fatalf("subscription DNS must precede System: %v, %v", got, err)
	}
	local := &DNS{Transport: "dot", Address: "127.0.0.1:853", TLSName: "local.test"}
	c.BootstrapDNS = local
	if got, err := p.BootstrapResolver(c); got != nil || err != nil {
		t.Fatalf("subscription DNS reached a local address: %v, %v", got, err)
	}
	p.DNS, p.SystemDNS = local, false
	if got, err := p.BootstrapResolver(Candidate{}); got != local || err != nil {
		t.Fatalf("user's trusted local DNS = %v, %v", got, err)
	}
}

func TestAddressGuardUnmapsAndRejectsSpecialUse(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1", "10.0.0.1", "fd00::1", "169.254.0.1", "fe80::1",
		"::ffff:127.0.0.1", "198.18.0.1", "fc00::1", "64:ff9b::7f00:1", "fe80::1%lo", "100.64.0.1", "192.0.2.1", "2001:db8::1"} {
		if allowedAddress(netip.MustParseAddr(ip), false) {
			t.Errorf("public scope accepted %s", ip)
		}
	}
	if !allowedAddress(netip.IPv6Loopback(), true) || allowedAddress(netip.MustParseAddr("198.18.0.1"), true) ||
		allowedAddress(netip.MustParseAddr("fc00::1"), true) || allowedAddress(netip.MustParseAddr("64:ff9b::7f00:1"), true) ||
		allowedAddress(netip.MustParseAddr("169.254.0.1"), true) || allowedAddress(netip.MustParseAddr("fe80::1"), true) {
		t.Fatal("local origin permission admitted the wrong addresses")
	}
}

func TestBootstrapRejectsBracketedIPv4Resolver(t *testing.T) {
	resolver := DNS{Transport: "dot", Address: "[127.0.0.1]:853", TLSName: "resolver.test"}
	if resolver.eligible(true) {
		t.Fatal("invalid numeric DNS address was eligible")
	}
}
