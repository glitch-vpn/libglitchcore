package xrayconfig

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestBuildProbeConfigCancelsDNSLookup(t *testing.T) {
	original := lookupIPv4
	t.Cleanup(func() { lookupIPv4 = original })
	started := make(chan string, 1)
	lookupIPv4 = func(ctx context.Context, host string) ([]net.IP, error) {
		started <- host
		<-ctx.Done()
		return nil, ctx.Err()
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type reply struct {
		config *BuildResult
		err    error
	}
	done := make(chan reply, 1)
	go func() {
		link := "vless://" + testVMessUUID + "@probe.example:443?type=tcp&security=tls"
		config, err := BuildProbeConfig(ctx, link)
		done <- reply{config, err}
	}()
	select {
	case host := <-started:
		if host != "probe.example" {
			t.Fatalf("lookup host = %q, want probe.example", host)
		}
	case <-time.After(time.Second):
		t.Fatal("probe never started its DNS lookup")
	}
	cancel()
	select {
	case res := <-done:
		if res.config != nil || !errors.Is(res.err, context.Canceled) {
			t.Fatalf("BuildProbeConfig = %v, %v, want context canceled", res.config, res.err)
		}
	case <-time.After(time.Second):
		t.Fatal("probe did not stop before the DNS lookup timeout")
	}
}
