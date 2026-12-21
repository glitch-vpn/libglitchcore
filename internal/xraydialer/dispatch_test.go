//go:build !no_xray

package xraydialer

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	xrayNet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	xrayRouting "github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// DispatchLink runs the outbound dispatch in our goroutine. Closing a
// connection returned by core.Dial does not join its dispatch goroutine.
func startTestDispatch(t *testing.T, ctx context.Context, inst *xrayCore.Instance, address, payload string) func() {
	t.Helper()
	destination, err := xrayNet.ParseDestination(address)
	if err != nil {
		t.Fatal(err)
	}
	input, upload := pipe.New()
	output, download := pipe.New()
	if payload != "" {
		if err := upload.WriteMultiBuffer(buf.MergeBytes(nil, []byte(payload))); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.WithValue(ctx, xrayCore.XrayKey(1), inst))
	dispatcher := inst.GetFeature(xrayRouting.DispatcherType()).(xrayRouting.Dispatcher)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := dispatcher.DispatchLink(ctx, destination, &transport.Link{Reader: input, Writer: download}); err != nil {
			t.Errorf("dispatch to %s: %v", destination, err)
		}
	}()
	return func() {
		cancel()
		upload.Interrupt()
		output.Interrupt()
		<-done
	}
}
