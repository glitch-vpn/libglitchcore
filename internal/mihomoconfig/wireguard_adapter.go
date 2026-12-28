package mihomoconfig

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"sync/atomic"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
)

// wireGuardAdapter brings the tunnel up before the first packet goes into it.
// mihomo raises its WireGuard device in the background and drops what it is
// given until then: a lookup inside the tunnel, which nothing sends again, then
// fails after five seconds, always on one processor core.
type wireGuardAdapter struct {
	C.ProxyAdapter
	nobody  net.Addr      // gets the packet the device spoils, nil where it spoils none
	raising chan struct{} // held by the one flow that raises the device
	up      atomic.Bool
}

func (w *wireGuardAdapter) DialContext(ctx context.Context, md *C.Metadata) (C.Conn, error) {
	if err := w.raise(ctx); err != nil {
		return nil, err
	}
	return w.ProxyAdapter.DialContext(ctx, md)
}

func (w *wireGuardAdapter) ListenPacketContext(ctx context.Context, md *C.Metadata) (C.PacketConn, error) {
	if err := w.raise(ctx); err != nil {
		return nil, err
	}
	return w.ProxyAdapter.ListenPacketContext(ctx, md)
}

// raise returns when ctx ends. With a keepalive the device greets its server
// while it comes up, for as long as the hop before it takes; the flows that
// come meanwhile wait for that one attempt, which the outbound's close ends.
func (w *wireGuardAdapter) raise(ctx context.Context) error {
	if w.up.Load() {
		return nil
	}
	// mihomo makes the device for the first flow, by that flow's context.
	socket, err := w.socket(ctx)
	if err != nil {
		return err
	}
	_ = socket.Close()
	select {
	case w.raising <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	raised := make(chan error, 1)
	go func() { raised <- w.bringUp() }()
	select {
	case err = <-raised:
		defer func() { <-w.raising }()
	case <-ctx.Done():
		go func() {
			<-raised
			<-w.raising
		}()
		return ctx.Err()
	}
	if err = errors.Join(err, ctx.Err()); err != nil || w.up.Load() {
		return err
	}
	if w.nobody != nil {
		w.spendFirstPacket(ctx)
	}
	w.up.Store(true)
	return nil
}

func (w *wireGuardAdapter) bringUp() error {
	device, err := wireGuardDevice(w.ProxyAdapter)
	if err != nil {
		return err
	}
	// Up waits for the one mihomo has under way, and does nothing to a device that is up.
	if err := device.Up(); err != nil {
		return fmt.Errorf("bring the WireGuard device up: %w", err)
	}
	return nil
}

// spendFirstPacket sends an empty datagram inside the tunnel. Without it the
// flow loses its own first packet, as it would if this one could not be sent.
func (w *wireGuardAdapter) spendFirstPacket(ctx context.Context) {
	socket, err := w.socket(ctx)
	if err != nil {
		return
	}
	defer socket.Close()
	_, _ = socket.WriteTo(nil, w.nobody)
}

// socket opens a UDP socket in the tunnel, which sends nothing.
func (w *wireGuardAdapter) socket(ctx context.Context) (C.PacketConn, error) {
	return w.ProxyAdapter.ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP, DstIP: netip.IPv4Unspecified()})
}

type raisedDevice interface{ Up() error }

// wireGuardDevice reads the device out of mihomo's outbound, which has no
// method for it, through the adapter mihomo closes unused outbounds with. Any
// step panics on a mihomo that keeps it elsewhere.
func wireGuardDevice(proxy C.ProxyAdapter) (device raisedDevice, err error) {
	defer func() {
		if changed := recover(); changed != nil {
			device, err = nil, fmt.Errorf("find the device in mihomo's WireGuard outbound: %v", changed)
		}
	}()
	own := reflect.ValueOf(proxy).Elem().FieldByName("ProxyAdapter").Interface().(*outbound.WireGuard)
	field := reflect.ValueOf(own).Elem().FieldByName("device")
	device = reflect.NewAt(field.Type(), field.Addr().UnsafePointer()).Elem().Interface().(raisedDevice)
	if reflect.ValueOf(device).IsNil() {
		return nil, errors.New("mihomo's WireGuard outbound has no device yet")
	}
	return device, nil
}

// raiseBeforeUse has proxy bring its tunnel up first, where it is WireGuard.
func raiseBeforeUse(proxy C.Proxy, settings map[string]any) error {
	if proxy.Type() != C.WireGuard {
		return nil
	}
	p, ok := proxy.(*adapter.Proxy)
	if !ok {
		return fmt.Errorf("mihomo's WireGuard proxy is a %T", proxy)
	}
	p.ProxyAdapter = &wireGuardAdapter{ProxyAdapter: p.ProxyAdapter, nobody: nobodyInside(settings), raising: make(chan struct{}, 1)}
	return nil
}

// nobodyInside is an address no host has, to be sent the first packet of a
// tunnel whose device spoils it: that of AmneziaWG 3 leaves room for the S4
// padding before it waits for a packet, and so the first time mostly before it
// has read S4. The server drops a packet without its padding.
func nobodyInside(settings map[string]any) net.Addr {
	options, _ := settings["amnezia-wg-option"].(map[string]any)
	if s4, _ := options["s4"].(int); options["version"] != 3 || s4 == 0 {
		return nil
	}
	if ip, _ := settings["ip"].(string); ip == "" {
		return &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 9}
	}
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 9}
}
