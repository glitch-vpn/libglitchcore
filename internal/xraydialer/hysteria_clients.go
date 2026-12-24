//go:build !no_xray

package xraydialer

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"unsafe"

	xrayNet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	_ "github.com/xtls/xray-core/transport/internet/hysteria" // registers the dialer that init wraps
	"github.com/xtls/xray-core/transport/internet/stat"
	xrayTLS "github.com/xtls/xray-core/transport/internet/tls"
)

const hysteriaTransport = "hysteria"

// hysteriaClients is where Xray keeps the client of every Hysteria stream that
// has dialed. It lets go of a closed instance's by itself, within two seconds.
// The names and the layout are Xray's; TestHysteriaClientsAreXrays fails when
// they move.
//
//go:linkname hysteriaClients github.com/xtls/xray-core/transport/internet/hysteria.manager
var hysteriaClients *hysteriaClientManager

type hysteriaClientManager struct {
	sync.RWMutex
	m map[dialerConf]unsafe.Pointer
}

func init() {
	transportDialers[hysteriaTransport] = tellProbe(askBeforeHysteria(transportDialers[hysteriaTransport]))
}

type probeFailure struct{}

// DialProbe is DialTCP for a ping: the connection names what ended a Hysteria
// dial, a refused password or certificate, where Xray shows a closed pipe.
func DialProbe(ctx context.Context, inst *xrayCore.Instance, addr string) (net.Conn, error) {
	failure := new(atomic.Pointer[error])
	conn, err := DialTCP(context.WithValue(ctx, probeFailure{}, failure), inst, "", addr)
	if err != nil {
		return nil, err
	}
	return &probeConn{conn, failure}, nil
}

type probeConn struct {
	net.Conn
	failure *atomic.Pointer[error]
}

func (c *probeConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	return n, c.named(err)
}

func (c *probeConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	return n, c.named(err)
}

func (c *probeConn) named(err error) error {
	if failure := c.failure.Load(); err != nil && failure != nil {
		return *failure
	}
	return err
}

func tellProbe(dial transportDialer) transportDialer {
	return func(ctx context.Context, dest xrayNet.Destination, stream *internet.MemoryStreamConfig) (stat.Connection, error) {
		conn, err := dial(ctx, dest, stream)
		if failure, ok := ctx.Value(probeFailure{}).(*atomic.Pointer[error]); ok && err != nil {
			failure.Store(&err)
		}
		return conn, err
	}
}

// askBeforeHysteria has the stream's ECH config list at hand before Xray builds
// a client for it, under one lock for the whole process.
func askBeforeHysteria(dial transportDialer) transportDialer {
	return func(ctx context.Context, dest xrayNet.Destination, stream *internet.MemoryStreamConfig) (stat.Connection, error) {
		config := xrayTLS.ConfigFromStreamSettings(stream)
		if err := askForStream(ctx, config); err != nil {
			return nil, err
		}
		// A waiter on the old client could reopen it after its replacement.
		// Queue on the stream instead, only where the key can change.
		if entry, ok := instanceSocketDials.Load(config.GetEchSocketSettings().GetInterface()); ok {
			if k := entry.(instanceSocketDial).hysteria; k != nil {
				select {
				case k.dialing <- struct{}{}:
					defer func() { <-k.dialing }()
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
		}
		conn, err := dial(ctx, dest, stream)
		if errors.Is(err, errECHKeyReplaced) {
			dest.Network = xrayNet.Network_UDP
			hysteriaClients.Lock()
			delete(hysteriaClients.m, dialerConf{dest, stream})
			hysteriaClients.Unlock()
			return dial(ctx, dest, stream)
		}
		return conn, err
	}
}

var errECHKeyReplaced = errors.New("the server has another ECH key")

// hysteriaKey is the ECH config list a Hysteria stream's client was built with.
// Xray keeps the client, and that list, for as long as the instance runs.
type hysteriaKey struct {
	sockets *InstanceSockets
	dialing chan struct{}

	mu       sync.Mutex
	question echQuestion
	list     []byte
}

func (k *hysteriaKey) given(question echQuestion, list []byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.question, k.list = question, list
}

// Xray asks for a new socket only once the client's connection is gone.
func (k *hysteriaKey) stillGood() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.question.server == "" || k.list != nil && bytes.Equal(k.list, k.sockets.echKeeper().lastECHList(k.question))
}
