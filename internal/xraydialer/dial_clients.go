//go:build !no_xray

package xraydialer

import (
	"context"
	"errors"
	"net"
	"net/http"
	"reflect"
	"sync"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type dialerConf struct {
	xnet.Destination
	*internet.MemoryStreamConfig
}

// Closing an instance does not close the gRPC or XHTTP clients it dialed.
// xray keeps each in a process-wide map, keyed by destination and the stream
// settings pointer, and a gRPC client whose server never answered redials
// for ever. The names are xray's. A rename still links and leaves the map
// in this file empty; TestLinkedMapsSeeDials is what fails.
//
//go:linkname globalDialerMap github.com/xtls/xray-core/transport/internet/grpc.globalDialerMap
var globalDialerMap map[dialerConf]*grpc.ClientConn

//go:linkname globalDialerAccess github.com/xtls/xray-core/transport/internet/grpc.globalDialerAccess
var globalDialerAccess sync.Mutex

//go:linkname xhttpDialerMap github.com/xtls/xray-core/transport/internet/splithttp.globalDialerMap
var xhttpDialerMap map[dialerConf]*splithttp.XmuxManager

//go:linkname xhttpDialerAccess github.com/xtls/xray-core/transport/internet/splithttp.globalDialerAccess
var xhttpDialerAccess sync.Mutex

// An outbound's dial runs xray's retry loop, which no context stops: five
// attempts, each followed by a sleep of 0, 200, 400, 600 and 800 ms (vless
// and vmess; trojan and the others sleep half as long). A client in the maps
// above that cannot connect blocks its attempt until the sweep closes it, so
// a loop that began before Close ends within retrySleeps plus one sweepTick
// for each attempt.
const (
	sweepTick      = time.Second
	retryAttempts  = 5
	retrySleeps    = 2 * time.Second
	retryLoopBound = retrySleeps + retryAttempts*sweepTick

	// A pointer leaves the sweep after this long without a client. The
	// factor of two covers an attempt delayed by load, including one that
	// reaches the map for the first time after Close.
	quietPeriod = 2 * retryLoopBound
)

// Close closes the instance and hands the clients it dialed to the sweep.
// It takes none of xray's locks, so a run of thousands of probes closes
// without queueing on them. A client another instance dialed is not touched:
// each is keyed by its own instance's stream settings.
func Close(inst *xrayCore.Instance) error {
	if inst == nil {
		return nil
	}
	streams := streamSettings(inst)
	err := inst.Close()
	sweep.watch(streams)
	return err
}

type clientSweep struct {
	mu       sync.Mutex
	lastSeen map[*internet.MemoryStreamConfig]time.Time
	running  bool
	standIn  closedClient
}

var sweep clientSweep

// watch keeps the pointers until they have had no client for quietPeriod,
// which also keeps a closed instance's address from being given to a new one.
func (s *clientSweep) watch(streams []*internet.MemoryStreamConfig) {
	if len(streams) == 0 {
		return
	}
	now := time.Now()
	s.mu.Lock()
	if s.lastSeen == nil {
		s.lastSeen = make(map[*internet.MemoryStreamConfig]time.Time)
	}
	for _, stream := range streams {
		s.lastSeen[stream] = now
	}
	start := !s.running
	s.running = true
	s.mu.Unlock()
	if start {
		go s.run()
	}
}

func (s *clientSweep) run() {
	ticker := time.NewTicker(sweepTick)
	defer ticker.Stop()
	held := make(map[*internet.MemoryStreamConfig][]*splithttp.XmuxClient)
	for range ticker.C {
		if !s.sweepOnce(held) {
			return
		}
	}
}

// sweepOnce takes each of xray's locks once, then closes what it found
// outside them, one client after another.
func (s *clientSweep) sweepOnce(held map[*internet.MemoryStreamConfig][]*splithttp.XmuxClient) bool {
	now := time.Now()
	streams := make(map[*internet.MemoryStreamConfig]struct{})
	expired := make(map[*internet.MemoryStreamConfig]struct{})
	s.mu.Lock()
	for stream, at := range s.lastSeen {
		streams[stream] = struct{}{}
		if now.Sub(at) >= quietPeriod {
			expired[stream] = struct{}{}
		}
	}
	s.mu.Unlock()

	seen := make(map[*internet.MemoryStreamConfig]struct{})
	for _, conn := range s.takeGRPCClients(streams, expired, seen) {
		_ = conn.Close()
	}
	takeXHTTPClients(streams, seen, held)
	for _, clients := range held {
		for _, client := range clients {
			closeXHTTPClient(client)
		}
	}

	now = time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for stream := range seen {
		s.lastSeen[stream] = now
	}
	for stream := range expired {
		if _, ok := seen[stream]; !ok {
			delete(s.lastSeen, stream)
			delete(held, stream)
		}
	}
	s.running = len(s.lastSeen) > 0
	if !s.running {
		s.standIn.release()
	}
	return s.running
}

var errClientClosed = errors.New("the instance that dialed this client is closed")

// closedClient stands in the map for a client the sweep closed. xray reuses
// any client that is not shut down, so a dial of its retry loop finds this
// one and fails at once: a new client per attempt costs xray's lock for as
// long as the runtime takes to start the client's goroutines, and a run of
// thousands of probes queues on it for seconds. It never connects, goes idle,
// with no goroutine, a second after its last stream, and exists while the
// sweep runs.
type closedClient struct {
	mu   sync.Mutex
	conn *grpc.ClientConn
}

func (c *closedClient) get() *grpc.ClientConn {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		c.conn, _ = grpc.NewClient("passthrough:///closed",
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithIdleTimeout(time.Second),
			grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return nil, errClientClosed }))
	}
	return c.conn
}

func (c *closedClient) is(conn *grpc.ClientConn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return conn != nil && conn == c.conn
}

func (c *closedClient) release() {
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

// takeGRPCClients swaps the stand-in in for the clients of the pointers in
// streams, and returns what it replaced. Once a pointer has expired without
// a client, its stand-in entries leave the map.
func (s *clientSweep) takeGRPCClients(streams, expired, seen map[*internet.MemoryStreamConfig]struct{}) []*grpc.ClientConn {
	stand := s.standIn.get()
	globalDialerAccess.Lock()
	defer globalDialerAccess.Unlock()
	var conns []*grpc.ClientConn
	for key, conn := range globalDialerMap {
		if _, ok := streams[key.MemoryStreamConfig]; !ok || conn != nil && conn == stand {
			continue
		}
		seen[key.MemoryStreamConfig] = struct{}{}
		if conn != nil {
			conns = append(conns, conn)
		}
		if stand != nil {
			globalDialerMap[key] = stand
		} else {
			delete(globalDialerMap, key)
		}
	}
	for key, conn := range globalDialerMap {
		if _, ok := expired[key.MemoryStreamConfig]; !ok {
			continue
		}
		if _, ok := seen[key.MemoryStreamConfig]; !ok && conn == stand {
			delete(globalDialerMap, key)
		}
	}
	return conns
}

// An evicted XHTTP manager keeps its clients in held, so a connection still
// carrying a stream when it is first closed is closed again on a later tick.
func takeXHTTPClients(streams, seen map[*internet.MemoryStreamConfig]struct{}, held map[*internet.MemoryStreamConfig][]*splithttp.XmuxClient) {
	xhttpDialerAccess.Lock()
	defer xhttpDialerAccess.Unlock()
	owners := make(map[*internet.MemoryStreamConfig]*internet.MemoryStreamConfig, len(streams))
	for stream := range streams {
		owners[stream] = stream
		// splithttp fills DownloadSettings under this lock.
		if stream.DownloadSettings != nil {
			owners[stream.DownloadSettings] = stream
		}
	}
	for key, manager := range xhttpDialerMap {
		owner, ok := owners[key.MemoryStreamConfig]
		if !ok {
			continue
		}
		delete(xhttpDialerMap, key)
		seen[owner] = struct{}{}
		if manager != nil {
			held[owner] = append(held[owner], xmuxClientsOf(manager)...)
		}
	}
}

// Idle HTTP/2 connections and an HTTP/3 transport close here. A connection
// still waiting for a peer that accepted and never answered is inside
// net/http's dial, and an HTTP/1.1 upload connection sits in a sync.Pool
// that only the goroutine which put it there is sure to find: a closed
// instance reaches neither, and they close when the garbage collector
// reaches them.
func closeXHTTPClient(client *splithttp.XmuxClient) {
	conn := client.XmuxConn
	common.Close(conn)
	dialer, ok := conn.(*splithttp.DefaultDialerClient)
	if !ok {
		return
	}
	if httpClient := fieldOf[http.Client](dialer, "client"); httpClient != nil {
		httpClient.CloseIdleConnections()
	}
}

func xmuxClientsOf(manager *splithttp.XmuxManager) []*splithttp.XmuxClient {
	field := reflect.ValueOf(manager).Elem().FieldByName("xmuxClients")
	if !field.IsValid() || field.Kind() != reflect.Slice || field.Len() == 0 {
		return nil
	}
	if field.Type().Elem() != reflect.TypeFor[*splithttp.XmuxClient]() {
		return nil
	}
	clients := unsafe.Slice((**splithttp.XmuxClient)(field.UnsafePointer()), field.Len())
	out := make([]*splithttp.XmuxClient, 0, len(clients))
	for _, client := range clients {
		if client != nil && client.XmuxConn != nil {
			out = append(out, client)
		}
	}
	return out
}

// fieldOf reads a pointer field of one of xray's structs, by name and type.
// A renamed or retyped field gives nil, and the tests that dial a real
// client are what show it.
func fieldOf[T any](owner any, name string) *T {
	value := reflect.ValueOf(owner)
	if value.Kind() != reflect.Pointer || value.IsNil() || value.Elem().Kind() != reflect.Struct {
		return nil
	}
	field, ok := value.Elem().Type().FieldByName(name)
	if !ok || len(field.Index) != 1 || field.Type != reflect.TypeFor[*T]() {
		return nil
	}
	return *(**T)(unsafe.Add(value.UnsafePointer(), field.Offset))
}

func streamSettings(inst *xrayCore.Instance) []*internet.MemoryStreamConfig {
	manager, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || manager == nil {
		return nil
	}
	var settings []*internet.MemoryStreamConfig
	seenHandler := make(map[outbound.Handler]struct{})
	seenStream := make(map[*internet.MemoryStreamConfig]struct{})
	for _, handler := range manager.ListHandlers(context.Background()) {
		collectHandler(handler, seenHandler, seenStream, &settings)
	}
	return settings
}

func collectHandler(handler outbound.Handler, seenHandler map[outbound.Handler]struct{}, seenStream map[*internet.MemoryStreamConfig]struct{}, settings *[]*internet.MemoryStreamConfig) {
	if handler == nil {
		return
	}
	if _, ok := seenHandler[handler]; ok {
		return
	}
	seenHandler[handler] = struct{}{}
	if stream := fieldOf[internet.MemoryStreamConfig](handler, "streamSettings"); stream != nil && trackedProtocol(stream.ProtocolName) {
		if _, ok := seenStream[stream]; !ok {
			seenStream[stream] = struct{}{}
			*settings = append(*settings, stream)
		}
	}
	value := reflect.ValueOf(handler)
	if value.Kind() != reflect.Pointer || value.IsNil() {
		return
	}
	elem := value.Elem()
	if elem.Kind() != reflect.Struct {
		return
	}
	for i := 0; i < elem.NumField(); i++ {
		nested, ok := handlerField(elem.Field(i))
		if ok {
			collectHandler(nested, seenHandler, seenStream, settings)
		}
	}
}

func trackedProtocol(name string) bool {
	return name == "grpc" || name == "splithttp"
}

func handlerField(field reflect.Value) (outbound.Handler, bool) {
	if !field.IsValid() {
		return nil, false
	}
	handlerType := reflect.TypeFor[outbound.Handler]()
	switch field.Kind() {
	case reflect.Pointer:
		if field.IsNil() || !field.Type().Implements(handlerType) {
			return nil, false
		}
		handler, ok := reflect.NewAt(field.Type().Elem(), field.UnsafePointer()).Interface().(outbound.Handler)
		return handler, ok && handler != nil
	case reflect.Interface:
		if field.IsNil() || !field.CanInterface() || !field.Type().Implements(handlerType) {
			return nil, false
		}
		handler, ok := field.Interface().(outbound.Handler)
		return handler, ok && handler != nil
	default:
		return nil, false
	}
}
