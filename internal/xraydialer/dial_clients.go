//go:build !no_xray

package xraydialer

import (
	"context"
	"errors"
	"net"
	"reflect"
	"sync"
	"time"
	"unsafe"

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

// Closing an instance does not remove the gRPC or XHTTP clients it dialed
// from xray's maps. xray keeps each in a process-wide map, keyed by
// destination and the stream settings pointer, and a gRPC client whose
// server never answered redials for ever. The sockets are closed by
// InstanceSockets; the sweep ends the clients that wrap them and empties the
// maps. The names are xray's. A rename still links and leaves the map in
// this file empty; TestLinkedMapsSeeDials is what fails, and
// TestLinkedMutexesGuardXraysMaps for a mutex.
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

// Close closes the instance, every socket it dialed and, through the sweep,
// the clients it left in xray's maps. The sockets close first, outside any of
// xray's locks, so a dial a transport's retry loop makes afterwards is refused
// and a handshake a silent peer holds ends. A client another instance dialed
// is not touched: each is keyed by its own instance's stream settings. The
// sudoku tables no open instance uses go too.
func Close(inst *xrayCore.Instance) error {
	if inst == nil {
		return nil
	}
	if sockets, ok := probeSockets.LoadAndDelete(inst); ok {
		sockets.(*InstanceSockets).Close()
	}
	streams := streamSettings(inst)
	err := inst.Close()
	dropUnusedSudokuTables()
	sweep.watch(streams)
	return err
}

// PinnedClients counts the entries xray's gRPC and XHTTP client maps hold,
// stand-ins included, for tests of a whole run.
func PinnedClients() int {
	globalDialerAccess.Lock()
	grpcEntries := len(globalDialerMap)
	globalDialerAccess.Unlock()
	xhttpDialerAccess.Lock()
	defer xhttpDialerAccess.Unlock()
	return grpcEntries + len(xhttpDialerMap)
}

type clientSweep struct {
	mu       sync.Mutex
	lastSeen map[*internet.MemoryStreamConfig]time.Time
	running  bool
	standIn  closedClient

	// late holds the retired tags a dial was refused under, until the scan
	// that takes their clients has run.
	late     map[string]struct{}
	scanning bool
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
	for range ticker.C {
		if !s.sweepOnce() {
			return
		}
	}
}

// sweepOnce takes each of xray's locks once, then closes what it found
// outside them, one client after another.
func (s *clientSweep) sweepOnce() bool {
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
	takeXHTTPClients(streams, seen)

	now = time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for stream := range seen {
		s.lastSeen[stream] = now
	}
	for stream := range expired {
		// A watch since the snapshot keeps the pointer.
		if _, ok := seen[stream]; !ok && now.Sub(s.lastSeen[stream]) >= quietPeriod {
			delete(s.lastSeen, stream)
		}
	}
	s.running = len(s.lastSeen) > 0
	if !s.running {
		s.standIn.release()
	}
	return s.running
}

// lateScanDelay batches the refusals of a retry loop into one scan of xray's
// maps.
const lateScanDelay = 100 * time.Millisecond

// refused is called when a dial under a retired tag is refused. A client that
// reaches xray's map after the sweep stopped watching its instance, because
// its dial was delayed past the quiet period, dials once and is refused here;
// the scan this starts puts its pointer back under the sweep, which closes the
// client and empties the map entry as it does for any other.
func (s *clientSweep) refused(tag string) {
	s.mu.Lock()
	if s.late == nil {
		s.late = make(map[string]struct{})
	}
	s.late[tag] = struct{}{}
	start := !s.scanning
	s.scanning = true
	s.mu.Unlock()
	if start {
		go s.scanLate()
	}
}

func (s *clientSweep) scanLate() {
	for {
		time.Sleep(lateScanDelay)
		s.mu.Lock()
		tags := s.late
		s.late = nil
		if len(tags) == 0 {
			s.scanning = false
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		s.watch(streamsDialingUnder(tags))
	}
}

// streamsDialingUnder reads the keys of xray's maps, one lock at a time.
func streamsDialingUnder(tags map[string]struct{}) []*internet.MemoryStreamConfig {
	found := make(map[*internet.MemoryStreamConfig]struct{})
	globalDialerAccess.Lock()
	for key := range globalDialerMap {
		if dialsUnder(key.MemoryStreamConfig, tags) {
			found[key.MemoryStreamConfig] = struct{}{}
		}
	}
	globalDialerAccess.Unlock()
	xhttpDialerAccess.Lock()
	for key := range xhttpDialerMap {
		if dialsUnder(key.MemoryStreamConfig, tags) {
			found[key.MemoryStreamConfig] = struct{}{}
		}
	}
	xhttpDialerAccess.Unlock()
	streams := make([]*internet.MemoryStreamConfig, 0, len(found))
	for stream := range found {
		streams = append(streams, stream)
	}
	return streams
}

func dialsUnder(stream *internet.MemoryStreamConfig, tags map[string]struct{}) bool {
	if stream == nil {
		return false
	}
	if _, ok := tags[stream.SocketSettings.GetInterface()]; ok {
		return true
	}
	return dialsUnder(stream.DownloadSettings, tags)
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

func (c *closedClient) current() *grpc.ClientConn {
	c.mu.Lock()
	defer c.mu.Unlock()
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

// hasGRPCClients reports whether xray's map holds a client for one of the
// pointers in streams, so a sweep of XHTTP clients alone builds no stand-in.
func hasGRPCClients(streams map[*internet.MemoryStreamConfig]struct{}) bool {
	globalDialerAccess.Lock()
	defer globalDialerAccess.Unlock()
	for key := range globalDialerMap {
		if _, ok := streams[key.MemoryStreamConfig]; ok {
			return true
		}
	}
	return false
}

// takeGRPCClients swaps the stand-in in for the clients of the pointers in
// streams, and returns what it replaced. Once a pointer has expired without
// a client, its stand-in entries leave the map.
func (s *clientSweep) takeGRPCClients(streams, expired, seen map[*internet.MemoryStreamConfig]struct{}) []*grpc.ClientConn {
	stand := s.standIn.current()
	if stand == nil && hasGRPCClients(streams) {
		stand = s.standIn.get()
	}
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

// takeXHTTPClients drops the managers of the pointers in streams from xray's
// map. Their connections are the instance's sockets, which Close has closed.
func takeXHTTPClients(streams, seen map[*internet.MemoryStreamConfig]struct{}) {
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
	for key := range xhttpDialerMap {
		owner, ok := owners[key.MemoryStreamConfig]
		if !ok {
			continue
		}
		delete(xhttpDialerMap, key)
		seen[owner] = struct{}{}
	}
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
