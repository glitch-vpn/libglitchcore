//go:build !no_xray

package xraydialer

import (
	"context"
	"io"
	"net"
	"net/http"
	"reflect"
	"sync"
	"time"
	"unsafe"

	xnet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"golang.org/x/net/http2"
	"google.golang.org/grpc"
)

type dialerConf struct {
	xnet.Destination
	*internet.MemoryStreamConfig
}

// Closing an instance does not close the gRPC or XHTTP clients it dialed.
// xray keeps each in a process-wide map, keyed by destination and the stream
// settings pointer, and a gRPC client whose server never answered redials
// for ever. The names are xray's. A rename still links and leaves the map
// in this file empty; TestLinkedMapSeesAGRPCDial is what fails.
//
//go:linkname globalDialerMap github.com/xtls/xray-core/transport/internet/grpc.globalDialerMap
var globalDialerMap map[dialerConf]*grpc.ClientConn

//go:linkname globalDialerAccess github.com/xtls/xray-core/transport/internet/grpc.globalDialerAccess
var globalDialerAccess sync.Mutex

//go:linkname xhttpDialerMap github.com/xtls/xray-core/transport/internet/splithttp.globalDialerMap
var xhttpDialerMap map[dialerConf]*splithttp.XmuxManager

//go:linkname xhttpDialerAccess github.com/xtls/xray-core/transport/internet/splithttp.globalDialerAccess
var xhttpDialerAccess sync.Mutex

// vless and vmess dial with retry.ExponentialBackoff(5, 200): five attempts,
// and a sleep after each, including the last. The sleeps are 0, 200, 400,
// 600 and 800 ms, which is delay * attempts * (attempts-1) / 2 = 2s, and
// the loop does not look at the context. Trojan and shadowsocks pass 100 ms
// and finish inside that. The extra second covers the attempt still inside
// Dial when the instance closes, and one tick of the janitor.
const retrySweep = 3 * time.Second

const retrySweepTick = 50 * time.Millisecond

// The pointer stays until it expires so a session started while a retry is
// still dialing cannot be given the same address.
var (
	retryWatchMu sync.Mutex
	retryWatch   map[*internet.MemoryStreamConfig]time.Time
	retryWatchOn bool
)

// Close closes the transport clients this instance created, then the instance.
// A client another instance dialed stays open. A dial already inside xray's
// retry loop can open another after this returns; one janitor for the
// process closes those until the loop has finished.
func Close(inst *xrayCore.Instance) error {
	return closeInstance(inst)
}

// CloseAfterRetries is Close. Probes and sessions share the janitor.
func CloseAfterRetries(inst *xrayCore.Instance) error {
	return closeInstance(inst)
}

func closeInstance(inst *xrayCore.Instance) error {
	if inst == nil {
		return nil
	}
	settings := streamSettings(inst)
	closeDialClients(settings, false)
	err := inst.Close()
	closeDialClients(settings, false)
	watchClosedStreams(settings)
	return err
}

func watchClosedStreams(settings []*internet.MemoryStreamConfig) {
	if len(settings) == 0 {
		return
	}
	until := time.Now().Add(retrySweep)
	retryWatchMu.Lock()
	if retryWatch == nil {
		retryWatch = make(map[*internet.MemoryStreamConfig]time.Time)
	}
	for _, stream := range settings {
		if stream == nil {
			continue
		}
		if have, ok := retryWatch[stream]; !ok || have.Before(until) {
			retryWatch[stream] = until
		}
	}
	start := !retryWatchOn && len(retryWatch) > 0
	if start {
		retryWatchOn = true
	}
	retryWatchMu.Unlock()
	if start {
		go runRetryWatch()
	}
}

func runRetryWatch() {
	ticker := time.NewTicker(retrySweepTick)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		retryWatchMu.Lock()
		live := make([]*internet.MemoryStreamConfig, 0, len(retryWatch))
		var expired []*internet.MemoryStreamConfig
		for stream, until := range retryWatch {
			if !now.Before(until) {
				delete(retryWatch, stream)
				expired = append(expired, stream)
				continue
			}
			live = append(live, stream)
		}
		if len(retryWatch) == 0 {
			retryWatchOn = false
		}
		retryWatchMu.Unlock()
		closeDialClients(live, false)
		closeDialClients(expired, true)
		if len(live) == 0 {
			return
		}
	}
}

func closeDialClients(settings []*internet.MemoryStreamConfig, drop bool) {
	closeGRPCClients(settings)
	closeXHTTPClients(settings, drop)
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
	if stream := streamSettingsOf(handler); stream != nil && trackedProtocol(stream.ProtocolName) {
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

func streamSettingsOf(handler outbound.Handler) *internet.MemoryStreamConfig {
	value := reflect.ValueOf(handler)
	if value.Kind() != reflect.Pointer || value.IsNil() {
		return nil
	}
	elem := value.Elem()
	if elem.Kind() != reflect.Struct {
		return nil
	}
	field := elem.FieldByName("streamSettings")
	if !field.IsValid() || field.Kind() != reflect.Pointer || field.IsNil() {
		return nil
	}
	if field.Type() != reflect.TypeFor[*internet.MemoryStreamConfig]() {
		return nil
	}
	return (*internet.MemoryStreamConfig)(field.UnsafePointer())
}

func closeGRPCClients(settings []*internet.MemoryStreamConfig) {
	want := streamSet(settings)
	if len(want) == 0 {
		return
	}
	globalDialerAccess.Lock()
	closing := make([]*grpc.ClientConn, 0, len(want))
	for key, conn := range globalDialerMap {
		if _, ok := want[key.MemoryStreamConfig]; !ok {
			continue
		}
		delete(globalDialerMap, key)
		if conn != nil {
			closing = append(closing, conn)
		}
	}
	globalDialerAccess.Unlock()
	for _, conn := range closing {
		_ = conn.Close()
	}
}

// drop removes the manager. A gRPC conn is removed on every pass; an XHTTP
// manager stays until the window ends, because a retry dials again on the
// client already in the map and the next pass has to find that dial.
func closeXHTTPClients(settings []*internet.MemoryStreamConfig, drop bool) {
	want := streamSet(settings)
	if len(want) == 0 {
		return
	}
	xhttpDialerAccess.Lock()
	// splithttp fills DownloadSettings under this lock, and only with its own protocol.
	extra := make([]*internet.MemoryStreamConfig, 0)
	for stream := range want {
		if stream.DownloadSettings != nil {
			extra = append(extra, stream.DownloadSettings)
		}
	}
	for _, stream := range extra {
		want[stream] = struct{}{}
	}
	var conns []splithttp.XmuxConn
	for key, mgr := range xhttpDialerMap {
		if _, ok := want[key.MemoryStreamConfig]; !ok || mgr == nil {
			continue
		}
		if drop {
			delete(xhttpDialerMap, key)
		}
		conns = append(conns, xmuxConns(mgr)...)
	}
	xhttpDialerAccess.Unlock()
	for _, conn := range conns {
		if dialer, ok := conn.(*splithttp.DefaultDialerClient); ok {
			closeDefaultDialer(dialer)
		}
		if closer, ok := conn.(io.Closer); ok {
			_ = closer.Close()
		}
	}
}

func streamSet(settings []*internet.MemoryStreamConfig) map[*internet.MemoryStreamConfig]struct{} {
	want := make(map[*internet.MemoryStreamConfig]struct{}, len(settings))
	for _, stream := range settings {
		if stream != nil {
			want[stream] = struct{}{}
		}
	}
	return want
}

func xmuxConns(mgr *splithttp.XmuxManager) []splithttp.XmuxConn {
	field := reflect.ValueOf(mgr).Elem().FieldByName("xmuxClients")
	if !field.IsValid() || field.Kind() != reflect.Slice || field.Len() == 0 {
		return nil
	}
	if field.Type().Elem() != reflect.TypeFor[*splithttp.XmuxClient]() {
		return nil
	}
	clients := unsafe.Slice((**splithttp.XmuxClient)(field.UnsafePointer()), field.Len())
	out := make([]splithttp.XmuxConn, 0, len(clients))
	for _, client := range clients {
		if client != nil && client.XmuxConn != nil {
			out = append(out, client.XmuxConn)
		}
	}
	return out
}

func closeDefaultDialer(dc *splithttp.DefaultDialerClient) {
	client := httpClientOf(dc)
	if client == nil {
		return
	}
	switch transport := client.Transport.(type) {
	case *http2.Transport:
		// Publishes lazyt1. Reading it before this races the once that fills it.
		transport.CloseIdleConnections()
		if lazy := lazyHTTPTransport(transport); lazy != nil {
			closeHTTPTransport(lazy)
		}
	case *http.Transport:
		closeHTTPTransport(transport)
	default:
		client.CloseIdleConnections()
	}
}

func httpClientOf(dc *splithttp.DefaultDialerClient) *http.Client {
	field := reflect.ValueOf(dc).Elem().FieldByName("client")
	if !field.IsValid() || field.Kind() != reflect.Pointer || field.IsNil() {
		return nil
	}
	if field.Type() != reflect.TypeFor[*http.Client]() {
		return nil
	}
	return (*http.Client)(field.UnsafePointer())
}

func lazyHTTPTransport(transport *http2.Transport) *http.Transport {
	field := reflect.ValueOf(transport).Elem().FieldByName("lazyt1")
	if !field.IsValid() || field.Kind() != reflect.Pointer || field.IsNil() {
		return nil
	}
	if field.Type() != reflect.TypeFor[*http.Transport]() {
		return nil
	}
	return (*http.Transport)(field.UnsafePointer())
}

// The dial is split off the request on purpose, so a canceled probe leaves
// the handshake blocked on a peer that never answers. CloseIdleConnections
// runs the once that publishes the HTTP/2 pool, and it does not cancel a
// dial that is still waiting. That dial is canceled after.
func closeHTTPTransport(transport *http.Transport) {
	transport.CloseIdleConnections()
	cancelDials(transport)
	closeHTTP2Sockets(transport)
	cancelInFlight(transport)
}

func cancelDials(transport *http.Transport) {
	typ := reflect.TypeOf(transport).Elem()
	muField, ok := typ.FieldByName("connsPerHostMu")
	if !ok || muField.Type != reflect.TypeFor[sync.Mutex]() {
		return
	}
	queueField, ok := typ.FieldByName("dialsInProgress")
	if !ok || queueField.Type.Kind() != reflect.Struct {
		return
	}
	base := unsafe.Pointer(transport)
	mu := (*sync.Mutex)(unsafe.Add(base, muField.Offset))
	mu.Lock()
	queue := reflect.ValueOf(transport).Elem().FieldByName("dialsInProgress")
	var cancel []context.CancelFunc
	collectQueued := func(slice reflect.Value, from int) {
		if slice.Kind() != reflect.Slice {
			return
		}
		for i := from; i < slice.Len(); i++ {
			want := slice.Index(i)
			if want.Kind() != reflect.Pointer || want.IsNil() {
				continue
			}
			field, ok := want.Type().Elem().FieldByName("cancelCtx")
			if !ok || field.Type != reflect.TypeFor[context.CancelFunc]() {
				continue
			}
			fn := *(*context.CancelFunc)(unsafe.Add(want.UnsafePointer(), field.Offset))
			if fn != nil {
				cancel = append(cancel, fn)
			}
		}
	}
	head := queue.FieldByName("head")
	from := 0
	if pos := queue.FieldByName("headPos"); pos.IsValid() && pos.Kind() == reflect.Int {
		from = int(pos.Int())
	}
	collectQueued(head, from)
	collectQueued(queue.FieldByName("tail"), 0)
	mu.Unlock()
	for _, fn := range cancel {
		fn()
	}
}

// An XHTTP request is detached from the dial's context, so closing the
// instance does not cancel it. The transport's own cancel does, and it
// closes the connection the request is on.
func cancelInFlight(transport *http.Transport) {
	typ := reflect.TypeOf(transport).Elem()
	muField, ok := typ.FieldByName("reqMu")
	if !ok || muField.Type != reflect.TypeFor[sync.Mutex]() {
		return
	}
	mapField, ok := typ.FieldByName("reqCanceler")
	if !ok || mapField.Type != reflect.TypeFor[map[*http.Request]context.CancelCauseFunc]() {
		return
	}
	base := unsafe.Pointer(transport)
	mu := (*sync.Mutex)(unsafe.Add(base, muField.Offset))
	mu.Lock()
	cancelers := *(*map[*http.Request]context.CancelCauseFunc)(unsafe.Add(base, mapField.Offset))
	fns := make([]context.CancelCauseFunc, 0, len(cancelers))
	for _, fn := range cancelers {
		if fn != nil {
			fns = append(fns, fn)
		}
	}
	mu.Unlock()
	for _, fn := range fns {
		fn(context.Canceled)
	}
}

// A peer that accepts and then says nothing leaves the TLS handshake blocked.
// Cancelling the request does not close that socket: the HTTP/2 pool only
// drops idle connections, and the concrete conn is not a *tls.Conn, so the
// pool's own force-close does not reach it either.
func closeHTTP2Sockets(transport *http.Transport) {
	h2 := reflect.ValueOf(transport).Elem().FieldByName("h2Transport")
	if !h2.IsValid() || h2.Kind() != reflect.Pointer || h2.IsNil() {
		return
	}
	pool := h2.Elem().FieldByName("connPool")
	if !pool.IsValid() || pool.Kind() != reflect.Struct {
		return
	}
	inner := pool.FieldByName("clientConnPool")
	if !inner.IsValid() || inner.Kind() != reflect.Pointer || inner.IsNil() {
		return
	}
	typ := inner.Type().Elem()
	muField, ok := typ.FieldByName("mu")
	if !ok || muField.Type != reflect.TypeFor[sync.Mutex]() {
		return
	}
	connsField, ok := typ.FieldByName("conns")
	if !ok || connsField.Type.Kind() != reflect.Map {
		return
	}
	base := inner.UnsafePointer()
	mu := (*sync.Mutex)(unsafe.Add(base, muField.Offset))
	mu.Lock()
	conns := inner.Elem().FieldByName("conns")
	var sockets []net.Conn
	iter := conns.MapRange()
	for iter.Next() {
		slice := iter.Value()
		if slice.Kind() != reflect.Slice {
			continue
		}
		for i := 0; i < slice.Len(); i++ {
			cc := slice.Index(i)
			if cc.Kind() != reflect.Pointer || cc.IsNil() {
				continue
			}
			if conn := netConnOf(cc.Elem().FieldByName("tconn")); conn != nil {
				sockets = append(sockets, conn)
			}
		}
	}
	mu.Unlock()
	for _, conn := range sockets {
		closeConn(conn)
	}
}

func netConnOf(field reflect.Value) net.Conn {
	if !field.IsValid() || field.Kind() != reflect.Interface || field.IsNil() {
		return nil
	}
	concrete := field.Elem()
	if !concrete.IsValid() || concrete.Kind() != reflect.Pointer || concrete.IsNil() {
		return nil
	}
	if !concrete.Type().Implements(reflect.TypeFor[net.Conn]()) {
		return nil
	}
	conn, _ := reflect.NewAt(concrete.Type().Elem(), concrete.UnsafePointer()).Interface().(net.Conn)
	return conn
}

func closeConn(conn net.Conn) {
	if conn == nil {
		return
	}
	if raw, ok := conn.(interface{ NetConn() net.Conn }); ok {
		if inner := raw.NetConn(); inner != nil {
			_ = inner.Close()
		}
	}
	_ = conn.Close()
}
