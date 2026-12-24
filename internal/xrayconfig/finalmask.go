package xrayconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/url"
	"slices"
	"strings"

	xrayNet "github.com/xtls/xray-core/common/net"
	xrayConf "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/finalmask/fragment"
	"github.com/xtls/xray-core/transport/internet/finalmask/header/custom"
	"github.com/xtls/xray-core/transport/internet/finalmask/mkcp/aes128gcm"
	"github.com/xtls/xray-core/transport/internet/finalmask/noise"
	"github.com/xtls/xray-core/transport/internet/finalmask/proxyprotocol"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
	"github.com/xtls/xray-core/transport/internet/finalmask/sudoku"
	"google.golang.org/protobuf/proto"

	"github.com/glitch-vpn/libglitchcore/internal/linkverdict"
)

const (
	maxMasks     = 16
	maxMaskBytes = 64 << 10
	// The custom headers of a UDP packet share it with what they cover.
	maxUDPHeaderBytes = 2 << 10
	// The widest packet that still fits Xray's buffer with those headers.
	maxCoveredPacket = 6 << 10
	// A mask sleeps through its delays whatever happens to its socket.
	maxMaskDelayMs = 10_000
	// Xray adds a length to an offset in an int, which can be 32 bits.
	maxFragmentLength = 1 << 30
	// Each takes over a megabyte for as long as its server is dialed.
	maxSudokuTables = 8
	// Each sudoku or gecko sends several times what it is given.
	maxMultiplyingMasks = 2
	maxQUICWindow       = 64 << 20
	// The same for each gRPC stream.
	maxGRPCWindow = 8 << 20
	// What quic-go reads a packet into.
	quicPacketBuffer = 1452
)

type maskSettings interface{ Build() (proto.Message, error) }

func maskOf[T any, P interface {
	*T
	maskSettings
}]() maskSettings {
	return P(new(T))
}

// The masks a link may name. Each dials only with its stream's own socket
// options, so its sockets are the session's to route and to close.
var (
	tcpMasks = map[string]func() maskSettings{
		"fragment":       maskOf[xrayConf.FragmentMask],
		"header-custom":  maskOf[xrayConf.HeaderCustomTCP],
		"proxy-protocol": maskOf[xrayConf.ProxyProtocol],
		"sudoku":         maskOf[xrayConf.Sudoku],
	}
	udpMasks = map[string]func() maskSettings{
		"header-custom": maskOf[xrayConf.HeaderCustomUDP],
		"mkcp-legacy":   maskOf[xrayConf.MkcpLegacy],
		"noise":         maskOf[xrayConf.NoiseMask],
		"salamander":    maskOf[xrayConf.Salamander],
		"sudoku":        maskOf[xrayConf.Sudoku],
	}
)

// Neither names what the link holds: a mask's settings carry its password, and
// a decoder's error can quote them.
var (
	errMaskUnsupported = linkverdict.New(linkverdict.Unsupported, "the transport mask is not supported")
	errMaskInvalid     = linkverdict.New(linkverdict.Invalid, "invalid transport mask settings")
)

// linkFinalMask reads fm, or the older fragment and noises of a link without it.
func linkFinalMask(q url.Values) (*xrayConf.FinalMask, error) {
	if fm := strings.TrimSpace(q.Get("fm")); fm != "" {
		return readFinalMask([]byte(fm))
	}
	mask := &xrayConf.FinalMask{}
	// A server works without either, so one that cannot be read is left out.
	if raw := fragmentSettings(q.Get("fragment")); raw != nil {
		mask.Tcp = readableMask("fragment", raw, tcpMasks)
	}
	if raw := noiseSettings(q.Get("noises")); raw != nil {
		mask.Udp = readableMask("noise", raw, udpMasks)
	}
	if len(mask.Tcp)+len(mask.Udp) == 0 {
		return nil, nil
	}
	return mask, nil
}

// readFinalMask refuses a name Xray would skip: a server never answers a link
// that lost its mask. Unknown QUIC settings are left out, since a server does
// without them.
func readFinalMask(raw []byte) (mask *xrayConf.FinalMask, err error) {
	var named struct {
		TCP, UDP   []xrayConf.Mask
		QUICParams json.RawMessage
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if len(raw) > maxMaskBytes || dec.Decode(&named) != nil || json.Unmarshal(raw, &mask) != nil {
		return nil, errMaskInvalid
	}
	return mask, nil
}

// strictDownloadMasks reads the masks of an XHTTP extra's download as
// readFinalMask does. Xray's own type for the extra skips unknown names.
type strictDownloadMasks struct {
	DownloadSettings struct{ FinalMask strictFinalMask }
}

type strictFinalMask struct{}

func (*strictFinalMask) UnmarshalJSON(raw []byte) error {
	_, err := readFinalMask(raw)
	return err
}

func readableMask(kind string, settings json.RawMessage, table map[string]func() maskSettings) []xrayConf.Mask {
	mask := xrayConf.Mask{Type: kind, Settings: &settings}
	if built, err := buildMask(mask, table); err != nil || !withinLimits(built) {
		return nil
	}
	return []xrayConf.Mask{mask}
}

// fragmentSettings reads length,interval,packets[,maxSplit].
func fragmentSettings(value string) json.RawMessage {
	parts := strings.Split(value, ",")
	if len(parts) != 3 && len(parts) != 4 {
		return nil
	}
	settings := map[string]string{"length": parts[0], "delay": parts[1], "packets": parts[2]}
	if len(parts) == 4 {
		settings["maxSplit"] = parts[3]
	}
	raw, _ := json.Marshal(settings)
	return raw
}

// noiseSettings reads type,packet,delay[,applyTo] or type:packet,delay, several joined by '&'.
func noiseSettings(value string) json.RawMessage {
	var items []map[string]string
	for entry := range strings.SplitSeq(value, "&") {
		kind, rest, ok := strings.Cut(entry, ",")
		if name, packet, joined := strings.Cut(kind, ":"); joined {
			kind, rest = name, packet+","+rest
		}
		parts := strings.Split(rest, ",")
		if !ok || len(parts) < 2 {
			return nil
		}
		item := map[string]string{"delay": parts[1]}
		if kind == "rand" {
			item["rand"] = parts[0]
		} else {
			item["type"], item["packet"] = kind, parts[0]
		}
		items = append(items, item)
	}
	raw, _ := json.Marshal(map[string]any{"noise": items})
	return raw
}

// leaveOutUnused takes out what the stream does not run or its server never
// sees: the masks and QUIC settings of the other network, a filter, which only a
// listener needs and which reads geo files, a hop between the server's ports,
// the client's own congestion control where XHTTP lacks it, and process-wide
// debug output. A fragment or a noise goes when the masks are refused with it.
func leaveOutUnused(mask *xrayConf.FinalMask, quic bool) {
	if mask == nil {
		return
	}
	if quic {
		mask.Tcp = nil
	} else {
		mask.Udp, mask.QuicParams = nil, nil
	}
	mask.Tcp, mask.Udp = withoutMasks(mask.Tcp, "filter"), withoutMasks(mask.Udp, "filter", "udphop")
	if params := mask.QuicParams; params != nil {
		// An XHTTP server opens no streams.
		params.Debug, params.MaxIncomingStreams = false, 0
		switch strings.ToLower(params.Congestion) {
		case "reno", "bbr", "force-brutal":
		default:
			// XHTTP panics on brutal: Hysteria alone agrees on its rates.
			params.Congestion = ""
		}
		for _, window := range []*uint64{
			&params.InitStreamReceiveWindow, &params.MaxStreamReceiveWindow,
			&params.InitConnectionReceiveWindow, &params.MaxConnectionReceiveWindow,
		} {
			*window = min(*window, maxQUICWindow)
		}
	}
	if checkFinalMask(mask) != nil {
		mask.Tcp, mask.Udp = withoutMasks(mask.Tcp, "fragment"), withoutMasks(mask.Udp, "noise")
	}
}

// settleMasks keeps of a stream's masks what it runs, and refuses those it cannot
// run.
func settleMasks(stream *xrayConf.StreamConfig) error {
	pace, mask := stream.KCPSettings, stream.FinalMask
	leaveOutUnused(mask, pace != nil || stream.XHTTPSettings != nil && xhttpRunsQUIC(stream))
	if err := checkFinalMask(mask); err != nil {
		return err
	}
	if pace != nil {
		if mask != nil {
			mask.QuicParams = nil
		}
		boundKCPPace(pace, mask)
	}
	if stream.GRPCSettings != nil && stream.Security == "" && deadlocksPlainGRPC(mask) {
		return linkverdict.New(linkverdict.Unsupported, "a custom header is not supported over gRPC without TLS")
	}
	return nil
}

// maskOwnDatagrams gives a Shadowsocks stream the UDP masks its transport has no
// use for: the server takes datagrams beside the stream, through the same masks.
// A noise goes, since that server would read it as a client's first packet.
func maskOwnDatagrams(stream *xrayConf.StreamConfig, mask *xrayConf.FinalMask) error {
	if mask == nil || len(stream.FinalMask.Udp) != 0 {
		return nil
	}
	mask.Tcp = nil
	leaveOutUnused(mask, true)
	stream.FinalMask.Udp = withoutMasks(mask.Udp, "noise")
	return checkFinalMask(stream.FinalMask)
}

func withoutMasks(masks []xrayConf.Mask, kinds ...string) []xrayConf.Mask {
	return slices.DeleteFunc(slices.Clone(masks), func(m xrayConf.Mask) bool { return slices.Contains(kinds, strings.ToLower(m.Type)) })
}

// checkFinalMask refuses a mask that opens sockets of its own or runs a file,
// and settings under which one never connects or brings the process down. It
// builds no sudoku table: a verdict is asked for every link a person stores.
func checkFinalMask(mask *xrayConf.FinalMask) error {
	if mask == nil {
		return nil
	}
	if len(mask.Tcp)+len(mask.Udp) > maxMasks {
		return linkverdict.New(linkverdict.Unsupported, "too many transport masks")
	}
	var all []proto.Message
	var tcp []finalmask.TCPMask
	headers := 0
	for _, m := range mask.Tcp {
		built, err := buildMask(m, tcpMasks)
		if err != nil {
			return err
		}
		all = append(all, built)
		switch built := built.(type) {
		// It writes as it wraps, and a header around it then waits for an answer.
		case *proxyprotocol.Config, *sudoku.Config:
		default:
			// One custom header can wait for ever on another's reader.
			if _, header := built.(*custom.TCPConfig); header {
				if headers++; headers > 1 {
					return errMaskUnsupported
				}
			}
			tcp = append(tcp, built.(finalmask.TCPMask))
		}
	}
	var udp []finalmask.UDPMask
	// What the masks so far hand to the next one: their widest packet, and
	// whether they read a fixed header without looking whether it is there.
	widest, headed := 0, false
	// Whether QUIC reads straight from a custom header. WidestAnswer cannot tell
	// how long a datagram unpacks to in a sudoku or gecko inside it.
	bare := false
	for _, m := range mask.Udp {
		built, err := buildMask(m, udpMasks)
		if err != nil {
			return err
		}
		all = append(all, built)
		header := false
		switch built := built.(type) {
		case *sudoku.Config:
			if bare {
				return errMaskInvalid
			}
			widest, headed = maxMaskBytes, false
			continue
		case *noise.Config:
			for _, item := range built.Items {
				widest = max(widest, noiseSize(item))
			}
		case *salamander.GeckoConfig:
			if widest > maxCoveredPacket || bare {
				return errMaskInvalid
			}
		case *custom.UDPConfig:
			if widest > maxCoveredPacket {
				return errMaskInvalid
			}
			bare = bare || !fitsAnswers(all)
		default:
			_, sealed := built.(*aes128gcm.Config)
			if widest > maxCoveredPacket || headed && sealed {
				return errMaskInvalid
			}
			header = true
		}
		headed = header
		udp = append(udp, built.(finalmask.UDPMask))
	}
	if !withinLimits(all...) {
		return errMaskInvalid
	}
	return tryMasks(tcp, udp)
}

// fitsAnswers tells whether one of masks gives its reader no more than it asks
// for, as all but these do.
func fitsAnswers(masks []proto.Message) bool {
	return slices.ContainsFunc(masks, func(mask proto.Message) bool {
		switch mask.(type) {
		case *custom.UDPConfig, *noise.Config:
			return false
		}
		return true
	})
}

// WidestAnswer is the longest datagram a stream's sockets may hand to its masks,
// 0 for any. A custom header reports the whole of a longer one to QUIC, whose
// buffer it does not fit, and quic-go panics.
func WidestAnswer(stream *internet.StreamConfig) (int, error) {
	// The others read into Xray's own buffer, which has room for all a mask reads.
	if transport := stream.GetEffectiveProtocol(); transport != "splithttp" && transport != "hysteria" {
		return 0, nil
	}
	widest := 0
	var outer []proto.Message
	for _, typed := range stream.GetUdpmasks() {
		mask, err := typed.GetInstance()
		if err != nil {
			return 0, err
		}
		outer = append(outer, mask)
		if header, ok := mask.(*custom.UDPConfig); ok && !fitsAnswers(outer) {
			saved := map[string]int{}
			_, _ = headerSize(header.Client, saved)
			size, _ := headerSize(header.Server, saved)
			widest = max(widest, quicPacketBuffer) + size
		}
	}
	return widest, nil
}

// deadlocksPlainGRPC: a gRPC server without TLS writes first, and a custom
// header holds its writes until it has read the client's. A PROXY header listed
// before it makes the server read first.
func deadlocksPlainGRPC(mask *xrayConf.FinalMask) bool {
	if mask == nil {
		return false
	}
	for _, m := range mask.Tcp {
		switch strings.ToLower(m.Type) {
		case "proxy-protocol":
			return false
		case "header-custom":
			return true
		}
	}
	return false
}

func buildMask(mask xrayConf.Mask, table map[string]func() maskSettings) (built proto.Message, err error) {
	create, ok := table[strings.ToLower(mask.Type)]
	if !ok {
		return nil, errMaskUnsupported
	}
	settings := create()
	if mask.Settings != nil {
		dec := json.NewDecoder(bytes.NewReader(*mask.Settings))
		dec.DisallowUnknownFields()
		if dec.Decode(settings) != nil {
			return nil, errMaskInvalid
		}
	}
	if noise, ok := settings.(*xrayConf.NoiseMask); ok && noise.Script != "" {
		return nil, linkverdict.New(linkverdict.Unsafe, "a transport mask cannot run a script")
	}
	// Its reader waits for ever once the connection it wraps has closed.
	if header, ok := settings.(*xrayConf.HeaderCustomUDP); ok && header.Mode == "standalone" {
		return nil, errMaskUnsupported
	}
	built, err = settings.Build()
	if err != nil {
		return nil, errMaskInvalid
	}
	return built, nil
}

// withinLimits bounds what the masks of one connection cost together.
func withinLimits(masks ...proto.Message) bool {
	var delay int64
	size, udpHeader, tables, multiplying := 0, 0, 0, 0
	noises, repeats := 0, false
	for _, mask := range masks {
		switch mask := mask.(type) {
		case *fragment.Config:
			if slices.Min(mask.LengthsMin) < 0 || slices.Max(mask.LengthsMax) > maxFragmentLength {
				return false
			}
			// An empty fragment writes nothing, so a closed socket does not end it.
			empty := 0
			for _, length := range mask.LengthsMin {
				if length == 0 {
					empty++
				}
			}
			delay += max(slices.Max(mask.DelaysMax), 0) * int64(1+empty)
		case *noise.Config:
			noises++
			repeats = repeats || mask.ResetMax > 0
			for _, item := range mask.Items {
				if item.RandMin < 0 || item.RandMax > maxMaskBytes {
					return false
				}
				delay += max(item.DelayMax, 0)
				size += noiseSize(item)
			}
		case *sudoku.Config:
			n, ok := sudokuTables(mask)
			if !ok {
				return false
			}
			tables += n
			multiplying++
		case *salamander.GeckoConfig:
			multiplying++
		case *custom.TCPConfig:
			saved := map[string]int{}
			for i := range max(len(mask.Clients), len(mask.Servers)) {
				for _, side := range [][]*custom.TCPSequence{mask.Clients, mask.Servers} {
					if i >= len(side) {
						continue
					}
					for _, item := range side[i].Sequence {
						delay += max(item.DelayMax, 0)
					}
					n, ok := headerSize(side[i].Sequence, saved)
					if !ok {
						return false
					}
					size += n
				}
			}
		case *custom.UDPConfig:
			n, ok := udpHeaderSize(mask)
			if !ok {
				return false
			}
			udpHeader += n
		}
	}
	// A noise that repeats sends all of another for each of its own packets.
	return delay <= maxMaskDelayMs && size <= maxMaskBytes && udpHeader <= maxUDPHeaderBytes &&
		tables <= maxSudokuTables && multiplying <= maxMultiplyingMasks && (noises < 2 || !repeats)
}

// noiseSize stops just past maxMaskBytes: an int can be 32 bits.
func noiseSize(item *noise.Item) int {
	size := item.RandMax + int64(len(item.Packet))
	for _, segment := range item.Segments {
		size += int64(segment.MaxSize) + int64(len(segment.Bytes))
	}
	return int(min(size, maxMaskBytes+1))
}

// sudokuTables counts the tables Xray builds for a mask when it dials, false
// where it would refuse them.
func sudokuTables(mask *sudoku.Config) (tables int, ok bool) {
	switch strings.ToLower(strings.TrimSpace(mask.Ascii)) {
	case "ascii", "prefer_ascii":
		return 1, true
	case "", "entropy", "prefer_entropy":
	default:
		return 0, false
	}
	patterns := mask.CustomTables
	if len(patterns) == 0 {
		patterns = []string{mask.CustomTable}
	}
	distinct := map[string]bool{}
	for _, pattern := range patterns {
		pattern = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(pattern)), " ", "")
		letters := []byte(pattern)
		slices.Sort(letters)
		if pattern != "" && string(letters) != "ppvvvvxx" {
			return 0, false
		}
		distinct[pattern] = true
	}
	return len(distinct), true
}

func udpHeaderSize(mask *custom.UDPConfig) (int, bool) {
	saved := map[string]int{}
	client, ok := headerSize(mask.Client, saved)
	if !ok {
		return 0, false
	}
	server, ok := headerSize(mask.Server, saved)
	return max(client, server), ok
}

type headerItem interface {
	GetRand() int32
	GetPacket() []byte
	GetSave() string
	GetVar() string
	GetExpr() *custom.Expr
}

// headerSize bounds the bytes Xray builds for a header, whose items can each
// repeat the ones saved before them. It is false for one Xray cannot build.
func headerSize[T headerItem](items []T, saved map[string]int) (total int, ok bool) {
	for _, item := range items {
		size := 0
		switch {
		case item.GetRand() > 0:
			size = int(item.GetRand())
		case len(item.GetPacket()) > 0:
			size = len(item.GetPacket())
		case item.GetVar() != "":
			if size, ok = saved[item.GetVar()]; !ok {
				return 0, false
			}
		case item.GetExpr() != nil:
			if size, ok = exprSize(item.GetExpr(), saved); !ok {
				return 0, false
			}
		}
		if size > maxMaskBytes-total {
			return 0, false
		}
		total += size
		if item.GetSave() != "" {
			saved[item.GetSave()] = size
		}
	}
	return total, true
}

// Where slice, truncate and pad take a length. Xray's own arithmetic on a
// computed or a huge one panics.
var lengthArgs = map[string][]int{"slice": {1, 2}, "truncate": {1}, "pad": {1}}

func exprSize(expr *custom.Expr, saved map[string]int) (total int, ok bool) {
	lengths := lengthArgs[expr.GetOp()]
	for i, arg := range expr.GetArgs() {
		size := 8
		switch value := arg.GetValue().(type) {
		case *custom.ExprArg_Bytes:
			size = len(value.Bytes)
		case *custom.ExprArg_Var:
			if size, ok = saved[value.Var]; !ok {
				return 0, false
			}
		case *custom.ExprArg_Metadata:
			size = net.IPv6len
		case *custom.ExprArg_Expr:
			if size, ok = exprSize(value.Expr, saved); !ok {
				return 0, false
			}
		}
		if slices.Contains(lengths, i) {
			length, literal := arg.GetValue().(*custom.ExprArg_U64)
			if !literal || length.U64 > maxMaskBytes {
				return 0, false
			}
			size = int(length.U64)
		}
		if total += size; total > maxMaskBytes {
			return 0, false
		}
	}
	return total, true
}

// tryMasks wraps a connection to nowhere: what Xray refuses only when it dials,
// a short password or a malformed name, is known before a session.
func tryMasks(tcp []finalmask.TCPMask, udp []finalmask.UDPMask) (err error) {
	defer func() {
		if recover() != nil {
			err = errMaskInvalid
		}
	}()
	dialTCP := func(context.Context, xrayNet.Destination) (net.Conn, error) { return nowhereConn{}, nil }
	dialUDP := func(context.Context, xrayNet.Destination) (net.PacketConn, net.Addr, error) {
		return nowherePackets{}, &net.UDPAddr{IP: net.IPv4zero}, nil
	}
	masks := finalmask.NewFinalMask(tcp, udp, dialTCP, nil, dialUDP, nil)
	nowhere := xrayNet.TCPDestination(xrayNet.AnyIP, 1)
	for _, dial := range []func(context.Context, xrayNet.Destination) (net.Conn, error){masks.DialTCP, masks.DialUDP} {
		conn, err := dial(context.Background(), nowhere)
		if err != nil {
			return errMaskInvalid
		}
		_ = conn.Close()
	}
	return nil
}

// maskedGrowth is how much longer UDP masks make a packet at most. A noise sends
// packets of its own, and the tables of a sudoku are too dear to build for it.
func maskedGrowth(mask *xrayConf.FinalMask) (growth int) {
	if mask == nil {
		return 0
	}
	defer func() { _ = recover() }()
	var masks []finalmask.UDPMask
	for _, m := range withoutMasks(mask.Udp, "noise", "sudoku") {
		built, err := buildMask(m, udpMasks)
		if err != nil {
			return 0
		}
		masks = append(masks, built.(finalmask.UDPMask))
	}
	packet := make([]byte, minKCPMTU)
	dialUDP := func(context.Context, xrayNet.Destination) (net.PacketConn, net.Addr, error) {
		return growthMeter{widest: &growth, bare: len(packet)}, &net.UDPAddr{IP: net.IPv4zero}, nil
	}
	conn, err := finalmask.NewFinalMask(nil, masks, nil, nil, dialUDP, nil).DialUDP(context.Background(), xrayNet.UDPDestination(xrayNet.AnyIP, 1))
	if err != nil {
		return 0
	}
	_, _ = conn.Write(packet)
	_ = conn.Close()
	return growth
}

// growthMeter keeps how far the longest packet written to it is past bare.
type growthMeter struct {
	nowherePackets
	widest *int
	bare   int
}

func (growthMeter) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4zero} }

func (m growthMeter) WriteTo(p []byte, _ net.Addr) (int, error) {
	*m.widest = max(*m.widest, len(p)-m.bare)
	return len(p), nil
}

type nowhereConn struct{ net.Conn }

func (nowhereConn) Write(p []byte) (int, error) { return len(p), nil }
func (nowhereConn) Close() error                { return nil }
func (nowhereConn) LocalAddr() net.Addr         { return &net.TCPAddr{IP: net.IPv4zero} }
func (nowhereConn) RemoteAddr() net.Addr        { return &net.TCPAddr{IP: net.IPv4zero} }

type nowherePackets struct{ net.PacketConn }

func (nowherePackets) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
func (nowherePackets) Close() error                           { return nil }
