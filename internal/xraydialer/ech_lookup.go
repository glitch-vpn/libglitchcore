//go:build !no_xray

package xraydialer

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/glitch-vpn/libglitchcore/internal/logfmt"
	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
	"github.com/miekg/dns"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
	xrayTLS "github.com/xtls/xray-core/transport/internet/tls"
	"google.golang.org/protobuf/proto"
)

// inProcessResolver is what Xray is told to ask for an ECH config list: over
// UDP it waits for five seconds at most and closes its end when it is done.
// The dial never leaves the process (answerECHLookup).
const inProcessResolver = "udp://0.0.0.0"

const (
	echLookupBudget = 5 * time.Second
	// How long flows wait for a new list when there is an old one, and how long
	// after a failure the next asking is.
	echRenewalWait = time.Second
	echRetryPause  = 30 * time.Second
	// The same with no list yet: every flow waits it out.
	echFirstRetryPause = time.Second
	// A server can change its key long before the record it published runs out.
	maxECHListLife = 10 * time.Minute
)

// ErrECHLookup refuses an instance held to its servers one of which has a DNS
// server asked for its ECH config list.
var ErrECHLookup = errors.New("a DNS server would be asked for an ECH config list")

func init() {
	transportDialers["splithttp"] = askBeforeXHTTP(transportDialers["splithttp"])
}

// markECHLookup has the core ask the DNS server a stream names for its ECH
// config list, through a socket dialed as the stream's own are. Xray's own
// lookup outlives the dial that wants it, holds XHTTP's global lock for half a
// minute and serves a record for hours past its life.
func (s *InstanceSockets) markECHLookup(stream *internet.StreamConfig, dial instanceSocketDial) error {
	for i, settings := range stream.SecuritySettings {
		msg, err := settings.GetInstance()
		if err != nil {
			return err
		}
		config, ok := msg.(*xrayTLS.Config)
		if !ok {
			continue
		}
		name, server := xrayconfig.SplitECHLookup(config.EchConfigList)
		if server == "" {
			continue
		}
		if dial.serversOnly {
			return ErrECHLookup
		}
		dial.echServer, dial.widestAnswer, dial.mkcp = server, 0, false
		config.EchConfigList = name + inProcessResolver
		config.EchSocketSettings = proto.CloneOf(stream.SocketSettings)
		config.EchSocketSettings.Interface = s.newMarker(dial)
		stream.SecuritySettings[i] = serial.ToTypedMessage(config)
	}
	return nil
}

// askBeforeXHTTP has the lists of a stream and of its download at hand before
// Xray builds a client for it: it does so under one lock for the whole process,
// where a lookup would hold up every other server's flows.
func askBeforeXHTTP(dial transportDialer) transportDialer {
	return func(ctx context.Context, dest xrayNet.Destination, stream *internet.MemoryStreamConfig) (stat.Connection, error) {
		if err := askForStream(ctx, xrayTLS.ConfigFromStreamSettings(stream)); err != nil {
			return nil, err
		}
		if settings, ok := stream.ProtocolSettings.(*splithttp.Config); ok && settings.DownloadSettings != nil {
			for _, security := range settings.DownloadSettings.SecuritySettings {
				msg, err := security.GetInstance()
				if err != nil {
					return nil, err
				}
				if config, ok := msg.(*xrayTLS.Config); ok {
					if err := askForStream(ctx, config); err != nil {
						return nil, err
					}
				}
			}
		}
		return dial(ctx, dest, stream)
	}
}

func askForStream(ctx context.Context, config *xrayTLS.Config) error {
	entry, ok := instanceSocketDials.Load(config.GetEchSocketSettings().GetInterface())
	if !ok {
		return nil
	}
	marked := entry.(instanceSocketDial)
	if marked.echServer == "" {
		return nil
	}
	name, _ := xrayconfig.SplitECHLookup(config.EchConfigList)
	if name = strings.TrimSuffix(name, "+"); name == "" {
		name = config.ServerName
	}
	question := newECHQuestion(marked.echServer, name)
	_, err := marked.usableECHList(ctx, question, config.EchSocketSettings)
	return err
}

type echRun struct{}

// ShareECHKeys has the probes that join the run under its context ask for a key
// once between them, until it ends. A long list of servers often hides behind
// one name, and a DNS server refuses as many askings at a time.
func ShareECHKeys(ctx context.Context) (run context.Context, end func()) {
	s := newInstanceSockets()
	return context.WithValue(ctx, echRun{}, s), s.Close
}

// JoinRun comes before the probe starts.
func JoinRun(ctx context.Context, probe *xrayCore.Instance) {
	if sockets, ok := probeSockets.Load(probe); ok {
		sockets.(*InstanceSockets).run, _ = ctx.Value(echRun{}).(*InstanceSockets)
	}
}

// echKeeper is whose lists the instance uses. The asking goes over the keeper's
// sockets too: the ping that began it may end before the others have the key.
func (s *InstanceSockets) echKeeper() *InstanceSockets {
	if s.run != nil {
		return s.run
	}
	return s
}

func (dial instanceSocketDial) usableECHList(ctx context.Context, question echQuestion, opts *internet.SocketConfig) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(dial.sockets.currentDials(), cancel)()
	dial.sockets = dial.sockets.echKeeper()
	return dial.sockets.usableECHList(ctx, question, dial.askECHServer(question, opts))
}

type echAsk func(context.Context) (list []byte, life time.Duration, err error)

// askECHServer asks the marked server over a socket dialed as its stream's are.
func (dial instanceSocketDial) askECHServer(question echQuestion, opts *internet.SocketConfig) echAsk {
	dial.echServer = ""
	return func(ctx context.Context) ([]byte, time.Duration, error) {
		return xrayconfig.AskECHConfigList(ctx, func(ctx context.Context, network, addr string) (net.Conn, error) {
			dst, err := xrayNet.ParseDestination(network + ":" + addr)
			if err != nil {
				return nil, err
			}
			return (&managedSystemDialer{}).dialMarked(ctx, nil, dst, opts, dial)
		}, question.server, question.name)
	}
}

// answerECHLookup is Xray's end of a connection to a resolver that answers its
// one query with the config list the marked server gives. The lookup ends when
// Xray closes that end, and with the session's dials unless the answer is at
// hand: a client Xray keeps would keep the junk a cut answer leaves it.
func (d *managedSystemDialer) answerECHLookup(marked instanceSocketDial, opts *internet.SocketConfig) net.Conn {
	forgetXrayECHRecord(opts)
	s := marked.sockets
	dials := s.currentDials()
	if marked.keepsClient {
		dials = context.Background()
	}
	client, resolver := net.Pipe()
	go func() {
		defer resolver.Close()
		ctx, cancel := context.WithTimeout(dials, echLookupBudget)
		defer cancel()
		defer context.AfterFunc(ctx, func() { _ = resolver.Close() })()
		wire := make([]byte, dns.MinMsgSize)
		n, err := resolver.Read(wire)
		query := new(dns.Msg)
		if err != nil || query.Unpack(wire[:n]) != nil || len(query.Question) != 1 {
			return
		}
		go func() {
			_, _ = io.Copy(io.Discard, resolver)
			cancel()
		}()
		name := query.Question[0].Name
		question := newECHQuestion(marked.echServer, name)
		var list []byte
		if marked.keepsClient {
			// Under the transport's lock: the dial has asked already (askForStream).
			list = s.echKeeper().lastECHList(question)
		} else {
			list, _ = marked.usableECHList(ctx, question, opts)
		}
		if marked.hysteria != nil {
			marked.hysteria.given(question, list)
		}
		if list == nil {
			return
		}
		reply := new(dns.Msg).SetReply(query)
		reply.Compress = true
		reply.Answer = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
			Hdr:      dns.RR_Header{Name: name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET},
			Priority: 1, Target: ".", Value: []dns.SVCBKeyValue{&dns.SVCBECHConfig{ECH: list}},
		}}}
		if wire, err = reply.Pack(); err == nil {
			_, _ = resolver.Write(wire)
		}
	}()
	return client
}

// forgetXrayECHRecord drops the entry Xray fills with the answer to this dial.
// It would serve the list for four hours past its life, and keep one for every
// stream ever dialed.
func forgetXrayECHRecord(opts *internet.SocketConfig) {
	ofStream := strings.TrimPrefix(xrayTLS.ECHCacheKey("", "", opts), "|")
	xrayTLS.GlobalECHConfigCache.Range(func(key string, _ *xrayTLS.ECHConfigCache) bool {
		if strings.HasSuffix(key, ofStream) {
			xrayTLS.GlobalECHConfigCache.Delete(key)
		}
		return true
	})
}

type echQuestion struct{ server, name string }

func newECHQuestion(server, name string) echQuestion {
	return echQuestion{server, strings.ToLower(dns.Fqdn(name))}
}

// echList is what one instance, or one run of pings, knows of a question, under
// its sockets' lock. No other's is used: it may come from another network or
// another route.
type echList struct {
	list   []byte
	until  time.Time
	asking *echAsking // under way
	err    error      // of the last asking, since the list came
	retry  time.Time  // while it fails
	warned bool
}

// echAsking is one asking on one network: a reset ends it, and whatever it
// brings after that is not kept.
type echAsking struct {
	dials context.Context
	began time.Time
	done  chan struct{}
	list  []byte
	err   error
}

// usableECHList is the list that holds, or a new one, for which all flows wait
// together. When the asking fails the last one serves: the server may well take
// it still, and a running session does not hang on its resolver. Flows then wait
// no more until a list comes or the connections are reset. With no list at all
// they wait for the next asking: a protocol that dials five times within the
// pause would give up inside it.
func (s *InstanceSockets) usableECHList(ctx context.Context, question echQuestion, ask echAsk) ([]byte, error) {
	return s.echListAfter(ctx, question, ask, false)
}

// echListAfter is for a flow that has waited out a pause already, or not: one
// that has takes a failure since then as its own.
func (s *InstanceSockets) echListAfter(ctx context.Context, question echQuestion, ask echAsk, waited bool) ([]byte, error) {
	s.mu.Lock()
	if s.dials.Err() != nil {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	kept := s.echLists[question]
	if kept == nil {
		kept = &echList{}
		s.echLists[question] = kept
	}
	last, now := kept.list, time.Now()
	if last != nil && (now.Before(kept.until) || now.Before(kept.retry)) {
		s.mu.Unlock()
		return last, nil
	}
	if last == nil && now.Before(kept.retry) {
		failure, pause, dials := kept.err, time.After(kept.retry.Sub(now)), s.dials
		s.mu.Unlock()
		if waited {
			return nil, failure
		}
		select {
		case <-pause:
			return s.echListAfter(ctx, question, ask, true)
		case <-dials.Done():
			return nil, net.ErrClosed
		case <-ctx.Done():
			return nil, failure
		}
	}
	if kept.asking == nil {
		kept.asking = &echAsking{dials: s.dials, began: now, done: make(chan struct{})}
		go s.askECHList(kept, kept.asking, question, ask)
	}
	asking, failing := kept.asking, kept.err != nil
	s.mu.Unlock()
	if last != nil && failing {
		return last, nil
	}
	var enough <-chan time.Time
	if last != nil {
		enough = time.After(time.Until(asking.began.Add(echRenewalWait)))
	}
	select {
	case <-asking.done:
		if asking.err == nil {
			return asking.list, nil
		}
	case <-enough:
	case <-asking.dials.Done():
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if asking.dials.Err() != nil {
		return nil, net.ErrClosed
	}
	if last == nil {
		return nil, asking.err
	}
	return last, nil
}

func (s *InstanceSockets) askECHList(kept *echList, asking *echAsking, question echQuestion, ask echAsk) {
	defer close(asking.done)
	ctx, cancel := context.WithTimeout(asking.dials, echLookupBudget)
	defer cancel()
	list, life, err := ask(ctx)
	if !s.keepECHAnswer(kept, asking, list, life, err) {
		return
	}
	// The path of a resolver's address can be its user's own.
	host := ""
	if server, err := url.Parse(question.server); err == nil {
		host = server.Host
	}
	logfmt.Warnf("[Xray][DNS] %s gave no ECH key: %v", host, logfmt.WithoutURL(err))
}

// keepECHAnswer tells whether it is a failure to warn of: once, until a list
// comes.
func (s *InstanceSockets) keepECHAnswer(kept *echList, asking *echAsking, list []byte, life time.Duration, err error) (warn bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if asking.dials.Err() != nil {
		asking.err = net.ErrClosed
		return false
	}
	asking.list, asking.err = list, err
	// The wall clock: the monotonic one stands still while a machine sleeps.
	now := time.Now().Round(0)
	if err == nil {
		*kept = echList{list: list, until: now.Add(min(life, maxECHListLife))}
		return false
	}
	warn = !kept.warned
	pause := echRetryPause
	if kept.list == nil {
		pause = echFirstRetryPause
	}
	*kept = echList{list: kept.list, err: err, retry: now.Add(pause), warned: true}
	return warn
}

// lastECHList is the newest list, past its life too.
func (s *InstanceSockets) lastECHList(question echQuestion) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if kept := s.echLists[question]; kept != nil {
		return kept.list
	}
	return nil
}

// askECHAnew has the next flow ask on the new network, under the sockets' lock.
// The last lists stay for when that fails.
func (s *InstanceSockets) askECHAnew() {
	for _, kept := range s.echLists {
		*kept = echList{list: kept.list, warned: kept.warned}
	}
}
