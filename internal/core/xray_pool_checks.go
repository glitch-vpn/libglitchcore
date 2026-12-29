//go:build !no_xray

package core

import (
	"context"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/common"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet/tagged"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/glitch-vpn/libglitchcore/internal/xrayconfig"
)

const (
	// xrayCheckTimeout is how long a server has to answer a check.
	xrayCheckTimeout = 5 * time.Second
	// xrayFirstAnswerWait is the longest a new connection waits for the first
	// answer after a start or a reset.
	xrayFirstAnswerWait = time.Second
)

// xrayPoolChecks asks the servers of every balancer whether they answer and
// tells the balancers. It stands in the place of xray's observatory, which
// cannot be woken before its minute is over and hands its answers out without
// its lock.
type xrayPoolChecks struct {
	config  *observatory.Config
	servers func(pool string) []string
	ask     func(ctx context.Context, server string) (time.Duration, error)
	ctx     context.Context
	cancel  context.CancelFunc
	again   chan struct{}
	loop    sync.WaitGroup

	mu        sync.Mutex
	round     int
	endRound  context.CancelFunc
	resetting bool // what a check says then is the reset's doing
	answers   map[string]xrayAnswer
	// answered is closed, and nil, once every pool has an answer of this round;
	// until waitEnd a new connection waits for that.
	answered chan struct{}
	waitEnd  time.Time
}

var _ extension.Observatory = (*xrayPoolChecks)(nil)

// xrayAnswer is a server's last one; took is 0 when it gave none.
type xrayAnswer struct {
	took  time.Duration
	round int
}

// xrayPoolChecksKey carries the checks in the instance's context to the
// constructor of their app.
type xrayPoolChecksKey struct{}

func init() {
	common.Must(common.RegisterConfig((*emptypb.Empty)(nil), func(ctx context.Context, _ interface{}) (interface{}, error) {
		c := ctx.Value(xrayPoolChecksKey{}).(*xrayPoolChecks)
		// As the core's own, so nothing of a check counts as the user's.
		c.ctx, c.cancel = context.WithCancel(session.ContextWithInbound(ctx, &session.Inbound{Tag: xrayconfig.ExitEchoTag}))
		return c, xrayCore.RequireFeatures(ctx, func(handlers outbound.Manager, dispatcher routing.Dispatcher) {
			c.servers = func(pool string) []string { return handlers.(outbound.HandlerSelector).Select([]string{pool}) }
			c.ask = func(ctx context.Context, server string) (time.Duration, error) {
				return probeHeaders(ctx, c.config.ProbeUrl, func(_ context.Context, network, address string) (net.Conn, error) {
					destination, err := xrayNet.ParseDestination(network + ":" + address)
					if err != nil {
						return nil, err
					}
					return tagged.Dialer(ctx, dispatcher, destination, server)
				})
			}
		})
	}))
}

func newXrayPoolChecks(config *observatory.Config) *xrayPoolChecks {
	return &xrayPoolChecks{config: config, again: make(chan struct{}, 1), endRound: func() {}, answers: map[string]xrayAnswer{}}
}

// checkPools swaps xray's observatory in cfg for the core's checks. They are
// nil for a config with no balancer.
func checkPools(cfg *xrayCore.Config) (*xrayPoolChecks, error) {
	for i, app := range cfg.App {
		if app.Type == serial.GetMessageType(&observatory.Config{}) {
			config, err := app.GetInstance()
			if err != nil {
				return nil, err
			}
			cfg.App[i] = serial.ToTypedMessage(&emptypb.Empty{})
			return newXrayPoolChecks(config.(*observatory.Config)), nil
		}
	}
	return nil, nil
}

func (*xrayPoolChecks) Type() interface{} { return extension.ObservatoryType() }

func (c *xrayPoolChecks) Start() error {
	c.mu.Lock()
	c.awaitAnswers()
	c.mu.Unlock()
	c.loop.Go(func() {
		for c.ctx.Err() == nil {
			c.askEveryServer()
			select {
			case <-c.again:
			case <-time.After(time.Duration(c.config.ProbeInterval)):
			case <-c.ctx.Done():
			}
		}
	})
	return nil
}

func (c *xrayPoolChecks) Close() error {
	c.cancel()
	c.loop.Wait()
	return nil
}

// awaitAnswers has new connections wait for the next round. The caller holds mu.
func (c *xrayPoolChecks) awaitAnswers() {
	if c.answered == nil {
		c.answered = make(chan struct{})
	}
	c.waitEnd = time.Now().Add(xrayFirstAnswerWait)
}

// askAgain begins a new round once reset has closed the servers' connections,
// and ends the one under way, also one that began meanwhile.
func (c *xrayPoolChecks) askAgain(reset func()) {
	c.mu.Lock()
	c.resetting = true
	c.awaitAnswers()
	c.mu.Unlock()
	reset()
	c.mu.Lock()
	c.resetting = false
	c.round++
	c.endRound()
	c.mu.Unlock()
	select {
	case c.again <- struct{}{}:
	default:
	}
}

func (c *xrayPoolChecks) askEveryServer() {
	round, end := context.WithTimeout(c.ctx, xrayCheckTimeout)
	defer end()
	var asked sync.WaitGroup
	defer asked.Wait()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.round++
	number := c.round
	c.endRound = end
	for _, pool := range c.config.SubjectSelector {
		for _, server := range c.servers(pool) {
			asked.Go(func() {
				took, err := c.ask(round, server)
				c.mu.Lock()
				defer c.mu.Unlock()
				if c.resetting || number != c.round || c.ctx.Err() != nil {
					return
				}
				if err != nil {
					took = 0
				} else {
					took = max(took, 1)
				}
				c.answers[server] = xrayAnswer{took, c.round}
				if c.answered != nil && !slices.ContainsFunc(c.config.SubjectSelector, c.unanswered) {
					close(c.answered)
					c.answered = nil
				}
			})
		}
	}
}

func (c *xrayPoolChecks) unanswered(pool string) bool { return c.lastAnswered(pool) < c.round }

// lastAnswered is the last round in which a server of the pool answered, 0 for
// none.
func (c *xrayPoolChecks) lastAnswered(pool string) (round int) {
	for _, server := range c.servers(pool) {
		if last := c.answers[server]; last.took > 0 {
			round = max(round, last.round)
		}
	}
	return round
}

// GetObservation is what a balancer picks by, at each connection. A pool goes
// by the last round that found a server, which is this one from its first answer
// on. A server left out is a good one to random and roundrobin, so only one
// nothing is known of is, and only while no other has answered.
func (c *xrayPoolChecks) GetObservation(context.Context) (proto.Message, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if answered, wait := c.answered, time.Until(c.waitEnd); answered != nil && wait > 0 {
		c.mu.Unlock()
		select {
		case <-answered:
		case <-time.After(wait):
		case <-c.ctx.Done():
		}
		c.mu.Lock()
	}
	result := &observatory.ObservationResult{}
	for _, pool := range c.config.SubjectSelector {
		round := c.lastAnswered(pool)
		for _, server := range c.servers(pool) {
			last, known := c.answers[server]
			if known || round > 0 {
				result.Status = append(result.Status, &observatory.OutboundStatus{OutboundTag: server, Alive: last.took > 0 && last.round == round, Delay: last.took.Milliseconds()})
			}
		}
	}
	return result, nil
}
