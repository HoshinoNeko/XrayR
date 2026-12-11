package mydispatcher

import (
	"context"
	"fmt"
	"testing"

	"github.com/HoshinoNeko/XrayR/common/limiter"
	"github.com/HoshinoNeko/XrayR/common/rule"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
)

func TestSpliceRequiresUserPath(t *testing.T) {
	user := &protocol.MemoryUser{Email: "test-user"}
	for _, tc := range []struct {
		name   string
		tag    string
		user   *protocol.MemoryUser
		stats  policy.Stats
		needed bool
	}{
		{name: "no_inbound"},
		{name: "no_user", tag: "managed"},
		{name: "empty_email", tag: "managed", user: &protocol.MemoryUser{}},
		{name: "managed_without_stats", tag: "managed", user: user, needed: true},
		{name: "managed_with_stats", tag: "managed", user: user, stats: policy.Stats{UserUplink: true, UserDownlink: true}, needed: true},
		{name: "static_without_stats", tag: "static", user: user},
		{name: "static_with_downlink_stats", tag: "static", user: user, stats: policy.Stats{UserDownlink: true}, needed: true},
		{name: "static_with_uplink_stats", tag: "static", user: user, stats: policy.Stats{UserUplink: true}, needed: true},
	} {
		for _, initial := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s/%d", tc.name, initial), func(t *testing.T) {
				var inbound *session.Inbound
				ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{}})
				if tc.tag != "" {
					inbound = &session.Inbound{Tag: tc.tag, User: tc.user, CanSpliceCopy: initial}
					ctx = session.ContextWithInbound(ctx, inbound)
				}
				want := initial
				if tc.needed {
					want = 3
				}
				called := false
				d := DefaultDispatcher{
					Limiter:     limiter.New(),
					RuleManager: rule.New(),
					policy:      spliceTestPolicy{stats: tc.stats},
					ohm: spliceTestOutboundManager{handler: spliceTestOutbound{dispatch: func(ctx context.Context) {
						called = true
						got := session.InboundFromContext(ctx)
						if (inbound == nil && got != nil) || (inbound != nil && (got == nil || got.CanSpliceCopy != want)) {
							t.Fatalf("outbound got inbound %+v, want splice state %d", got, want)
						}
					}}},
				}
				if err := d.Limiter.RegisterStaticInbound("static"); err != nil {
					t.Fatal(err)
				}
				if got := d.requiresUserPath(inbound); got != tc.needed {
					t.Fatalf("requiresUserPath = %t, want %t", got, tc.needed)
				}
				// Use a differently wrapped writer to ensure the policy, not its
				// concrete writer type, determines whether splice is allowed.
				link := &transport.Link{Writer: buf.Discard}
				d.routedDispatch(ctx, link, net.TCPDestination(net.LocalHostIP, 443))
				if !called {
					t.Fatal("outbound was not dispatched")
				}
			})
		}
	}
}

type spliceTestPolicy struct {
	policy.Manager
	stats policy.Stats
}

func (p spliceTestPolicy) ForLevel(uint32) policy.Session { return policy.Session{Stats: p.stats} }

type spliceTestOutboundManager struct {
	outbound.Manager
	handler outbound.Handler
}

func (m spliceTestOutboundManager) GetHandler(string) outbound.Handler { return m.handler }

type spliceTestOutbound struct {
	outbound.Handler
	dispatch func(context.Context)
}

func (h spliceTestOutbound) Dispatch(ctx context.Context, _ *transport.Link) { h.dispatch(ctx) }
