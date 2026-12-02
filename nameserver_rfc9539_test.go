package resolver

import (
	"context"
	"crypto/tls"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mr-torgue/resolver-lib/clients"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeTransport answers every protocol; per-protocol errors and blocking can be configured.
type fakeTransport struct {
	mu    sync.Mutex
	calls map[string]int
	errs  map[string]error
	block chan struct{} // if set, encrypted exchanges wait until it is closed
}

type fakeProtoClient struct {
	f        *fakeTransport
	protocol string
}

func (c fakeProtoClient) ExchangeContext(_ context.Context, m *dns.Msg, _ string) (*dns.Msg, time.Duration, error) {
	c.f.mu.Lock()
	c.f.calls[c.protocol]++
	err := c.f.errs[c.protocol]
	block := c.f.block
	c.f.mu.Unlock()
	if block != nil && isEncrypted(c.protocol) {
		<-block
	}
	if err != nil {
		return nil, 0, err
	}
	r := new(dns.Msg)
	r.SetReply(m)
	return r, time.Millisecond, nil
}

func (f *fakeTransport) count(protocol string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[protocol]
}

func newRFC9539Nameserver(clients ...string) (*nameserver, *fakeTransport) {
	f := &fakeTransport{calls: map[string]int{}, errs: map[string]error{}}
	ns := newNameserver("ns.example.", "192.0.2.1", ConfigBuilder(WithClients(clients...)))
	ns.dnsClientFactory = func(protocol string) dnsClient { return fakeProtoClient{f, protocol} }
	return ns, f
}

func testQuery() *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	return m
}

func TestEncState(t *testing.T) {
	now := time.Now()
	var s encState

	// Unknown: not usable, may be probed, but only once at a time.
	assert.False(t, s.usable(now))
	assert.True(t, s.startProbe(now))
	assert.False(t, s.startProbe(now), "only one probe may be pending")

	// Success: usable until the persistence period has passed.
	s.record(nil, now)
	assert.True(t, s.usable(now))
	assert.False(t, s.startProbe(now), "a usable transport needs no probe")
	assert.False(t, s.usable(now.Add(encPersistence)))
	assert.True(t, s.startProbe(now.Add(encPersistence)), "stale state is probed again")

	// Failure: not usable, damped for encDamping.
	s.record(errors.New("boom"), now)
	assert.False(t, s.usable(now))
	assert.False(t, s.startProbe(now.Add(encDamping-time.Second)))
	assert.True(t, s.startProbe(now.Add(encDamping)))
}

func TestExchange_RFC9539_ProbeThenUseEncrypted(t *testing.T) {
	ns, f := newRFC9539Nameserver("udp", "tcp", "doq")

	// Unknown server: the answer comes over UDP, DoQ is probed in the background.
	r := ns.exchange(context.Background(), testQuery())
	require.NoError(t, r.Err)
	assert.Equal(t, 1, f.count("udp"))
	require.Eventually(t, func() bool { return ns.doq.usable(time.Now()) }, time.Second, time.Millisecond)
	assert.Equal(t, 1, f.count("doq"))

	// DoQ works: the next query only uses DoQ.
	r = ns.exchange(context.Background(), testQuery())
	require.NoError(t, r.Err)
	assert.Equal(t, 2, f.count("doq"))
	assert.Equal(t, 1, f.count("udp"))
	assert.Zero(t, f.count("tcp"))
}

func TestExchange_RFC9539_ProbeFailureIsDamped(t *testing.T) {
	ns, f := newRFC9539Nameserver("udp", "dot")
	f.errs["dot"] = errors.New("connection refused")

	require.NoError(t, ns.exchange(context.Background(), testQuery()).Err)
	require.Eventually(t, func() bool {
		ns.dot.mu.Lock()
		defer ns.dot.mu.Unlock()
		return !ns.dot.pending && !ns.dot.failedAt.IsZero()
	}, time.Second, time.Millisecond)

	// Damped: further queries use UDP only, without probing DoT.
	for i := 0; i < 3; i++ {
		require.NoError(t, ns.exchange(context.Background(), testQuery()).Err)
	}
	assert.Equal(t, 1, f.count("dot"))
	assert.Equal(t, 4, f.count("udp"))
}

func TestExchange_RFC9539_EncryptedFailureFallsBack(t *testing.T) {
	ns, f := newRFC9539Nameserver("udp", "doq")
	ns.doq.record(nil, time.Now()) // DoQ known to work
	f.errs["doq"] = errors.New("stream reset")

	r := ns.exchange(context.Background(), testQuery())
	require.NoError(t, r.Err, "the query must still be answered over plain DNS")
	assert.Equal(t, 1, f.count("doq"))
	assert.Equal(t, 1, f.count("udp"))
	assert.False(t, ns.doq.usable(time.Now()))
	assert.False(t, ns.doq.startProbe(time.Now()), "a failed transport is damped, not probed again")
}

func TestExchange_RFC9539_SingleProbeAndDetachedContext(t *testing.T) {
	ns, f := newRFC9539Nameserver("udp", "doq")
	f.block = make(chan struct{})

	ctx, cancel := context.WithCancel(context.Background())
	q := testQuery()
	q.Id = 1234
	for i := 0; i < 3; i++ {
		require.NoError(t, ns.exchange(ctx, q).Err, "plain DNS must not wait for the probe")
	}
	cancel() // the probe must outlive the query context
	close(f.block)

	require.Eventually(t, func() bool { return ns.doq.usable(time.Now()) }, time.Second, time.Millisecond)
	assert.Equal(t, 1, f.count("doq"), "only one probe may be in flight")
	assert.Equal(t, 3, f.count("udp"))
	assert.Equal(t, uint16(1234), q.Id, "the query must not be modified by the probe")
}

func TestExchange_SingleTransportFamily(t *testing.T) {
	t.Run("encrypted only: no plain fallback", func(t *testing.T) {
		ns, f := newRFC9539Nameserver("doq", "dot")
		f.errs["doq"] = errors.New("no doq")
		f.errs["dot"] = errors.New("no dot")
		r := ns.exchange(context.Background(), testQuery())
		assert.Error(t, r.Err)
		assert.Equal(t, 1, f.count("doq"))
		assert.Equal(t, 1, f.count("dot"))
		assert.Zero(t, f.count("udp")+f.count("tcp"))
	})

	t.Run("plain only: udp then tcp", func(t *testing.T) {
		ns, f := newRFC9539Nameserver("tcp", "udp")
		f.errs["udp"] = errors.New("timeout")
		r := ns.exchange(context.Background(), testQuery())
		require.NoError(t, r.Err)
		assert.Equal(t, 1, f.count("udp"))
		assert.Equal(t, 1, f.count("tcp"))
		assert.Zero(t, f.count("doq")+f.count("dot"))
	})
}

func TestDefaultDnsClientFactory_RFC9539TLS(t *testing.T) {
	tlsConfigs := func(config *Config) (doq, dot *tls.Config) {
		ns := newNameserver("ns.example.", "192.0.2.1", config)
		return ns.defaultDnsClientFactory("doq").(*clients.DOQClient).TLSConfig,
			ns.defaultDnsClientFactory("dot").(*clients.ClassicClient).Client.TLSConfig
	}

	// Opportunistic: accept any certificate, no SNI (RFC 9539 Sections 4.6.3.3 and 4.6.3.4).
	doq, dot := tlsConfigs(ConfigBuilder(WithClients("doq", "dot", "udp")))
	for _, c := range []*tls.Config{doq, dot} {
		assert.True(t, c.InsecureSkipVerify)
		assert.Empty(t, c.ServerName)
	}
	assert.Equal(t, []string{"doq"}, doq.NextProtos)
	assert.Equal(t, []string{"dot"}, dot.NextProtos)

	// Encrypted only: strict, verify the server by name.
	doq, dot = tlsConfigs(ConfigBuilder(WithClients("doq", "dot")))
	for _, c := range []*tls.Config{doq, dot} {
		assert.False(t, c.InsecureSkipVerify)
		assert.Equal(t, "ns.example.", c.ServerName)
	}
}
