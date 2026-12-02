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
	mu      sync.Mutex
	calls   map[string]int
	errs    map[string]error
	block   map[string]chan struct{} // exchanges over a protocol wait until its channel is closed
	answers map[string]*dns.Msg      // last answer per protocol
}

type fakeProtoClient struct {
	f        *fakeTransport
	protocol string
}

func (c fakeProtoClient) ExchangeContext(_ context.Context, m *dns.Msg, _ string) (*dns.Msg, time.Duration, error) {
	c.f.mu.Lock()
	c.f.calls[c.protocol]++
	err := c.f.errs[c.protocol]
	block := c.f.block[c.protocol]
	c.f.mu.Unlock()
	if block != nil {
		<-block
	}
	if err != nil {
		return nil, 0, err
	}
	r := new(dns.Msg)
	r.SetReply(m)
	c.f.mu.Lock()
	c.f.answers[c.protocol] = r
	c.f.mu.Unlock()
	return r, time.Millisecond, nil
}

func (f *fakeTransport) count(protocol string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[protocol]
}

func (f *fakeTransport) answer(protocol string) *dns.Msg {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.answers[protocol]
}

func newRFC9539Nameserver(clients ...string) (*nameserver, *fakeTransport) {
	f := &fakeTransport{calls: map[string]int{}, errs: map[string]error{}, block: map[string]chan struct{}{}, answers: map[string]*dns.Msg{}}
	ns := newNameserver("ns.example.", "192.0.2.1", ConfigBuilder(WithClients(clients...)))
	ns.dnsClientFactory = func(protocol string) dnsClient { return fakeProtoClient{f, protocol} }
	return ns, f
}

func testQuery() *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	return m
}

func (s *encState) get() (bool, encStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pending, s.status
}

func TestEncState(t *testing.T) {
	now := time.Now()
	timeout := time.Second

	t.Run("unknown: one connection at a time", func(t *testing.T) {
		var s encState
		assert.False(t, s.usable(now))
		assert.True(t, s.tryInitiate(now, timeout))
		assert.Equal(t, now, s.initiated)
		assert.False(t, s.tryInitiate(now, timeout), "a pending connection blocks new ones")
	})

	t.Run("success: usable until persistence has passed", func(t *testing.T) {
		var s encState
		s.complete(nil, now)
		assert.Equal(t, encSuccess, s.status)
		assert.Equal(t, now, s.completed)
		assert.True(t, s.usable(now))
		assert.False(t, s.usable(now.Add(encPersistence)))
		assert.True(t, s.tryInitiate(now.Add(encPersistence), timeout), "a successful transport may always be initiated")
	})

	t.Run("fail and timeout are damped", func(t *testing.T) {
		for err, status := range map[error]encStatus{
			errors.New("tls alert"):  encFail,
			context.DeadlineExceeded: encTimeout,
		} {
			var s encState
			s.complete(err, now)
			assert.Equal(t, status, s.status)
			assert.False(t, s.usable(now))
			assert.False(t, s.tryInitiate(now.Add(encDamping), timeout))
			assert.True(t, s.tryInitiate(now.Add(encDamping+time.Second), timeout))
		}
	})

	t.Run("pending connection times out", func(t *testing.T) {
		var s encState
		require.True(t, s.tryInitiate(now, timeout))
		later := now.Add(timeout + time.Millisecond)
		assert.False(t, s.tryInitiate(later, timeout), "a timed out connection is damped")
		pending, status := s.get()
		assert.False(t, pending)
		assert.Equal(t, encTimeout, status)
	})
}

func TestExchange_RFC9539_UnknownSendsConcurrentlyThenUsesEncrypted(t *testing.T) {
	ns, f := newRFC9539Nameserver("udp", "tcp", "doq", "dot")

	// Unknown server: the query goes over Do53, DoQ and DoT at the same time.
	r := ns.exchange(context.Background(), testQuery())
	require.NoError(t, r.Err)
	require.Eventually(t, func() bool { return ns.doq.usable(time.Now()) && ns.dot.usable(time.Now()) }, time.Second, time.Millisecond)
	assert.Equal(t, 1, f.count("udp"))
	assert.Equal(t, 1, f.count("doq"))
	assert.Equal(t, 1, f.count("dot"))

	// DoQ works: the next query only uses DoQ, not Do53 (Section 4.6.1).
	r = ns.exchange(context.Background(), testQuery())
	require.NoError(t, r.Err)
	assert.Same(t, f.answer("doq"), r.Msg)
	assert.Equal(t, 2, f.count("doq"))
	assert.Equal(t, 1, f.count("dot"))
	assert.Equal(t, 1, f.count("udp"))
	assert.Zero(t, f.count("tcp"))
}

func TestExchange_RFC9539_FirstGoodResponseWins(t *testing.T) {
	t.Run("encrypted answers first", func(t *testing.T) {
		ns, f := newRFC9539Nameserver("udp", "doq")
		release := make(chan struct{})
		f.block["udp"] = release
		defer close(release)

		r := ns.exchange(context.Background(), testQuery())
		require.NoError(t, r.Err)
		assert.Same(t, f.answer("doq"), r.Msg)
	})

	t.Run("Do53 fails, encrypted succeeds", func(t *testing.T) {
		ns, f := newRFC9539Nameserver("udp", "tcp", "dot")
		f.errs["udp"] = errors.New("timeout")
		f.errs["tcp"] = errors.New("refused")

		r := ns.exchange(context.Background(), testQuery())
		require.NoError(t, r.Err)
		assert.Same(t, f.answer("dot"), r.Msg)
	})

	t.Run("all fail", func(t *testing.T) {
		ns, f := newRFC9539Nameserver("udp", "doq")
		f.errs["udp"] = errors.New("udp failed")
		f.errs["doq"] = errors.New("doq failed")

		r := ns.exchange(context.Background(), testQuery())
		assert.Error(t, r.Err)
		assert.Nil(t, r.Msg)
	})
}

func TestExchange_RFC9539_FailureIsDamped(t *testing.T) {
	ns, f := newRFC9539Nameserver("udp", "dot")
	f.errs["dot"] = errors.New("connection refused")

	require.NoError(t, ns.exchange(context.Background(), testQuery()).Err)
	require.Eventually(t, func() bool {
		pending, status := ns.dot.get()
		return !pending && status == encFail
	}, time.Second, time.Millisecond)

	// Damped: further queries use Do53 only.
	for i := 0; i < 3; i++ {
		require.NoError(t, ns.exchange(context.Background(), testQuery()).Err)
	}
	assert.Equal(t, 1, f.count("dot"))
	assert.Equal(t, 4, f.count("udp"))
}

func TestExchange_RFC9539_EncryptedFailureFallsBack(t *testing.T) {
	ns, f := newRFC9539Nameserver("udp", "doq")
	ns.doq.complete(nil, time.Now()) // DoQ known to work
	f.errs["doq"] = errors.New("stream reset")

	r := ns.exchange(context.Background(), testQuery())
	require.NoError(t, r.Err, "the query must still be answered over Do53")
	assert.Same(t, f.answer("udp"), r.Msg)
	assert.Equal(t, 1, f.count("doq"))
	assert.Equal(t, 1, f.count("udp"))
	_, status := ns.doq.get()
	assert.Equal(t, encFail, status)
}

func TestExchange_RFC9539_SinglePendingAndDetachedContext(t *testing.T) {
	ns, f := newRFC9539Nameserver("udp", "doq")
	release := make(chan struct{})
	f.block["doq"] = release

	ctx, cancel := context.WithCancel(context.Background())
	q := testQuery()
	q.Id = 1234
	for i := 0; i < 3; i++ {
		require.NoError(t, ns.exchange(ctx, q).Err, "Do53 must not wait for the encrypted transport")
	}
	cancel() // the encrypted exchange must outlive the query context
	close(release)

	require.Eventually(t, func() bool { return ns.doq.usable(time.Now()) }, time.Second, time.Millisecond)
	assert.Equal(t, 1, f.count("doq"), "only one connection may be pending")
	assert.Equal(t, 3, f.count("udp"))
	assert.Equal(t, uint16(1234), q.Id, "the query must not be modified")
}

func TestExchange_RFC9539_ContextCancelled(t *testing.T) {
	ns, f := newRFC9539Nameserver("udp", "doq")
	release := make(chan struct{})
	defer close(release)
	f.block["udp"] = release
	f.block["doq"] = release

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := ns.exchange(ctx, testQuery())
	assert.ErrorIs(t, r.Err, context.Canceled)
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
