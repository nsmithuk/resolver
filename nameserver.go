package resolver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/mr-torgue/resolver-lib/clients"
)

// dnsClientFactory defines a factory function for creating a DNS client.
type dnsClientFactory func(string) dnsClient

type dnsClient interface {
	ExchangeContext(context.Context, *dns.Msg, string) (*dns.Msg, time.Duration, error)
}

type nameserver struct {
	hostname string
	addr     string

	dnsClientFactory dnsClientFactory
	// store for reuse
	clientsLock sync.Mutex
	quicClient  *clients.DOQClient
	tlsClient   *clients.ClassicClient

	metricsLock         sync.Mutex
	numberOfRequests    uint32
	totalResponseTime   time.Duration
	averageResponseTime time.Duration
	numberOfTcpRequests uint32
	protocolRatio       float32

	// RFC 9539 state for the encrypted transports of this server.
	doq encState
	dot encState

	// The server may only be queried over DoQ, respectively DoT (WithDoQOnly / WithDoTOnly).
	doqOnly bool
	dotOnly bool

	config *Config // make sure that this config points to the same as resolver
}

// RFC 9539 recommended defaults (Section 4.3). The per-transport timeout is
// the configured client timeout (WithTimeouts).
const (
	// encPersistence is how long a successful encrypted transport is remembered.
	encPersistence = 72 * time.Hour
	// encDamping is how long an unsuccessful encrypted transport is remembered.
	encDamping = 24 * time.Hour
)

// encStatus is the status of the last completed encrypted connection (E-status).
type encStatus uint8

const (
	encUnknown encStatus = iota // null
	encSuccess
	encFail
	encTimeout
)

// encState is the RFC 9539 state for one encrypted transport to one server IP (Section 4.5).
// There are no long-lived sessions (every query opens a connection), so session is
// reduced to pending, and queries, last-activity and resumptions are not kept
// (TLS resumption is handled by the shared session cache).
type encState struct {
	mu           sync.Mutex
	pending      bool      // E-session: a connection attempt is in flight
	initiated    time.Time // E-initiated
	completed    time.Time // E-completed
	status       encStatus // E-status
	lastResponse time.Time // E-last-response
}

// usable reports whether queries should be sent only over this transport, and not
// over Do53 (Section 4.6.1).
func (s *encState) usable(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status == encSuccess && now.Sub(s.lastResponse) < encPersistence
}

// tryInitiate reports whether a new connection may be initiated (Section 4.6.3),
// and marks it as pending if so.
func (s *encState) tryInitiate(now time.Time, timeout time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending && now.Sub(s.initiated) > timeout {
		// The RFC does not set E-completed here; we do, so that damping applies.
		s.pending, s.status, s.completed = false, encTimeout, now
	}
	if s.pending {
		return false
	}
	if s.status == encSuccess ||
		(s.status == encFail || s.status == encTimeout) && now.Sub(s.completed) > encDamping ||
		s.status == encUnknown && s.initiated.IsZero() {
		s.pending, s.initiated = true, now
		return true
	}
	return false
}

// complete records the outcome of an exchange over the transport (Sections 4.6.4 to 4.6.6).
func (s *encState) complete(err error, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending, s.completed = false, now
	switch {
	case err == nil:
		s.status, s.lastResponse = encSuccess, now
	case isTimeout(err):
		s.status = encTimeout
	default:
		s.status = encFail
	}
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout()
}

func (n *nameserver) encTimeout(protocol string) time.Duration {
	if protocol == "doq" {
		return n.config.doqTimeout
	}
	return n.config.dotTimeout
}

func (n *nameserver) encState(protocol string) *encState {
	switch protocol {
	case "doq":
		return &n.doq
	case "dot":
		return &n.dot
	}
	return nil
}

// Todo: use same tlsconfig for doq and dot to reuse code.
func (n *nameserver) defaultDnsClientFactory(protocol string) dnsClient {
	n.clientsLock.Lock()
	defer n.clientsLock.Unlock()

	// RFC 9539 (opportunistic): accept any certificate and send no SNI (Sections 4.6.3.3 and 4.6.3.4).
	opportunistic := n.config.opportunistic
	serverName := dns.Fqdn(n.hostname)
	if opportunistic {
		serverName = ""
	}
	if protocol == "doq" {
		// set up client
		if n.quicClient == nil {
			tlsconf := &tls.Config{
				NextProtos:         []string{"doq"},
				ServerName:         serverName,
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: n.config.insecureSkipVerify || opportunistic,
				ClientSessionCache: n.config.tlsCache,
			}
			if n.config.pqcMode {
				tlsconf.CurvePreferences = []tls.CurveID{
					tls.X25519MLKEM768,
					tls.SecP256r1MLKEM768,
				}
			} else {
				tlsconf.CurvePreferences = []tls.CurveID{
					tls.X25519MLKEM768,
					tls.SecP256r1MLKEM768,
					tls.X25519,
					tls.CurveP256,
				}
			}
			n.quicClient = &clients.DOQClient{TLSConfig: tlsconf, Port: n.config.doqPort, Timeout: n.config.doqTimeout, TokenStore: n.config.quicTokenStore}
		}
		return n.quicClient
	} else if protocol == "dot" {
		if n.tlsClient == nil {
			tlsconf := &tls.Config{
				NextProtos:             []string{"dot"},
				ServerName:             serverName,
				MinVersion:             tls.VersionTLS13,
				InsecureSkipVerify:     n.config.insecureSkipVerify || opportunistic,
				ClientSessionCache:     n.config.tlsCache,
				SessionTicketsDisabled: false,
			}
			if n.config.pqcMode {
				tlsconf.CurvePreferences = []tls.CurveID{
					tls.X25519MLKEM768,
					tls.SecP256r1MLKEM768,
				}
			} else {
				tlsconf.CurvePreferences = []tls.CurveID{
					tls.X25519MLKEM768,
					tls.SecP256r1MLKEM768,
					tls.X25519,
					tls.CurveP256,
				}
			}
			n.tlsClient = &clients.ClassicClient{Port: n.config.dotPort, Client: &dns.Client{
				Net:       "tcp-tls",
				Timeout:   n.config.dotTimeout,
				TLSConfig: tlsconf,
			}}
		}
		return n.tlsClient
	}
	// defaults to UDP
	timeout := n.config.udpTimeout
	if protocol == "tcp" {
		timeout = n.config.tcpTimeout
	}
	return &clients.ClassicClient{Port: n.config.dnsPort, Client: &dns.Client{Net: protocol, Timeout: timeout}}
}

// newNameserver creates a new nameserver and sets the correct dnsClientFactory.
// Note: there are probably cleaner ways of doing this.
func newNameserver(hostname, addr string, config *Config) *nameserver {
	ns := nameserver{
		hostname: hostname,
		addr:     addr,
		config:   config,
	}
	ns.doqOnly, ns.dotOnly = config.encryptedOnly(hostname, addr)
	return &ns
}

func (nameserver *nameserver) exchange(ctx context.Context, m *dns.Msg) *Response {
	if m == nil {
		zoneName := "unknown"
		if z, ok := ctx.Value(ctxZoneName).(string); ok {
			zoneName = z
		}
		return newResponseError(fmt.Errorf("%w in zone [%s]", ErrNilMessageSentToExchange, zoneName))
	}

	// A server that must be queried over one encrypted transport is never queried over
	// anything else: no UDP/TCP, and no opportunistic fallback.
	if nameserver.doqOnly {
		return nameserver.exchangeSequential(ctx, m, []string{"doq"})
	}
	if nameserver.dotOnly {
		return nameserver.exchangeSequential(ctx, m, []string{"dot"})
	}

	if !nameserver.config.opportunistic {
		return nameserver.exchangeSequential(ctx, m, nameserver.config.protocols)
	}
	encrypted, plain := nameserver.config.encrypted, nameserver.config.plain

	// RFC 9539 Section 4.6.1: a recently successful encrypted transport is used on its own.
	now := time.Now()
	for _, protocol := range encrypted {
		if nameserver.encState(protocol).usable(now) {
			if r := nameserver.exchangeOnce(ctx, m, protocol); !r.HasError() {
				return r
			}
			break // it failed and is now damped: fall back to Do53 (Sections 4.6.5 and 4.6.6)
		}
	}

	// Otherwise, send the query over Do53 and every encrypted transport that may be initiated,
	// concurrently, and use the first good response (Section 4.6). The encrypted exchanges are
	// detached from ctx: they complete anyway, to record whether the server supports them.
	results := make(chan *Response, len(encrypted)+1)
	inFlight := 1
	go func() { results <- nameserver.exchangeSequential(ctx, m, plain) }()
	for _, protocol := range encrypted {
		if nameserver.encState(protocol).tryInitiate(now, nameserver.encTimeout(protocol)) {
			inFlight++
			go func(q *dns.Msg) { results <- nameserver.exchangeOnce(context.WithoutCancel(ctx), q, protocol) }(m.Copy())
		}
	}
	var r *Response
	for ; inFlight > 0; inFlight-- {
		select {
		case r = <-results:
			if !r.HasError() && !r.truncated() {
				return r
			}
		case <-ctx.Done():
			return newResponseError(ctx.Err())
		}
	}
	return r // all failed: the last error (or truncated response) is the best we've got
}

// exchangeSequential tries the protocols in order, until one returns a non-truncated answer.
func (nameserver *nameserver) exchangeSequential(ctx context.Context, m *dns.Msg, protocols []string) *Response {
	r := &Response{}
	for _, protocol := range protocols {
		r = nameserver.exchangeOnce(ctx, m, protocol)
		if !r.HasError() && !r.Msg.Truncated {
			return r
		}
	}
	// r here may have an error. It might be truncated. But it's the best we've got.
	return r
}

// exchangeOnce sends m over a single protocol and records the outcome.
func (nameserver *nameserver) exchangeOnce(ctx context.Context, m *dns.Msg, protocol string) *Response {
	factory := nameserver.defaultDnsClientFactory
	if nameserver.dnsClientFactory != nil {
		factory = nameserver.dnsClientFactory
	}

	r := &Response{}
	r.Msg, r.Duration, r.Err = factory(protocol).ExchangeContext(ctx, m, nameserver.addr)
	if r.Err == nil && r.Msg == nil {
		r.Err = ErrEmptyResponse
	}
	if s := nameserver.encState(protocol); s != nil {
		s.complete(r.Err, time.Now())
	}

	zoneName := "unknown"
	if z, ok := ctx.Value(ctxZoneName).(string); ok {
		zoneName = z
	}
	shortId := "unknown"
	iteration := uint32(0)
	if trace, _ := ctx.Value(CtxTrace).(*Trace); trace != nil {
		shortId = trace.ShortID()
		iteration = trace.Iteration()
	}
	Log.Debugf(
		"%s-%d: %s taken querying [%s] %s in zone [%s] on %s://%s (%s)",
		shortId,
		iteration,
		r.Duration,
		m.Question[0].Name,
		TypeToString(m.Question[0].Qtype),
		zoneName,
		protocol,
		nameserver.hostname,
		nameserver.addr,
	)

	go nameserver.updateMetrics(protocol, r.Duration)
	return r
}

func (nameserver *nameserver) updateMetrics(protocol string, duration time.Duration) {
	nameserver.metricsLock.Lock()

	nameserver.numberOfRequests++

	nameserver.totalResponseTime = nameserver.totalResponseTime + duration
	nameserver.averageResponseTime = nameserver.totalResponseTime / time.Duration(nameserver.numberOfRequests)

	if protocol == "tcp" {
		nameserver.numberOfTcpRequests++
	}

	nameserver.protocolRatio = float32(nameserver.numberOfTcpRequests) / float32(nameserver.numberOfRequests)

	nameserver.metricsLock.Unlock()
}
