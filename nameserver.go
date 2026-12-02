package resolver

import (
	"context"
	"crypto/tls"
	"fmt"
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

	config *Config // make sure that this config points to the same as resolver
}

// RFC 9539 recommended defaults.
const (
	// encDamping is how long we wait before retrying an encrypted transport that failed.
	encDamping = 24 * time.Hour
	// encPersistence is how long a successful encrypted transport is remembered.
	encPersistence = 72 * time.Hour
)

// encState is the RFC 9539 per-server state for one encrypted transport.
type encState struct {
	mu           sync.Mutex
	pending      bool      // a probe is in flight
	failedAt     time.Time // last failure (zero if the last attempt succeeded)
	lastResponse time.Time // last successful response
}

// usable reports whether the transport is known to work and can be used directly.
func (s *encState) usable(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.usableLocked(now)
}

func (s *encState) usableLocked(now time.Time) bool {
	return s.failedAt.IsZero() && !s.lastResponse.IsZero() && now.Sub(s.lastResponse) < encPersistence
}

// startProbe reports whether a probe may be started, and marks it as pending if so.
// No probe is started if one is in flight, the transport is usable, or it failed
// less than encDamping ago.
func (s *encState) startProbe(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending || s.usableLocked(now) || (!s.failedAt.IsZero() && now.Sub(s.failedAt) < encDamping) {
		return false
	}
	s.pending = true
	return true
}

// record stores the outcome of an exchange over the transport.
func (s *encState) record(err error, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = false
	if err != nil {
		s.failedAt = now
		return
	}
	s.failedAt = time.Time{}
	s.lastResponse = now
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
	opportunistic := n.config.opportunistic()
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
			n.quicClient = &clients.DOQClient{TLSConfig: tlsconf, Port: n.config.doqPort, Timeout: n.config.doqTimeout}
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

	if !nameserver.config.opportunistic() {
		return nameserver.exchangeSequential(ctx, m, nameserver.config.protocols)
	}
	var encrypted, plain []string
	for _, protocol := range nameserver.config.protocols {
		if isEncrypted(protocol) {
			encrypted = append(encrypted, protocol)
		} else {
			plain = append(plain, protocol)
		}
	}

	// RFC 9539: use an encrypted transport that is known to work for this server.
	now := time.Now()
	for _, protocol := range encrypted {
		if nameserver.encState(protocol).usable(now) {
			if r := nameserver.exchangeOnce(ctx, m, protocol); !r.HasError() {
				return r
			}
			break // failed: it is now damped, fall through to probing and plain DNS
		}
	}

	// Otherwise, probe the encrypted transports in the background and answer over plain DNS.
	for _, protocol := range encrypted {
		if nameserver.encState(protocol).startProbe(now) {
			go nameserver.exchangeOnce(context.WithoutCancel(ctx), m.Copy(), protocol)
		}
	}
	return nameserver.exchangeSequential(ctx, m, plain)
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
		s.record(r.Err, time.Now())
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
