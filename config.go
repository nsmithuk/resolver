package resolver

import (
	"crypto/tls"
	"slices"
	"strconv"
	"time"

	"github.com/miekg/dns"
	"github.com/mr-torgue/resolver-lib/cache"
	"github.com/mr-torgue/resolver-lib/log"
	"github.com/quic-go/quic-go"
)

const (
	DefaultMaxAllowedTTL = uint32(60 * 60 * 48) // 48 Hours

	DefaultMaxQueriesPerRequest = uint32(100)

	DefaultDesireNumberOfNameserversPerZone = 3

	DefaultLazyEnrichment = false

	DefaultSuppressBogusResponseSections = true

	DefaultRemoveAuthoritySectionForPositiveAnswers  = true
	DefaultRemoveAdditionalSectionForPositiveAnswers = true

	DefaultUDPSize    uint16 = 8192
	DefaultTimeoutUDP        = 400 * time.Millisecond
	DefaultTimeoutTCP        = 1000 * time.Millisecond
	DefaultTimeoutDOQ        = 600 * time.Millisecond
	DefaultTimeoutDOT        = 1500 * time.Millisecond
	DefaultDNSPort           = "53"
	DefaultDoQPort           = "853"
	DefaultDoTPort           = "853"

	DefaultRootzone    = "named.root"
	DefaultRootanchors = "root-anchors.xml"

	// just some random values. no real thought went into this.
	DefaultTLSCacheSize = 1024
	DefaultCacheSize    = 2048
)

//---

// Cache Default (disabled) cache function.
//var Cache CacheInterface = nil

//---

//type Logger func(string)

// Default logging functions just black-hole the input.

// Log is the package-level default logger. It defaults to doing nothing.
var Log log.Logger = log.NopLogger{}

// SetLogger allows external users to override the package-level default logger.
// It only affects Configs built afterwards (see ConfigBuilder).
func SetLogger(l log.Logger) {
	if l == nil {
		Log = log.NopLogger{}
		return
	}
	Log = l
}

// The Config struct (c) contains the configuration for the resolver.
// It does only do some basic checking.
// At some point, we should move the complete configuration to this struct.

type Config struct {
	rootZoneFile   string
	rootAnchorFile string
	// clients, set by WithClients
	protocols     []string // enabled clients in canonical order (doq, dot, udp, tcp)
	encrypted     []string // enabled encrypted clients (doq, dot)
	plain         []string // enabled plain clients (udp, tcp)
	opportunistic bool     // both encrypted and plain clients are enabled: RFC 9539
	udpsize       uint16   // we call this udpsize but it is actually the msg size
	// timeout for connections, we need them individually because of fallbacks
	udpTimeout time.Duration
	tcpTimeout time.Duration
	doqTimeout time.Duration
	dotTimeout time.Duration
	dnsPort    string
	doqPort    string
	dotPort    string
	// TLS settings
	tlsCache           tls.ClientSessionCache
	quicTokenStore     quic.TokenStore // QUIC address validation tokens, for DoQ
	pqcMode            bool            // if enabled we only use PQC-safe primitives
	insecureSkipVerify bool            // indicates if we check tls or not
	// cache
	cache CacheInterface
	// per-instance behaviour knobs (defaults copied from the package-level vars)
	maxAllowedTTL                             uint32
	maxQueriesPerRequest                      uint32
	desireNumberOfNameserversPerZone          int
	lazyEnrichment                            bool
	suppressBogusResponseSections             bool
	removeAuthoritySectionForPositiveAnswers  bool
	removeAdditionalSectionForPositiveAnswers bool
	// DNSSEC
	trustAnchors []*dns.DS
	// logging
	logger log.Logger
}

// loggerOrDefault returns the instance logger, falling back to the package default.
func (c *Config) loggerOrDefault() log.Logger {
	if c.logger != nil {
		return c.logger
	}
	return Log
}

// DefaultConfig is a working default configuration.
var DefaultConfig = Config{
	rootZoneFile:       DefaultRootzone,
	rootAnchorFile:     DefaultRootanchors,
	protocols:          []string{"udp", "tcp"},
	plain:              []string{"udp", "tcp"},
	udpsize:            DefaultUDPSize,
	udpTimeout:         DefaultTimeoutUDP,
	tcpTimeout:         DefaultTimeoutTCP,
	doqTimeout:         DefaultTimeoutDOQ,
	dotTimeout:         DefaultTimeoutDOT,
	dnsPort:            DefaultDNSPort,
	doqPort:            DefaultDoQPort,
	dotPort:            DefaultDoTPort,
	tlsCache:           nil,
	pqcMode:            false,
	insecureSkipVerify: false,
	cache:              nil,
}

type Option func(*Config)

// ConfigBuilder builds a configuration based on the provided options.
// The package-level default variables are snapshotted here; later changes to them
// do not affect the returned Config.
func ConfigBuilder(options ...Option) *Config {
	c := DefaultConfig
	c.maxAllowedTTL = DefaultMaxAllowedTTL
	c.maxQueriesPerRequest = DefaultMaxQueriesPerRequest
	c.desireNumberOfNameserversPerZone = DefaultDesireNumberOfNameserversPerZone
	c.lazyEnrichment = DefaultLazyEnrichment
	c.suppressBogusResponseSections = DefaultSuppressBogusResponseSections
	c.removeAuthoritySectionForPositiveAnswers = DefaultRemoveAuthoritySectionForPositiveAnswers
	c.removeAdditionalSectionForPositiveAnswers = DefaultRemoveAdditionalSectionForPositiveAnswers
	c.logger = Log
	for _, o := range options {
		o(&c)
	}
	return &c
}

// WithMaxAllowedTTL sets the maximum TTL cached for any record.
func WithMaxAllowedTTL(ttl uint32) Option {
	return func(c *Config) { c.maxAllowedTTL = ttl }
}

// WithMaxQueriesPerRequest sets the maximum number of DNS lookups per Exchange call.
func WithMaxQueriesPerRequest(max uint32) Option {
	return func(c *Config) { c.maxQueriesPerRequest = max }
}

// WithDesireNumberOfNameserversPerZone sets how many nameserver addresses a zone pool should try to know.
func WithDesireNumberOfNameserversPerZone(n int) Option {
	return func(c *Config) { c.desireNumberOfNameserversPerZone = n }
}

// WithLazyEnrichment toggles lazy pool enrichment for this instance.
func WithLazyEnrichment(lazy bool) Option {
	return func(c *Config) { c.lazyEnrichment = lazy }
}

// WithSuppressBogusResponseSections toggles suppression of response sections for Bogus answers.
func WithSuppressBogusResponseSections(suppress bool) Option {
	return func(c *Config) { c.suppressBogusResponseSections = suppress }
}

// WithRemoveAuthoritySectionForPositiveAnswers toggles removal of the Authority section for positive answers.
func WithRemoveAuthoritySectionForPositiveAnswers(remove bool) Option {
	return func(c *Config) { c.removeAuthoritySectionForPositiveAnswers = remove }
}

// WithRemoveAdditionalSectionForPositiveAnswers toggles removal of the Additional section for positive answers.
func WithRemoveAdditionalSectionForPositiveAnswers(remove bool) Option {
	return func(c *Config) { c.removeAdditionalSectionForPositiveAnswers = remove }
}

// WithTrustAnchors sets the DNSSEC trust anchors for this instance.
func WithTrustAnchors(anchors []*dns.DS) Option {
	return func(c *Config) { c.trustAnchors = anchors }
}

// WithLogger sets the logger for this instance.
func WithLogger(l log.Logger) Option {
	return func(c *Config) {
		if l == nil {
			c.logger = log.NopLogger{}
			return
		}
		c.logger = l
	}
}

// WithCustomRoot overwrites the standard rootzone and anchors.
func WithCustomRoot(filename string, anchorfilename string) Option {
	return func(c *Config) {
		c.rootZoneFile = filename
		c.rootAnchorFile = anchorfilename
	}
}

// WithClients sets the transports used to query authoritative servers.
// Supported: udp, tcp, dot and doq. The order does not matter:
//   - plain only (udp/tcp): udp first, tcp on error or truncation;
//   - encrypted only (doq/dot): doq first, then dot, no fallback to plain DNS;
//   - encrypted and plain: opportunistic encryption as described in RFC 9539.
func WithClients(clients ...string) Option {
	return func(c *Config) {
		if len(clients) == 0 {
			panic("at least one client must be specified")
		}
		for _, client := range clients {
			if !slices.Contains(supportedProtocols, client) {
				panic("Only the following clients are supported: udp, tcp, dot, and doq")
			}
		}
		c.protocols, c.encrypted, c.plain = nil, nil, nil
		for _, p := range supportedProtocols {
			if !slices.Contains(clients, p) {
				continue
			}
			c.protocols = append(c.protocols, p)
			if p == "doq" || p == "dot" {
				c.encrypted = append(c.encrypted, p)
			} else {
				c.plain = append(c.plain, p)
			}
		}
		c.opportunistic = len(c.encrypted) > 0 && len(c.plain) > 0
	}
}

// supportedProtocols in the order in which they are tried.
var supportedProtocols = []string{"doq", "dot", "udp", "tcp"}

// WithTLSVerification indicates if TLS verification is enabled.
// In case of clients that don't use TLS, this option is ignored.
func WithTLSVerification(verify bool) Option {
	return func(c *Config) {
		c.insecureSkipVerify = !verify
	}
}

// quicTokensPerServer is the number of QUIC address validation tokens kept per server.
const quicTokensPerServer = 4

// WithTLSCache indicates the cache size: the number of servers for which TLS sessions
// (DoT and DoQ) and QUIC address validation tokens (DoQ) are kept. 0 disables both.
func WithTLSCache(capacity int) Option {
	return func(c *Config) {
		if capacity <= 0 {
			c.tlsCache = nil
			c.quicTokenStore = nil
		} else {
			c.tlsCache = tls.NewLRUClientSessionCache(capacity)
			c.quicTokenStore = quic.NewLRUTokenStore(capacity, quicTokensPerServer)
		}
	}
}

// WithPQCMode turns the pqc mode on or off.
func WithPQCMode(pqcMode bool) Option {
	return func(c *Config) {
		c.pqcMode = pqcMode
	}
}

// WithCustomDNSPort changes the default port for UDP/TCP.
func WithDNSPort(dnsPort int) Option {
	return func(c *Config) {
		c.dnsPort = strconv.Itoa(dnsPort)
	}
}

// WithCustomDoQPort changes the default port for DoQ.
func WithDoQPort(doqPort int) Option {
	return func(c *Config) {
		c.doqPort = strconv.Itoa(doqPort)
	}
}

// WithCustomDoTPort changes the default port for DoT.
func WithDoTPort(dotPort int) Option {
	return func(c *Config) {
		c.dotPort = strconv.Itoa(dotPort)
	}
}

func WithUDPSize(udpsize uint16) Option {
	return func(c *Config) {
		c.udpsize = udpsize
	}
}

// WithTimeouts sets the timeouts for connections.
func WithTimeouts(udp, tcp, tls, quic time.Duration) Option {
	return func(c *Config) {
		c.udpTimeout = udp
		c.tcpTimeout = tcp
		c.dotTimeout = tls
		c.doqTimeout = quic
	}
}

// WithCache sets the DNS cache. If set to 0, it gets disabled.
// Note: this is the DNS cache, not the TLS session cache.
func WithCache(size int) Option {
	return func(c *Config) {
		if size == 0 {
			c.cache = nil
		} else {
			c.cache = cache.NewCache(cache.WithCapacity(size))
		}
	}
}
