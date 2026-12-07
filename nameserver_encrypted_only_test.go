package resolver

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateEncryptedOnly(t *testing.T) {
	tests := []struct {
		name    string
		doq     []string
		dot     []string
		wantErr bool
	}{
		{"empty", nil, nil, false},
		{"valid entries", []string{"192.0.2.1", "2001:db8::1", "ns1.example.com"}, []string{"192.0.2.2", "ns2.example.com."}, false},
		{"invalid IP", []string{"192.0.2.300"}, nil, true},
		{"truncated IP", nil, []string{"192.0.2"}, true},
		{"invalid IPv6", []string{"2001:db8::zz"}, nil, true},
		{"IPv6 zone", []string{"fe80::1%eth0"}, nil, true},
		{"IP with port", []string{"192.0.2.1:853"}, nil, true},
		{"bracketed IPv6", []string{"[2001:db8::1]"}, nil, true},
		{"invalid name", []string{"ns1..example.com"}, nil, true},
		{"name with space", nil, []string{"ns1 example.com"}, true},
		{"label too long", []string{"a123456789012345678901234567890123456789012345678901234567890123.example.com"}, nil, true},
		{"root", []string{"."}, nil, true},
		{"empty entry", []string{""}, nil, true},
		{"IP in both", []string{"192.0.2.1"}, []string{"192.0.2.1"}, true},
		{"IP in both, different notation", []string{"2001:db8::1"}, []string{"2001:DB8:0:0:0:0:0:1"}, true},
		{"IPv4-mapped IPv6 in both", []string{"192.0.2.1"}, []string{"::ffff:192.0.2.1"}, true},
		{"name in both", []string{"NS1.example.com"}, []string{"ns1.example.com."}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateEncryptedOnly(tt.doq, tt.dot)
			if tt.wantErr {
				require.Error(t, err)
				assert.ErrorIs(t, err, ErrInvalidNameserver)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestWithEncryptedOnly(t *testing.T) {
	c := ConfigBuilder(WithDoQOnly("192.0.2.1", "NS1.Example.com"), WithDoTOnly("2001:DB8::2", "ns2.example.com."))
	assert.Equal(t, map[string]bool{"192.0.2.1": true, "ns1.example.com.": true}, c.doqOnly)
	assert.Equal(t, map[string]bool{"2001:db8::2": true, "ns2.example.com.": true}, c.dotOnly)

	// Invalid entries and entries in both lists are rejected, whatever the order of the options.
	assert.Panics(t, func() { ConfigBuilder(WithDoQOnly("192.0.2.300")) })
	assert.Panics(t, func() { ConfigBuilder(WithDoTOnly("not a name")) })
	assert.Panics(t, func() { ConfigBuilder(WithDoQOnly("192.0.2.1"), WithDoTOnly("192.0.2.1")) })
	assert.Panics(t, func() { ConfigBuilder(WithDoTOnly("ns1.example.com"), WithDoQOnly("NS1.example.com.")) })

	// The default configuration has none.
	c = ConfigBuilder()
	assert.Empty(t, c.doqOnly)
	assert.Empty(t, c.dotOnly)
}

func TestNewNameserver_EncryptedOnly(t *testing.T) {
	config := ConfigBuilder(
		WithDoQOnly("192.0.2.1", "ns-doq.example.com", "2001:db8::1"),
		WithDoTOnly("192.0.2.2", "ns-dot.example.com", "192.0.2.4"),
	)
	tests := []struct {
		name             string
		hostname, addr   string
		wantDoQ, wantDoT bool
	}{
		{"no match", "ns.example.com.", "192.0.2.3", false, false},
		{"DoQ by IP", "ns.example.com.", "192.0.2.1", true, false},
		{"DoQ by IPv6", "ns.example.com.", "2001:0db8:0000::1", true, false},
		{"DoQ by hostname", "NS-DOQ.example.com.", "192.0.2.3", true, false},
		{"DoT by IP", "ns.example.com.", "192.0.2.2", false, true},
		{"DoT by hostname", "ns-dot.example.com.", "192.0.2.3", false, true},
		{"DoT by IPv4-mapped IP", "ns.example.com.", "::ffff:192.0.2.2", false, true},
		{"IP takes precedence over hostname", "ns-doq.example.com.", "192.0.2.4", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ns := newNameserver(tt.hostname, tt.addr, config)
			assert.Equal(t, tt.wantDoQ, ns.doqOnly)
			assert.Equal(t, tt.wantDoT, ns.dotOnly)
		})
	}
}

// Nameservers created for a pool from a referral get the flags too.
func TestNameserverPool_EncryptedOnly(t *testing.T) {
	nsRecords := []*dns.NS{
		{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS}, Ns: "ns1.example.com."},
		{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS}, Ns: "ns2.example.com."},
	}
	extra := []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: "ns1.example.com.", Rrtype: dns.TypeA}, A: net.IPv4(192, 0, 2, 1)},
		&dns.A{Hdr: dns.RR_Header{Name: "ns2.example.com.", Rrtype: dns.TypeA}, A: net.IPv4(192, 0, 2, 2)},
	}
	pool := newNameserverPool(nsRecords, extra, ConfigBuilder(WithDoQOnly("ns1.example.com"), WithDoTOnly("192.0.2.2")))
	require.Len(t, pool.ipv4, 2)
	for _, e := range pool.ipv4 {
		ns := e.(*nameserver)
		switch ns.addr {
		case "192.0.2.1":
			assert.True(t, ns.doqOnly)
			assert.False(t, ns.dotOnly)
		case "192.0.2.2":
			assert.False(t, ns.doqOnly)
			assert.True(t, ns.dotOnly)
		default:
			t.Fatalf("unexpected nameserver %s", ns.addr)
		}
	}
}

func newEncryptedOnlyNameserver(hostname string, options ...Option) (*nameserver, *fakeTransport) {
	f := &fakeTransport{calls: map[string]int{}, errs: map[string]error{}, block: map[string]chan struct{}{}, answers: map[string]*dns.Msg{}}
	ns := newNameserver(hostname, "192.0.2.1", ConfigBuilder(options...))
	ns.dnsClientFactory = func(protocol string) dnsClient { return fakeProtoClient{f, protocol} }
	return ns, f
}

func TestExchange_EncryptedOnly(t *testing.T) {
	failure := errors.New("connection refused")
	tests := []struct {
		name    string
		options []Option
		only    string // the only protocol that may be used
	}{
		{"DoQ only, plain clients", []Option{WithClients("udp", "tcp"), WithDoQOnly("ns.example.com")}, "doq"},
		{"DoT only, plain clients", []Option{WithClients("udp", "tcp"), WithDoTOnly("192.0.2.1")}, "dot"},
		{"DoQ only, opportunistic", []Option{WithClients("udp", "tcp", "doq", "dot"), WithDoQOnly("192.0.2.1")}, "doq"},
		{"DoT only, opportunistic", []Option{WithClients("udp", "tcp", "doq", "dot"), WithDoTOnly("ns.example.com")}, "dot"},
		{"DoQ only, encrypted clients", []Option{WithClients("doq", "dot"), WithDoQOnly("ns.example.com")}, "doq"},
		{"DoT only, encrypted clients", []Option{WithClients("doq", "dot"), WithDoTOnly("ns.example.com")}, "dot"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// It works: the answer comes over the enforced transport, and nothing else is used.
			ns, f := newEncryptedOnlyNameserver("ns.example.com.", tt.options...)
			for i := 0; i < 2; i++ {
				r := ns.exchange(context.Background(), testQuery())
				require.NoError(t, r.Err)
				assert.Same(t, f.answer(tt.only), r.Msg)
			}
			assert.Equal(t, 2, f.count(tt.only))
			for _, p := range supportedProtocols {
				if p != tt.only {
					assert.Zero(t, f.count(p), "%s must not be used", p)
				}
			}

			// It fails: there is no fallback, whatever the RFC 9539 state.
			ns, f = newEncryptedOnlyNameserver("ns.example.com.", tt.options...)
			f.errs[tt.only] = failure
			for i := 0; i < 2; i++ {
				r := ns.exchange(context.Background(), testQuery())
				require.ErrorIs(t, r.Err, failure)
			}
			assert.Equal(t, 2, f.count(tt.only), "a failed transport is not damped for an enforced server")
			for _, p := range supportedProtocols {
				if p != tt.only {
					assert.Zero(t, f.count(p), "%s must not be used", p)
				}
			}
		})
	}
}

// Other nameservers are not affected.
func TestExchange_EncryptedOnlyOtherServers(t *testing.T) {
	ns, f := newEncryptedOnlyNameserver("ns.example.com.", WithClients("udp", "tcp"), WithDoQOnly("192.0.2.99", "other.example.com"))
	r := ns.exchange(context.Background(), testQuery())
	require.NoError(t, r.Err)
	assert.Equal(t, 1, f.count("udp"))
	assert.Zero(t, f.count("doq"))
}
