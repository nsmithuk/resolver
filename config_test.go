package resolver

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestSetConfig(t *testing.T) {
	tests := []struct {
		name               string // description of this test case
		rootzonefile       string
		rootanchor         string
		clients            []string
		protocols          []string
		encrypted          []string
		plain              []string
		opportunistic      bool
		insecureSkipVerify bool
		expectPanic        bool
	}{
		{name: "No clients, should panic", clients: nil, expectPanic: true},
		{name: "Empty client, should panic", clients: []string{""}, expectPanic: true},
		{name: "Client with typo, should panic", clients: []string{"d0t", "udp"}, expectPanic: true},
		{name: "Client with upper case, should panic", clients: []string{"Dot"}, expectPanic: true},
		{name: "TCP Client", rootzonefile: "anotherrandomvalue", rootanchor: "somerandomvalue", clients: []string{"tcp"}, protocols: []string{"tcp"}, plain: []string{"tcp"}},
		{name: "UDP Client", rootzonefile: "another-randomvalue", rootanchor: "some-randomvalue", clients: []string{"udp"}, protocols: []string{"udp"}, plain: []string{"udp"}, insecureSkipVerify: true},
		{name: "UDP and TCP Clients", clients: []string{"tcp", "udp"}, protocols: []string{"udp", "tcp"}, plain: []string{"udp", "tcp"}},
		{name: "DoQ Client only", clients: []string{"doq"}, protocols: []string{"doq"}, encrypted: []string{"doq"}, insecureSkipVerify: true},
		{name: "DoT Client only", clients: []string{"dot"}, protocols: []string{"dot"}, encrypted: []string{"dot"}},
		{name: "DoQ with plain DNS (RFC 9539)", clients: []string{"udp", "tcp", "doq"}, protocols: []string{"doq", "udp", "tcp"}, encrypted: []string{"doq"}, plain: []string{"udp", "tcp"}, opportunistic: true},
		{name: "All clients, any order, duplicates", clients: []string{"tcp", "dot", "udp", "doq", "udp"}, protocols: []string{"doq", "dot", "udp", "tcp"}, encrypted: []string{"doq", "dot"}, plain: []string{"udp", "tcp"}, opportunistic: true},
	}
	// test default config
	res := NewResolver(ConfigBuilder())
	assert.Equal(t, []string{"udp", "tcp"}, res.config.protocols)
	assert.Equal(t, []string{"udp", "tcp"}, res.config.plain)
	assert.Empty(t, res.config.encrypted)
	assert.False(t, res.config.opportunistic)
	assert.Equal(t, DefaultRootanchors, res.config.rootAnchorFile)
	assert.Equal(t, DefaultRootzone, res.config.rootZoneFile)
	assert.Equal(t, DefaultUDPSize, res.config.udpsize)
	assert.Equal(t, DefaultTimeoutUDP, res.config.udpTimeout)
	assert.Equal(t, DefaultTimeoutTCP, res.config.tcpTimeout)
	assert.Equal(t, DefaultTimeoutDOQ, res.config.doqTimeout)
	assert.Equal(t, DefaultTimeoutDOT, res.config.dotTimeout)
	assert.Equal(t, DefaultDNSPort, res.config.dnsPort)
	assert.Equal(t, DefaultDoQPort, res.config.doqPort)
	assert.Equal(t, DefaultDoTPort, res.config.dotPort)
	assert.Nil(t, res.config.tlsCache)
	assert.False(t, res.config.pqcMode)
	assert.Equal(t, false, res.config.insecureSkipVerify)
	assert.Nil(t, res.config.cache)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.expectPanic {
				assert.Panics(t, func() {
					ConfigBuilder(WithClients(tt.clients...), WithCustomRoot(tt.rootzonefile, tt.rootanchor), WithTLSVerification(!tt.insecureSkipVerify))
				})
			} else {
				config := ConfigBuilder(WithClients(tt.clients...), WithCustomRoot(tt.rootzonefile, tt.rootanchor), WithTLSVerification(!tt.insecureSkipVerify))
				assert.Equal(t, tt.protocols, config.protocols)
				assert.Equal(t, tt.encrypted, config.encrypted)
				assert.Equal(t, tt.plain, config.plain)
				assert.Equal(t, tt.opportunistic, config.opportunistic)
				assert.Equal(t, tt.rootanchor, config.rootAnchorFile)
				assert.Equal(t, tt.rootzonefile, config.rootZoneFile)
				assert.Equal(t, DefaultTimeoutUDP, config.udpTimeout)
				assert.Equal(t, DefaultTimeoutTCP, config.tcpTimeout)
				assert.Equal(t, DefaultTimeoutDOQ, config.doqTimeout)
				assert.Equal(t, DefaultTimeoutDOT, config.dotTimeout)
				assert.Equal(t, tt.insecureSkipVerify, config.insecureSkipVerify)
			}
		})
	}
	// test timeout
	res = NewResolver(ConfigBuilder(WithTimeouts(123, 456, 789, 100)))
	assert.Equal(t, time.Duration(123), res.config.udpTimeout)
	assert.Equal(t, time.Duration(456), res.config.tcpTimeout)
	assert.Equal(t, time.Duration(789), res.config.dotTimeout)
	assert.Equal(t, time.Duration(100), res.config.doqTimeout)

	// test custom ports
	res = NewResolver(ConfigBuilder(WithDNSPort(1234), WithDoQPort(8853), WithDoTPort(153)))
	assert.Equal(t, "1234", res.config.dnsPort)
	assert.Equal(t, "8853", res.config.doqPort)
	assert.Equal(t, "153", res.config.dotPort)

	// test pqc mode
	res = NewResolver(ConfigBuilder(WithPQCMode(true)))
	assert.True(t, res.config.pqcMode)

	// test udpsize
	res = NewResolver(ConfigBuilder(WithUDPSize(12345)))
	assert.Equal(t, uint16(12345), res.config.udpsize)

	// test DNS cache
	res = NewResolver(ConfigBuilder(WithCache(1234)))
	assert.NotNil(t, res.config.cache)
	res = NewResolver(ConfigBuilder(WithCache(0)))
	assert.Nil(t, res.config.cache)

	// test TLS session cache
	res = NewResolver(ConfigBuilder(WithTLSCache(4444)))
	assert.NotNil(t, res.config.tlsCache)
	assert.NotNil(t, res.config.quicTokenStore)
	res = NewResolver(ConfigBuilder(WithTLSCache(0)))
	assert.Nil(t, res.config.tlsCache)
	assert.Nil(t, res.config.quicTokenStore)

	res = NewResolver(&DefaultConfig) // reset config
	assert.Equal(t, []string{"udp", "tcp"}, res.config.protocols)
	assert.Equal(t, DefaultRootanchors, res.config.rootAnchorFile)
	assert.Equal(t, DefaultRootzone, res.config.rootZoneFile)
	assert.Equal(t, DefaultUDPSize, res.config.udpsize)
	assert.Equal(t, DefaultTimeoutUDP, res.config.udpTimeout)
	assert.Equal(t, DefaultTimeoutTCP, res.config.tcpTimeout)
	assert.Equal(t, DefaultTimeoutDOQ, res.config.doqTimeout)
	assert.Equal(t, DefaultTimeoutDOT, res.config.dotTimeout)
	assert.Equal(t, DefaultDNSPort, res.config.dnsPort)
	assert.Equal(t, DefaultDoQPort, res.config.doqPort)
	assert.Equal(t, DefaultDoTPort, res.config.dotPort)
	assert.Nil(t, res.config.tlsCache)
	assert.False(t, res.config.pqcMode)
	assert.Equal(t, false, res.config.insecureSkipVerify)
	assert.Nil(t, res.config.cache)
}
