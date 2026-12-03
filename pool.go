package resolver

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type NameserverPoolStatus uint8

const (
	PoolEmpty NameserverPoolStatus = iota
	PoolExpired
	PoolHasHostnamesButNoIpAddresses
	PrimedButNeedsEnhancing
	PoolPrimed
)

type nameserverPool struct {
	hostsWithoutAddresses []string

	ipv4      []exchanger
	ipv4Next  atomic.Uint32
	ipv4Count atomic.Uint32

	ipv6      []exchanger
	ipv6Next  atomic.Uint32
	ipv6Count atomic.Uint32

	updating sync.RWMutex
	enriched sync.Once

	expires atomic.Int64

	config *Config // make sure that this config points to the same as resolver
}

func (pool *nameserverPool) hasIPv4() bool {
	return pool.countIPv4() > 0
}

func (pool *nameserverPool) hasIPv6() bool {
	return pool.countIPv6() > 0
}

func (pool *nameserverPool) countIPv4() uint32 {
	return pool.ipv4Count.Load()
}

func (pool *nameserverPool) countIPv6() uint32 {
	return pool.ipv6Count.Load()
}

func (pool *nameserverPool) getIPv4() exchanger {
	if pool.hasIPv4() {
		// Increments to the next server each time.
		// There's a race condition here, but the outcome isn't "important" enough to warrant locking.
		ipv4Next := pool.ipv4Next.Load() % pool.countIPv4()
		pool.ipv4Next.Store(ipv4Next + 1)

		var ex exchanger
		pool.updating.RLock()
		if int(ipv4Next) < len(pool.ipv4) {
			ex = pool.ipv4[ipv4Next]
		}
		pool.updating.RUnlock()
		return ex
	}
	return nil
}

func (pool *nameserverPool) getIPv6() exchanger {
	if pool.hasIPv6() {
		// Increments to the next server each time.
		// There's a race condition here, but the outcome isn't "important" enough to warrant locking.
		ipv6Next := pool.ipv6Next.Load() % pool.countIPv6()
		pool.ipv6Next.Store(ipv6Next + 1)

		var ex exchanger
		pool.updating.RLock()
		if int(ipv6Next) < len(pool.ipv6) {
			ex = pool.ipv6[ipv6Next]
		}
		pool.updating.RUnlock()
		return ex
	}
	return nil
}

//---

func (pool *nameserverPool) expired() bool {
	expires := pool.expires.Load()
	return expires > 0 && expires < time.Now().Unix()
}

func (pool *nameserverPool) status() NameserverPoolStatus {
	pool.updating.RLock()
	defer pool.updating.RUnlock()

	ipv4Count := len(pool.ipv4)
	ipv6Count := len(pool.ipv6)

	if ipv4Count == 0 && ipv6Count == 0 && len(pool.hostsWithoutAddresses) == 0 {
		return PoolEmpty
	}

	total := ipv4Count
	if IPv6Available() {
		total = total + ipv6Count
	}

	if total == 0 {
		return PoolHasHostnamesButNoIpAddresses
	}

	// If there are unknown addresses, and we have less than x IPs, then we want to enrich.
	if total < pool.config.desireNumberOfNameserversPerZone && len(pool.hostsWithoutAddresses) > 0 {
		return PrimedButNeedsEnhancing
	}

	return PoolPrimed
}

func newNameserverPool(nameservers []*dns.NS, extra []dns.RR, config *Config) *nameserverPool {
	pool := &nameserverPool{config: config}

	var ttl = pool.config.maxAllowedTTL
	pool.hostsWithoutAddresses = make([]string, 0, len(nameservers))

	for _, rr := range nameservers {
		hostname := canonicalName(rr.Ns)

		ttl = min(rr.Header().Ttl, ttl)

		//---

		a, aaaa, minTtlSeen := findAddressesForHostname(hostname, extra, pool.config.maxAllowedTTL)

		if len(a) == 0 && len(aaaa) == 0 {
			pool.hostsWithoutAddresses = append(pool.hostsWithoutAddresses, hostname)
			continue
		}

		//---

		ttl = min(minTtlSeen, ttl)

		for _, addr := range a {
			pool.ipv4 = append(pool.ipv4, newNameserver(addr.Header().Name, addr.A.String(), config))
		}

		for _, addr := range aaaa {
			pool.ipv6 = append(pool.ipv6, newNameserver(addr.Header().Name, addr.AAAA.String(), config))
		}

	}

	pool.hostsWithoutAddresses = slices.Clip(pool.hostsWithoutAddresses)

	expires := time.Now().Add(time.Duration(ttl) * time.Second)
	pool.expires.Store(expires.Unix())

	pool.updateIPCount()

	return pool
}

// enrich adds address records for this zone's nameservers to the pool.
// Records are accepted regardless of the order in which the A/AAAA responses
// arrive: a hostname is one of this zone's nameservers if it is still pending
// (hostsWithoutAddresses) or if we already store an address for it.
// This was not possible in the old approach.
// hostsWithoutAddresses is sort of obsolete, but we kept it in just in case.
// Function has swapped the logic, instead of looping over hostnames (from hostsWithoutAddresses)
// we loop over the rr's and check if they match a name in our ipv4 or ipv6 array.
func (pool *nameserverPool) enrich(records []dns.RR) {
	if len(records) == 0 {
		return
	}

	pool.updating.Lock()
	defer pool.updating.Unlock()

	var ttl = pool.config.maxAllowedTTL

	for _, rr := range records {
		var addrString string
		ipv6Record := false

		switch addr := rr.(type) {
		case *dns.A:
			addrString = addr.A.String()
		case *dns.AAAA:
			addrString = addr.AAAA.String()
			ipv6Record = true
		default:
			continue
		}

		hostname := canonicalName(rr.Header().Name)
		if !pool.nameserverHostnameKnown(hostname) {
			// Not one of this zone's nameservers.
			continue
		}

		if pool.hostAddressKnown(hostname, addrString) {
			// The hostname already has this address.
			continue
		}

		if ipv6Record {
			pool.ipv6 = append(pool.ipv6, newNameserver(hostname, addrString, pool.config))
		} else {
			pool.ipv4 = append(pool.ipv4, newNameserver(hostname, addrString, pool.config))
		}

		ttl = min(rr.Header().Ttl, ttl)
	}

	// Any pending hostname that now has at least one address is no longer pending.
	// Build a new slice rather than filtering in place (slices.DeleteFunc), so the
	// backing array is never mutated under a reader that took the old slice header.
	pending := make([]string, 0, len(pool.hostsWithoutAddresses))
	for _, hostname := range pool.hostsWithoutAddresses {
		if !pool.hostResolved(hostname) {
			pending = append(pending, hostname)
		}
	}
	pool.hostsWithoutAddresses = pending

	if pool.expires.Load() > 0 {
		expires := time.Now().Add(time.Duration(ttl) * time.Second)
		pool.expires.Store(expires.Unix())
	}

	pool.updateIPCount()
}

// hostResolved reports whether hostname has at least one address in the pool.
func (pool *nameserverPool) hostResolved(hostname string) bool {
	return pool.hostAddressKnown(hostname, "")
}

// nameserverHostnameKnown reports whether hostname belongs to this zone's
// nameservers, without keeping a separate list of them: it is either still
// waiting for its first address, or we already store an address for it (in
// which case the other address family can still be added).
func (pool *nameserverPool) nameserverHostnameKnown(hostname string) bool {
	for _, pending := range pool.hostsWithoutAddresses {
		if pending == hostname {
			return true
		}
	}
	return pool.hostAddressKnown(hostname, "")
}

// hostAddressKnown reports whether hostname already has the given address in
// the pool. An empty addr matches any address of the hostname.
func (pool *nameserverPool) hostAddressKnown(hostname, addr string) bool {
	for _, ns := range pool.ipv4 {
		if server, ok := ns.(*nameserver); ok {
			if server.hostname == hostname && (addr == "" || server.addr == addr) {
				return true
			}
		}
	}
	for _, ns := range pool.ipv6 {
		if server, ok := ns.(*nameserver); ok {
			if server.hostname == hostname && (addr == "" || server.addr == addr) {
				return true
			}
		}
	}
	return false
}

func (pool *nameserverPool) updateIPCount() {
	pool.ipv4Count.Store(uint32(len(pool.ipv4)))
	pool.ipv6Count.Store(uint32(len(pool.ipv6)))
}

func findAddressesForHostname(hostname string, records []dns.RR, maxAllowedTTL uint32) ([]*dns.A, []*dns.AAAA, uint32) {
	a := make([]*dns.A, 0, len(records))
	aaaa := make([]*dns.AAAA, 0, len(records))

	var ttl = maxAllowedTTL

	for _, rr := range records {
		if canonicalName(rr.Header().Name) != hostname {
			continue
		}
		switch addr := rr.(type) {
		case *dns.A:
			a = append(a, addr)
			ttl = min(rr.Header().Ttl, ttl)
		case *dns.AAAA:
			aaaa = append(aaaa, addr)
			ttl = min(rr.Header().Ttl, ttl)
		}
	}

	return a, aaaa, ttl
}
