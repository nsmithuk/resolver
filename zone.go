package resolver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/mr-torgue/resolver-lib/cache"
)

//---------------------------------------------------------------------------------

type zone interface {
	exchanger
	name() string
	parent() string
	expired() bool
	clone(name, parent string) zone
	soa(ctx context.Context, name string) (*dns.SOA, error)
	dnskeys(ctx context.Context) ([]dns.RR, error)
}

type zoneImpl struct {
	zoneName   string
	parentName string

	pool  expiringExchanger
	calls atomic.Uint64

	dnskeyRecords []dns.RR
	dnskeyExpiry  time.Time
	dnskeyLock    sync.Mutex

	config *Config // make sure that this config points to the same as resolver
}

func (z *zoneImpl) name() string {
	return z.zoneName
}

func (z *zoneImpl) parent() string {
	return z.parentName
}

func (z *zoneImpl) expired() bool {
	return z.pool.expired()
}

func (z *zoneImpl) clone(name, parent string) zone {
	// TODO: debugging
	if canonicalName(name) == canonicalName(parent) || !dns.IsSubDomain(parent, name) {
		Log.Debugf("child %s is not actually a child of parent: %s", name, parent)
		panic("invalid clone")
	}
	return &zoneImpl{
		zoneName:   canonicalName(name),
		parentName: canonicalName(parent),
		pool:       z.pool,
		config:     z.config,
	}
}

func (z *zoneImpl) exchange(ctx context.Context, m *dns.Msg) *Response {

	z.calls.Add(1)

	if z.config.cache != nil {
		if msg, err := z.config.cache.Get(m); err != nil {
			if !errors.Is(err, cache.ErrCacheMiss) && !errors.Is(err, cache.ErrCacheExpired) && !errors.Is(err, cache.ErrNotValidated) {
				Log.Warningf("error trying to perform a cache lookup for zone [%s]: %w", z.zoneName, err)
			}
		} else if msg != nil && !recordsSignedOutsideZone(slices.Concat(msg.Answer, msg.Ns), z.zoneName) {
			// The cache is keyed by question only. Only use an entry that this zone signed:
			// a child zone's answer must not be served (and validated) as this zone's response.
			shortId := "unknown"
			iteration := uint32(0)
			if trace, _ := ctx.Value(CtxTrace).(*Trace); trace != nil {
				shortId = trace.ShortID()
				iteration = trace.Iteration()
			}
			Log.Debugf(
				"%s-%d: response for [%s] %s in zone [%s] found in cache",
				shortId,
				iteration,
				m.Question[0].Name,
				TypeToString(m.Question[0].Qtype),
				z.zoneName,
			)
			return &Response{Msg: msg.Copy()}
		}
	}

	//---

	if z.pool == nil {
		return newResponseError(fmt.Errorf("%w [%s]", ErrNoPoolConfiguredForZone, z.zoneName))
	}

	ctx = context.WithValue(ctx, ctxZoneName, z.zoneName)
	response := z.pool.exchange(ctx, m)

	//---
	// Note: responses are not cached here. Caching happens once, after
	// validation, in finaliseResponse (resolver_exchange.go).

	return response
}

func (z *zoneImpl) soa(ctx context.Context, name string) (*dns.SOA, error) {
	soaMsg := new(dns.Msg)
	soaMsg.SetQuestion(dns.Fqdn(name), dns.TypeSOA)
	soaMsg.RecursionDesired = false
	response := z.exchange(ctx, soaMsg)

	if response.IsEmpty() {
		return nil, ErrEmptyResponse
	}
	if response.HasError() {
		return nil, response.Err
	}
	if !recordsOfTypeExist(response.Msg.Answer, dns.TypeSOA) {
		return nil, nil
	}

	soas := extractRecords[*dns.SOA](response.Msg.Answer)
	if len(soas) != 1 {
		return nil, fmt.Errorf("we expect only a single SOA for a given name / zone. we got %d", len(soas))
	}

	return soas[0], nil
}

func (z *zoneImpl) dnskeys(ctx context.Context) ([]dns.RR, error) {
	z.dnskeyLock.Lock()

	// We base this check on the expiry only, as `z.dnskeyRecords` can be both nil and valid.
	if !z.dnskeyExpiry.IsZero() && !z.dnskeyExpiry.Before(time.Now()) {
		keys := z.dnskeyRecords
		z.dnskeyLock.Unlock()
		return keys, nil
	}
	defer z.dnskeyLock.Unlock()

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(z.zoneName), dns.TypeDNSKEY)
	msg.SetEdns0(z.config.udpsize, true)
	msg.RecursionDesired = false
	response := z.exchange(ctx, msg)
	if response.HasError() {
		return nil, fmt.Errorf("%w for %s: %w", ErrFailedToGetDNSKEYs, z.zoneName, response.Err)
	}
	if response.IsEmpty() {
		return nil, fmt.Errorf("%w for %s: reponse is empty", ErrFailedToGetDNSKEYs, z.zoneName)
	}

	if len(response.Msg.Answer) == 0 {
		// If we got no answer, we'll put a short cache on that, rather than the MaxAllowedTTL.
		z.dnskeyExpiry = time.Now().Add(time.Second * 60)
		return nil, nil
	}

	z.dnskeyRecords = response.Msg.Answer

	var ttl = z.config.maxAllowedTTL
	for _, rr := range z.dnskeyRecords {
		ttl = min(ttl, rr.Header().Ttl)
	}
	z.dnskeyExpiry = time.Now().Add(time.Duration(ttl) * time.Second)

	return z.dnskeyRecords, nil
}
