package resolver

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"
	"github.com/mr-torgue/resolver-lib/dnssec"
)

type authenticator struct {
	ctx  context.Context
	auth *dnssec.Authenticator

	errors []error

	closeOnce  sync.Once
	queue      chan authenticatorInput
	finished   atomic.Bool
	processing *sync.WaitGroup
}

type authenticatorInput struct {
	z   zone
	msg *dns.Msg
}

func newAuthenticator(ctx context.Context, question dns.Question, config *Config, fetchDS dnssec.DSFetcher) *authenticator {
	a := dnssec.NewAuth(ctx, question,
		dnssec.WithTrustAnchors(config.trustAnchors),
		dnssec.WithMaxAllowedTTL(config.maxAllowedTTL),
		dnssec.WithLogger(config.loggerOrDefault()),
		dnssec.WithDSFetcher(fetchDS),
	)
	auth := &authenticator{
		ctx:        ctx,
		auth:       a,
		errors:     make([]error, 0),
		queue:      make(chan authenticatorInput, 8),
		processing: &sync.WaitGroup{},
	}
	go auth.start()
	return auth
}

func (a *authenticator) close() {
	a.closeOnce.Do(func() {
		a.finished.Store(true)
		a.processing.Wait()
		close(a.queue)
	})
}

func (a *authenticator) addDelegationSignerLink(z zone, qname string, udpsize uint16) {
	if a.finished.Load() {
		return
	}
	a.processing.Add(1)
	go func() {
		defer a.processing.Done()

		go z.dnskeys(a.ctx)

		dsMsg := new(dns.Msg)
		dsMsg.SetQuestion(dns.Fqdn(qname), dns.TypeDS)
		dsMsg.SetEdns0(udpsize, true)
		dsMsg.RecursionDesired = false
		response := z.exchange(a.ctx, dsMsg)

		if response.IsEmpty() || response.HasError() {
			// This leaves a gap in the chain. The authenticator detects it (the next zone's
			// signer won't match) and re-fetches the DS through the resolver's DSFetcher.
			// response may be nil here (IsEmpty/HasError are nil-safe, field access is not).
			var cause error = ErrEmptyResponse
			if response.HasError() {
				cause = response.Err
			}
			Log.Debugf("prefetching DS [%s] from zone [%s] failed: %v", qname, z.name(), cause)
			return
		}
		a.processing.Add(1)
		a.queue <- authenticatorInput{z: z, msg: response.Msg}
	}()
}

func (a *authenticator) addResponse(z zone, msg *dns.Msg) error {
	if a.finished.Load() {
		return nil
	}
	a.processing.Add(1)
	a.queue <- authenticatorInput{z: z, msg: msg}
	return nil
}

func (a *authenticator) start() {
	for in := range a.queue {
		err := a.auth.AddResponse(&authZoneWrapper{ctx: a.ctx, zone: in.z}, in.msg)
		if err != nil {
			// `Errors` is only accessible from this thread when processing is !Done().
			a.errors = append(a.errors, err)
		}
		a.processing.Done()
	}
}

func (a *authenticator) result() (dnssec.AuthenticationResult, dnssec.DenialOfExistenceState, error) {
	a.finished.Store(true)
	a.processing.Wait()
	a.close()

	// `Errors` is only accessible from this thread once we've finished Wait().
	if len(a.errors) > 0 {
		if len(a.errors) == 1 {
			return 0, 0, a.errors[0]
		}
		return 0, 0, fmt.Errorf("multiple errors found: %w", errors.Join(a.errors...))
	}

	return a.auth.Result()
}

// secureResponses returns the responses of the chain that validated as Secure.
// Only call it after result().
func (a *authenticator) secureResponses() []dnssec.ValidatedResponse {
	return a.auth.SecureResponses()
}

func (a *authenticator) resultTTLAnswer(rtype uint16) (uint32, bool) {
	return a.auth.ResultTTLAnswer(rtype)
}

func (a *authenticator) resultTTLAuthority(rtype uint16) (uint32, bool) {
	return a.auth.ResultTTLAuthority(rtype)
}

// authZoneWrapper wraps our zone such that is supports the dnssec.Zone interface.
// Note that the dnssec package only needs querying support against this zone's nameservers.
// i.e. We do not need to try these queries recursively. If the nameservers for this zone do not return
// an authoritative answer themselves, we can assume that's an error.
type authZoneWrapper struct {
	ctx  context.Context
	zone zone
}

// Name returns the zone's apex domain name.
func (wrapper *authZoneWrapper) Name() string {
	return wrapper.zone.name()
}

// GetDNSKEYRecords Looks up the DNSKEY records for the given QName, in the zone.
func (wrapper *authZoneWrapper) GetDNSKEYRecords() ([]dns.RR, error) {
	return wrapper.zone.dnskeys(wrapper.ctx)
}

// fetchDS implements dnssec.DSFetcher. It resolves name/DS (which the resolver sends to
// the parent zone) and returns the response with the zone that signed it.
// Checking is disabled for the lookup: the caller's authenticator validates it as part
// of its own chain, against the DS records it already trusts.
func (resolver *Resolver) fetchDS(ctx context.Context, name string) (dnssec.Zone, *dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeDS)
	q.SetEdns0(resolver.config.udpsize, true)
	q.CheckingDisabled = true

	response := resolver.exchange(ctx, q)
	if response.HasError() {
		return nil, nil, response.Err
	}
	if response.IsEmpty() {
		return nil, nil, ErrEmptyResponse
	}

	var signer string
	for _, rr := range append(append([]dns.RR{}, response.Msg.Answer...), response.Msg.Ns...) {
		if sig, ok := rr.(*dns.RRSIG); ok {
			signer = canonicalName(sig.SignerName)
			break
		}
	}
	if signer == "" {
		return nil, nil, fmt.Errorf("DS response for [%s] is not signed", name)
	}

	z := resolver.zones.get(signer)
	if z == nil {
		return nil, nil, fmt.Errorf("DS response for [%s] signed by unknown zone [%s]", name, signer)
	}
	return &authZoneWrapper{ctx: ctx, zone: z}, response.Msg, nil
}
