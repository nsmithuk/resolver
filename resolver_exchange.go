package resolver

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/mr-torgue/resolver-lib/cache"
	"github.com/mr-torgue/resolver-lib/dnssec"
)

// We have a public Exchange(), so people can call it.
// And a private exchange(), to meet the exchanger interface.

func (resolver *Resolver) Exchange(ctx context.Context, qmsg *dns.Msg) *Response {
	if !qmsg.RecursionDesired {
		return newResponseError(ErrNotRecursionDesired)
	}

	// We'll copy the message we'll likely want to mutate some values.
	// And it might be confusing to the caller if the values in their instance change.
	response := resolver.exchange(ctx, qmsg.Copy())

	if !response.IsEmpty() {
		response.Msg.RecursionAvailable = true
	}

	return response
}

func (resolver *Resolver) exchange(ctx context.Context, qmsg *dns.Msg) *Response {

	//----------------------------------------------------------------------------
	// We setup our context

	start := time.Now()
	if v := ctx.Value(ctxStartTime); v == nil {
		ctx = context.WithValue(ctx, ctxStartTime, start)
	}

	//---

	trace, ok := ctx.Value(CtxTrace).(*Trace)
	if !ok {
		trace = newTraceWithStart(start)
		ctx = context.WithValue(ctx, CtxTrace, trace)
		Log.Debugf("New query started with Trace ID: %s", trace.ShortID())
	}

	trace.Iterations.Add(1)

	//---

	// counter tracts the number of iterations we've seen of the main query loop - the one at the end of this function.
	// Its value persists across all call to resolver.exchange(), for a given query.
	// Its job is to detect/prevent infinite loops.
	counter, ok := ctx.Value(ctxSessionQueries).(*atomic.Uint32)
	if !ok {
		counter = new(atomic.Uint32)
		ctx = context.WithValue(ctx, ctxSessionQueries, counter)
	}

	//----------------------------------------------------------------------------
	// We setup the DNSSEC Authenticator

	// If the DO flag is set, we create a DNSSEC Authenticator.
	// With CD (Checking Disabled) set, the client does its own validation (RFC 4035 §3.2.2),
	// so we skip it: no AD bit and no SERVFAIL for bogus data.
	var auth *authenticator
	if isSetDO(qmsg) && !qmsg.CheckingDisabled {
		auth = newAuthenticator(ctx, qmsg.Question[0], resolver.config, resolver.fetchDS)
		defer auth.close()
	}

	//----------------------------------------------------------------------------
	// We determine what zones we already know about for the QName

	// Returns a list zones that make up the QName that we already have nameservers for.
	// Items are only included is we have a valid chain from leaf to root.
	// They are ordered most specific (i.e. longest FQDN), to shortest.
	// The last element will always be the root (.).
	knownZones := resolver.zones.getZoneList(qmsg.Question[0].Name)

	// A DS RRset lives in the parent zone (RFC 4035 §3.1.4.1). If the QName is the apex
	// of a zone we already know, we must not ask that (child) zone: it would answer with
	// a NODATA from its own apex. Start from the parent instead.
	if qmsg.Question[0].Qtype == dns.TypeDS && len(knownZones) > 1 &&
		canonicalName(knownZones[0].name()) == canonicalName(qmsg.Question[0].Name) {
		knownZones = knownZones[1:]
	}

	if auth != nil {
		// Lookup the DNSSEC details for these zones.
		// We don't do this lookup for the root, thus len()-1.
		for i := 0; i < len(knownZones)-1; i++ {
			// We never look directly at the first zone.
			z := knownZones[i+1]
			dsName := knownZones[i].name()
			auth.addDelegationSignerLink(z, dsName, resolver.config.udpsize)
		}
	}

	//----------------------------------------------------------------------------
	// We iterate through the QName labels, exchanging the question with each zone.

	d := newDomain(qmsg.Question[0].Name)

	// Wind past all the zones that we already know about (if any).
	if err := d.windTo(knownZones[0].name()); err != nil {
		return newResponseError(err)
	}

	var response *Response

	// We track the last zone, as that's were we pass the query for the next label.
	var z zone = knownZones[0]

	for ; d.more(); d.next() {
		// Stop as soon as the caller gives up (client went away, or the overall deadline passed).
		if err := ctx.Err(); err != nil {
			return newResponseError(fmt.Errorf("%w: %w", ErrUnableToResolveAnswer, err))
		}

		if counter.Add(1) > resolver.config.maxQueriesPerRequest {
			return newResponseError(fmt.Errorf("%w. value is currently set to: %d", ErrMaxQueriesPerRequestReached, resolver.config.maxQueriesPerRequest))
		}

		c := d.current()
		if next := resolver.zones.get(c); next != nil && !d.last() {
			// If we already know the zone, we don't need to resolve it.
			// So as long as we're not trying to resolve the actually QName (i.e. the last part of the domain)
			// Then we can continue.
			z = next
			continue
		}

		z, response = resolver.funcs.resolveLabel(ctx, &d, z, qmsg, auth)

		if response != nil {
			Log.Debugf("counter at end of exchange for iteration %d is %d", trace.Iterations.Load(), counter.Load())
			return response
		}
	}

	return newResponseError(ErrUnableToResolveAnswer)
}

func (resolver *Resolver) resolveLabel(ctx context.Context, d *domain, z zone, qmsg *dns.Msg, auth *authenticator) (zone, *Response) {
	if z == nil {
		// We must have a zone passed.
		return nil, newResponseError(fmt.Errorf("%w: zone cannot be nil", ErrInternalError))
	}

	if auth != nil {
		// If we're going to need the DNSKEY, we can pre-fetch it.
		go z.dnskeys(ctx)
	}

	response := z.exchange(ctx, qmsg)

	if response.HasError() {
		return nil, response
	}

	if response.IsEmpty() {
		return nil, newResponseError(fmt.Errorf("%w - without an error. mysterious", ErrEmptyResponse))
	}

	//---

	z = resolver.funcs.checkForMissingZones(ctx, d, z, response.Msg, auth)

	//---

	if auth != nil {
		auth.addResponse(z, response.Msg)
	}

	if len(response.Msg.Answer) == 0 && recordsOfTypeExist(response.Msg.Ns, dns.TypeNS) && !recordsOfTypeExist(response.Msg.Ns, dns.TypeSOA) {
		return resolver.funcs.processDelegation(ctx, z, response.Msg)
	}

	response.zone = z.name()
	response = resolver.funcs.finaliseResponse(ctx, auth, qmsg, response)
	return nil, response

}

// recordsSignedOutsideZone reports whether any RRSIG in rr was made by a zone
// other than zoneName.
func recordsSignedOutsideZone(rr []dns.RR, zoneName string) bool {
	zoneName = dns.CanonicalName(zoneName)
	for _, record := range rr {
		if sig, ok := record.(*dns.RRSIG); ok && dns.CanonicalName(sig.SignerName) != zoneName {
			return true
		}
	}
	return false
}

func (resolver *Resolver) checkForMissingZones(ctx context.Context, d *domain, z zone, rmsg *dns.Msg, auth *authenticator) zone {

	// records := append(rmsg.Ns, rmsg.Answer...)
	var records []dns.RR
	if len(rmsg.Answer) > 0 {
		records = rmsg.Answer
	} else {
		records = rmsg.Ns
	}
	if len(records) == 0 {
		return z
	}

	// We're trying to best-effort optimise here, so we'll just pick one `nextRecordsOwner`.
	// The best options is:
	// 	1 - A child of the current zone; and
	//	2 - Has the largest label count.

	// TODO: ignore DOE records below?

	nextRecordsOwner := "."
	for _, record := range records {
		option := record.Header().Name
		if nextRecordsOwner != option && dns.IsSubDomain(z.name(), option) && dns.CountLabel(option) > dns.CountLabel(nextRecordsOwner) {
			nextRecordsOwner = option
		}
	}

	// Then no options could be found.
	if nextRecordsOwner == "." {
		return z
	}

	// The record owner may equal the current label without being the current
	// zone itself: the answer can then be signed by a child zone we have not
	// discovered yet (parent and child sharing nameservers means no referral
	// was returned, so d.gap() below is empty). If the records are signed by
	// such a zone, probe for its SOA; if the name is a zone cut, register the
	// zone and fetch its DS so the response can be validated.
	if dns.CanonicalName(nextRecordsOwner) == dns.CanonicalName(d.current()) &&
		dns.CanonicalName(nextRecordsOwner) != dns.CanonicalName(z.name()) &&
		recordsSignedOutsideZone(records, z.name()) {
		if soa, err := z.soa(ctx, nextRecordsOwner); err == nil && soa != nil {
			newZone := z.clone(nextRecordsOwner, z.name())
			if auth != nil {
				auth.addDelegationSignerLink(z, newZone.name(), resolver.config.udpsize)
			}
			resolver.zones.add(newZone)
			z = newZone
		}
	}

	// d.current() here is the domain we're expecting.
	// So if it's not what we get, we expect it to be included in the missing zones slice.

	missingZoneNames := d.gap(nextRecordsOwner)
	for _, missingDomain := range missingZoneNames {

		soa, err := z.soa(ctx, missingDomain)

		// If a SOA was found, then the missingDomain is its own zone.
		if err == nil && soa != nil {

			newZone := z.clone(missingDomain, z.name())

			if auth != nil {
				auth.addDelegationSignerLink(z, newZone.name(), resolver.config.udpsize)
			}

			resolver.zones.add(newZone)
			z = newZone

		}

		// We skip over these missing domains in our lookup loop.
		d.next()
	}

	return z
}

func (resolver *Resolver) processDelegation(ctx context.Context, z zone, rmsg *dns.Msg) (zone, *Response) {
	// Otherwise - onwards to the next zone...
	nameservers := extractRecords[*dns.NS](rmsg.Ns)

	if len(nameservers) == 0 {
		return nil, &Response{
			Err: fmt.Errorf("%w in the response from zone [%s]", ErrNextNameserversNotFound, z.name()),
		}
	}

	nextZoneName := canonicalName(nameservers[0].Header().Name)

	if nextZoneName == z.name() || !dns.IsSubDomain(z.name(), nextZoneName) {
		return nil, &Response{
			Err: fmt.Errorf("%w: unexpected zone [%s] after [%s]", ErrNextNameserversNotFound, nextZoneName, z.name()),
		}
	}

	newZone, err := resolver.funcs.createZone(ctx, nextZoneName, z.name(), nameservers, rmsg.Extra, resolver.funcs.getExchanger(), resolver.config)
	if err != nil {
		return nil, newResponseError(err)
	}

	resolver.zones.add(newZone)

	return newZone, nil
}

// cacheValidationStatus maps a dnssec.AuthenticationResult to a
// cache.ValidationStatus. Unknown results are not recorded (ok == false).
func cacheValidationStatus(auth dnssec.AuthenticationResult) (cache.ValidationStatus, bool) {
	switch auth {
	case dnssec.Secure:
		return cache.Secure, true
	case dnssec.Insecure:
		return cache.Insecure, true
	case dnssec.Bogus:
		return cache.Bogus, true
	default:
		return cache.Indeterminate, false
	}
}

// cacheValidatedDS caches the DS responses that were validated as part of auth's chain
// of trust. They were fetched directly from the zones (DS prefetch, or a missing-DS
// fetch with checking disabled), so they never pass through finaliseResponse with their
// own validation status. Only responses with a secure link to the trust anchors are
// cached, as Secure; the response to the query itself (final) is cached by the caller.
func (resolver *Resolver) cacheValidatedDS(auth *authenticator, final *dns.Msg) {
	for _, vr := range auth.secureResponses() {
		if vr.Msg == nil || vr.Msg == final || len(vr.Msg.Question) == 0 || vr.Msg.Question[0].Qtype != dns.TypeDS {
			continue
		}
		if err := resolver.config.cache.Update(vr.Zone, vr.Msg.Question[0], vr.Msg, cache.Secure); err != nil {
			Log.Warningf("error trying to cache DS [%s] from zone [%s]: %v", vr.Msg.Question[0].Name, vr.Zone, err)
		}
	}
}

func (resolver *Resolver) finaliseResponse(ctx context.Context, auth *authenticator, qmsg *dns.Msg, response *Response) *Response {
	if auth != nil {
		authTime := time.Now()
		response.Auth, response.Doe, response.Err = auth.result()
		Log.Infof("DNSSEC took %s to return an answer of %s and DOE %s", time.Since(authTime), response.Auth.String(), response.Doe.String())

		/*
			   If the resolver accepts the RRset as authentic, the validator MUST
			   set the TTL of the RRSIG RR and each RR in the authenticated RRset to
			   a value no greater than the minimum of:
			   o  the RRset's TTL as received in the response;
			   o  the RRSIG RR's TTL as received in the response;
			   o  the value in the RRSIG RR's Original TTL field; and
			   o  the difference of the RRSIG RR's Signature Expiration time and the
				  current time.
		*/

		type rrtypeTTL struct {
			ttl   uint32
			found bool
		}

		// Cache the values so we don't need to recalculate them each time.
		ttls := make(map[uint16]rrtypeTTL)

		if response.Auth == dnssec.Secure {
			for _, rr := range response.Msg.Answer {
				rtypeTTL, found := ttls[rr.Header().Rrtype]

				if !found {
					ttl, found := auth.resultTTLAnswer(rr.Header().Rrtype)
					rtypeTTL = rrtypeTTL{ttl, found}
					ttls[rr.Header().Rrtype] = rtypeTTL
				}

				if rtypeTTL.found {
					rr.Header().Ttl = min(rtypeTTL.ttl, rr.Header().Ttl)
				}
			}

			clear(ttls)

			for _, rr := range response.Msg.Ns {
				rtypeTTL, found := ttls[rr.Header().Rrtype]

				if !found {
					ttl, found := auth.resultTTLAuthority(rr.Header().Rrtype)
					rtypeTTL = rrtypeTTL{ttl, found}
					ttls[rr.Header().Rrtype] = rtypeTTL
				}

				if rtypeTTL.found {
					rr.Header().Ttl = min(rtypeTTL.ttl, rr.Header().Ttl)
				}
			}
		}
	}

	//---

	// Cache the response once, now that validation is done. The validation
	// status is stored with the entries: Secure entries are served with the AD
	// bit, and a Bogus response evicts any existing entries instead of being
	// cached. When no validation was performed (no DO bit), entries are stored
	// as Indeterminate and are not served to DO queries.
	if resolver.config.cache != nil && response.Msg != nil && len(qmsg.Question) > 0 {
		status := cache.Indeterminate
		if s, ok := cacheValidationStatus(response.Auth); ok {
			status = s
		}
		rcodeCacheable := response.Msg.Rcode == dns.RcodeSuccess || response.Msg.Rcode == dns.RcodeNameError
		if status == cache.Bogus || (rcodeCacheable && !response.HasError()) {
			if err := resolver.config.cache.Update(response.zone, qmsg.Question[0], response.Msg, status); err != nil {
				Log.Warningf("error trying to update cache after validation: %v", err)
			}
		}
		if auth != nil {
			resolver.cacheValidatedDS(auth, response.Msg)
		}
	}

	//---

	// Follow any CNAME, if needed.
	if qmsg.Question[0].Qtype != dns.TypeCNAME && recordsOfTypeExist(response.Msg.Answer, dns.TypeCNAME) {
		// The results from this are added to `response.Msg`.
		err := resolver.funcs.cname(ctx, qmsg, response, resolver.funcs.getExchanger(), resolver.config.udpsize)
		if err != nil {
			return &Response{
				Err: err,
			}
		}
	}

	// We'll consider both of these 'normal' responses.
	if !(response.Msg.Rcode == dns.RcodeSuccess || response.Msg.Rcode == dns.RcodeNameError) {
		Log.Debugf("unsuccessful response code %s (%d)", RcodeToString(response.Msg.Rcode), response.Msg.Rcode)
		response.Err = fmt.Errorf("unsuccessful response code %s (%d)", RcodeToString(response.Msg.Rcode), response.Msg.Rcode)
	}

	//---

	if resolver.config.removeAuthoritySectionForPositiveAnswers && len(response.Msg.Answer) > 0 && !recordsOfTypeExist(response.Msg.Ns, dns.TypeSOA) {
		response.Msg.Ns = []dns.RR{}
	}

	if resolver.config.removeAdditionalSectionForPositiveAnswers && len(response.Msg.Answer) > 0 && !recordsOfTypeExist(response.Msg.Ns, dns.TypeSOA) {
		var opt *dns.OPT
		for _, extra := range response.Msg.Extra {
			if r, ok := extra.(*dns.OPT); ok {
				opt = r
				break
			}
		}

		if opt != nil {
			response.Msg.Extra = []dns.RR{opt}
		} else {
			response.Msg.Extra = []dns.RR{}
		}
	}

	dedup := make(map[string]dns.RR)
	if len(response.Msg.Answer) > 0 {
		response.Msg.Answer = dns.Dedup(response.Msg.Answer, dedup)
	}
	if len(response.Msg.Ns) > 0 {
		clear(dedup)
		response.Msg.Ns = dns.Dedup(response.Msg.Ns, dedup)
	}
	if len(response.Msg.Extra) > 0 {
		clear(dedup)
		response.Msg.Extra = dns.Dedup(response.Msg.Extra, dedup)
	}

	// AD is only set if this query was validated: never pass it on from upstream or the cache.
	response.Msg.AuthenticatedData = auth != nil && response.Auth == dnssec.Secure

	// If a validated response is Bogus, we return a Server Failure with all the response removed.
	if auth != nil && response.Auth == dnssec.Bogus {
		response.Msg.Rcode = dns.RcodeServerFailure
		if resolver.config.suppressBogusResponseSections {
			response.Msg.Answer = []dns.RR{}
			response.Msg.Ns = []dns.RR{}
			response.Msg.Extra = []dns.RR{}
		}
	}

	start, _ := ctx.Value(ctxStartTime).(time.Time)
	response.Duration = time.Since(start)
	return response
}
