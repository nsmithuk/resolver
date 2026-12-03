package dnssec

import (
	"context"
	"fmt"
	"slices"

	"github.com/miekg/dns"
)

func NewAuth(ctx context.Context, question dns.Question, opts ...Option) *Authenticator {
	cfg := DefaultConfig()
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Logger == nil {
		cfg.Logger = Log
	}

	// Function map. Allows overriding for testing.
	v := &verifier{
		verifyDNSKEYs:              verifyDNSKEYs,
		verifyRRSETs:               verifyRRSETs,
		validateDelegatingResponse: validateDelegatingResponse,
		validatePositiveResponse:   validatePositiveResponse,
		validateNegativeResponse:   validateNegativeResponse,
	}

	// We don't know at this point if the QName is the apex of a zone, or a label within a zone.
	// Both example.com and test.example.com and made up of 3 zones, so we expect 3 inputs for both.
	// So we +1 to the label count to allow for the former.
	// Note that this is the max items, as it's possible that each label isn't a separate zone.
	maxExpectedItems := dns.CountLabel(question.Name) + 1

	return &Authenticator{
		ctx:         ctx,
		question:    question,
		cfg:         cfg,
		inputBuffer: make([]*input, maxExpectedItems),
		results:     make([]*result, 0, maxExpectedItems),
		verify:      v.verify,
	}
}

// AddResponse receives incoming responses that'll make up the authentication chain.
// We expect one response per zone in the chain.
// Responses can be passed in nay order and will be buffered, if needed, so they will be processed in the correct order.
func (a *Authenticator) AddResponse(zone Zone, msg *dns.Msg) error {

	// The zone name must be an ancestor of the QName.
	if !dns.IsSubDomain(zone.Name(), a.question.Name) {
		return fmt.Errorf("%w: current zone:[%s] target qname:[%s]", ErrNotSubdomain, zone.Name(), a.question.Name)
	}

	// The current QName must be an ancestor of the target QName (or likely equal to).
	if !dns.IsSubDomain(msg.Question[0].Name, a.question.Name) {
		return fmt.Errorf("%w: current qname:[%s] target qname:[%s]", ErrNotSubdomain, zone.Name(), a.question.Name)
	}

	//---

	// We expect one response per zone. We can therefore order the responses by the zone's label count.

	name := zone.Name()
	position := dns.CountLabel(name)

	Log.Debugf("Adding response for zone [%s] in position %d with qname [%s] and type [%d]", name, position, msg.Question[0].Name, msg.Question[0].Qtype)

	// Ensure we are not passed more than one response for any given zone.
	if v := a.inputBuffer[position]; v != nil {
		return fmt.Errorf("%w: we already have a dnssec authenticator input for zone [%s]", ErrDuplicateInputForZone, name)
	}

	a.inputBuffer[position] = &input{zone: zone, msg: msg}

	// We try and process as many inputs as we can. Inputs must be processed in order: root -> leaf.
	// This essentially ensure that results are process in index order of the inputBuffer.
	// This works when there are no gaps in the input buffer, thus we're just making a best effort here.
	// A final check to ensure all inputs are actually processed with done when Result() is called.
	for ; a.inputBufferIdx < len(a.inputBuffer); a.inputBufferIdx++ {
		if a.inputBuffer[a.inputBufferIdx] == nil {
			break
		}

		in := a.inputBuffer[a.inputBufferIdx]

		err := a.processResponse(in.zone, in.msg)
		if err != nil {
			Log.Errorf("Error in processResponse: %v", err)
			return err
		}
	}

	return nil

}

// fetchMissingDS fetches the DS RRset for name from the parent side of its zone cut and adds
// it to the chain. If that response is itself signed by a zone we lack DS records for
// (several zones hosted on one server, e.g. uk. -> co.uk.), processResponse recurses
// into here again, walking down until the chain connects.
func (a *Authenticator) fetchMissingDS(name string) error {
	if a.cfg.DSFetcher == nil {
		return &MissingDSRecordError{name}
	}

	// Each fetch adds a zone strictly between the last DS owner and the signer, so we can
	// never need more lookups than there are labels in the QName.
	a.dsLookups++
	if a.dsLookups > len(a.inputBuffer) {
		return fmt.Errorf("%w: fetching DS for [%s]", ErrDSLookupLoop, name)
	}

	Log.Debugf("Fetching missing DS record for [%s]", name)
	zone, msg, err := a.cfg.DSFetcher(a.ctx, name)
	if err != nil {
		return fmt.Errorf("%w [%s]: %w", ErrUnableToFetchDSRecord, name, err)
	}
	if zone == nil || msg == nil || len(msg.Question) == 0 {
		return fmt.Errorf("%w [%s]: empty response", ErrUnableToFetchDSRecord, name)
	}
	// Parent-centric: the DS must come from a zone strictly above name.
	if !dns.IsSubDomain(zone.Name(), name) || namesEqual(zone.Name(), name) {
		return fmt.Errorf("%w [%s]: answered by zone [%s]", ErrDSFromChildZone, name, zone.Name())
	}

	return a.processResponse(zone, msg)
}

func (a *Authenticator) processResponse(zone Zone, msg *dns.Msg) error {

	var last *result
	if len(a.results) == 0 {
		last = &result{dsRecords: a.cfg.TrustAnchors}
	} else {
		last = a.results[len(a.results)-1]

		if !dns.IsSubDomain(last.zone.Name(), zone.Name()) {
			return fmt.Errorf("%w: last zone:[%s] current zone:[%s]", ErrNotSubdomain, last.zone.Name(), zone.Name())
		}

		if namesEqual(last.zone.Name(), zone.Name()) {
			return fmt.Errorf("%w: last result must be a child of the previous result; they cannot be the same. both are %s", ErrSameName, zone.Name())
		}
	}

	rrsigs := extractRecords[*dns.RRSIG](slices.Concat(msg.Answer, msg.Ns))

	if len(rrsigs) > 0 && len(last.dsRecords) > 0 {
		// TODO: Sense check that all values match?
		signerName := dns.CanonicalName(rrsigs[0].SignerName)
		lastDSOwner := dns.CanonicalName(last.dsRecords[0].Header().Name)

		if lastDSOwner != signerName {
			// The signer name must be an ancestor of the QName.
			if !dns.IsSubDomain(signerName, a.question.Name) {
				return fmt.Errorf("%w: signerName:[%s] target qname:[%s]", ErrNotSubdomain, signerName, a.question.Name)
			}

			/*
				If we encounter an error whereby a msg's SignerName is different to the zone we were expecting, it's
				*possible* that we encountered a situation where multiple zones are hosted on the same nameserver, resulting
				in one or more delegation response being 'skipped'. In that situation we need to get the missing DS records
				and see if we can stitch the chain back together.

				An example of this happening is with the co.uk. TLD.
				When we query uk. for example.co.uk, it does not delegate to co.uk., it goes straight to the nameservers for example.co.uk.
				But uk. and co.uk. both have their own DS records that make up the trust chain.
				So we need to go get the DS records for co.uk. ourselves.

			*/

			// We expect the SignerName of the latest RRSIG to be the Owner Name of the last DS record.
			// If it's not, we're missing one or more DS records between the two: fetch them,
			// add them to the chain, and re-try this response.
			if !dns.IsSubDomain(lastDSOwner, signerName) {
				// The signer is above the zone we have DS records for. Fetching won't help.
				return &MissingDSRecordError{signerName}
			}
			if err := a.fetchMissingDS(signerName); err != nil {
				return err
			}
			return a.processResponse(zone, msg)
		}
	}

	state, r, err := a.verify(a.ctx, zone, msg, last.dsRecords, a.cfg.RequireAllSignaturesValid)

	if err != nil {
		// Any errors here are for debugging only.
		Log.Debug(fmt.Errorf("error processing response: %w", err).Error())
		if r != nil {
			r.err = err
		}
	}

	if r != nil {
		a.results = append(a.results, r)

		if state == Unknown {
			// If we don't know by now, we fail-safe to Bogus.
			state = Bogus
		}
		r.state = state

	} else {
		return ErrUnknown
	}

	return nil
}
