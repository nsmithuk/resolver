package resolver

import (
	"github.com/miekg/dns"
	"github.com/mr-torgue/resolver-lib/cache"
)

type CacheInterface interface {
	// Get returns the cached response for qmsg, if it was recorded for zone.
	Get(qmsg *dns.Msg, zone string) (*dns.Msg, error)
	// Update inserts msg, as answered by zone, into the cache with the validation
	// status that was determined for it (Indeterminate when no validation was performed).
	// Entries are only returned to the zone that answered: the cache is keyed by name
	// and type, so otherwise a child zone's answer could be served as its parent's.
	// It is called once, after validation. A Bogus status evicts any existing
	// entries instead of caching: bogus data must never be served.
	Update(zone string, question dns.Question, msg *dns.Msg, status cache.ValidationStatus) error
}
