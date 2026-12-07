package resolver

import (
	"context"
	"crypto"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mr-torgue/resolver-lib/dnssec"
	"github.com/stretchr/testify/require"
)

// This file builds a small DNS hierarchy under the reserved .test TLD, served by
// in-process authoritative servers on loopback addresses:
//
//	.                      127.0.0.1
//	test.                  127.0.0.2
//	parent.test.           127.0.0.3
//	child.parent.test.     127.0.0.4  (signed)
//	insecure.parent.test.  127.0.0.5  (unsigned: an insecure delegation)
//
// Each server is authoritative for exactly one zone (like the testbed, where the
// location zones live on their own nameserver), so a DS query for a zone apex
// sent to the child returns a NODATA proof signed by the child.

type testZone struct {
	name   string
	ip     string
	key    *dns.DNSKEY
	priv   crypto.Signer
	rrs    map[string]map[uint16][]dns.RR // owner -> type -> rrset
	cuts   map[string]bool                // delegation points in this zone
	nsecs  []*dns.NSEC
	server *dns.Server

	dsQueries    atomic.Int32 // number of DS queries received
	dropDS       atomic.Bool  // fault injection: don't answer DS queries
	dropDSNoCD   atomic.Bool  // fault injection: only drop DS queries without CD (i.e. the DS prefetch)
	coreDNSStyle bool         // add apex NS to authority and glue to additional on answers
	unsigned     bool         // serve the zone without DNSSEC (an insecure delegation)
}

func newTestZone(t *testing.T, name, ip string) *testZone {
	t.Helper()
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: name, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     257,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
	}
	priv, err := key.Generate(256)
	require.NoError(t, err)
	z := &testZone{
		name: name,
		ip:   ip,
		key:  key,
		priv: priv.(crypto.Signer),
		rrs:  map[string]map[uint16][]dns.RR{},
		cuts: map[string]bool{},
	}
	z.add(key)
	z.add(&dns.SOA{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
		Ns:  "ns." + strings.TrimPrefix(name, "."), Mbox: "hostmaster.invalid.",
		Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 300,
	})
	return z
}

func (z *testZone) nsName() string {
	if z.name == "." {
		return "ns.root-servers.invalid."
	}
	return "ns." + z.name
}

func (z *testZone) add(rr dns.RR) {
	owner := dns.CanonicalName(rr.Header().Name)
	if z.rrs[owner] == nil {
		z.rrs[owner] = map[uint16][]dns.RR{}
	}
	z.rrs[owner][rr.Header().Rrtype] = append(z.rrs[owner][rr.Header().Rrtype], rr)
}

func (z *testZone) delegate(child *testZone) { z.delegateTTL(child, 3600) }

// delegateTTL delegates to child with the given TTL on the delegation NS and glue records.
func (z *testZone) delegateTTL(child *testZone, ttl uint32) {
	z.cuts[child.name] = true
	z.add(&dns.NS{Hdr: dns.RR_Header{Name: child.name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: ttl}, Ns: child.nsName()})
	if !child.unsigned {
		z.add(child.key.ToDS(dns.SHA256))
	}
	z.add(&dns.A{Hdr: dns.RR_Header{Name: child.nsName(), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP(child.ip)})
}

func (z *testZone) finalise() {
	// Apex NS + glue.
	z.add(&dns.NS{Hdr: dns.RR_Header{Name: z.name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 3600}, Ns: z.nsName()})
	z.add(&dns.A{Hdr: dns.RR_Header{Name: z.nsName(), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600}, A: net.ParseIP(z.ip)})

	// NSEC chain over authoritative names (glue below cuts is excluded).
	var owners []string
	for owner := range z.rrs {
		if z.belowCut(owner) {
			continue
		}
		owners = append(owners, owner)
	}
	sort.Slice(owners, func(i, j int) bool { return canonicalLess(owners[i], owners[j]) })
	for i, owner := range owners {
		next := owners[(i+1)%len(owners)]
		types := []uint16{dns.TypeNSEC, dns.TypeRRSIG}
		for tp := range z.rrs[owner] {
			types = append(types, tp)
		}
		sort.Slice(types, func(a, b int) bool { return types[a] < types[b] })
		n := &dns.NSEC{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300}, NextDomain: next, TypeBitMap: types}
		z.nsecs = append(z.nsecs, n)
	}
}

// belowCut reports whether name is strictly below a delegation point (i.e. glue).
func (z *testZone) belowCut(name string) bool {
	for cut := range z.cuts {
		if dns.IsSubDomain(cut, name) && dns.CanonicalName(cut) != dns.CanonicalName(name) {
			return true
		}
	}
	return false
}

func canonicalLess(a, b string) bool {
	la, lb := dns.SplitDomainName(a), dns.SplitDomainName(b)
	for i, j := len(la)-1, len(lb)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		x, y := strings.ToLower(la[i]), strings.ToLower(lb[j])
		if x != y {
			return x < y
		}
	}
	return len(la) < len(lb)
}

func (z *testZone) sign(rrset []dns.RR) []dns.RR {
	if len(rrset) == 0 {
		return nil
	}
	if z.unsigned {
		return rrset
	}
	h := rrset[0].Header()
	sig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: h.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: h.Ttl},
		TypeCovered: h.Rrtype,
		Algorithm:   z.key.Algorithm,
		Labels:      uint8(dns.CountLabel(strings.TrimPrefix(h.Name, "*."))), // the wildcard label is not counted
		OrigTtl:     h.Ttl,
		Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()),
		Inception:   uint32(time.Now().Add(-time.Hour).Unix()),
		KeyTag:      z.key.KeyTag(),
		SignerName:  z.name,
	}
	if err := sig.Sign(z.priv, rrset); err != nil {
		panic(err)
	}
	return append(append([]dns.RR{}, rrset...), sig)
}

func (z *testZone) nsecFor(name string) *dns.NSEC {
	name = dns.CanonicalName(name)
	for _, n := range z.nsecs {
		if dns.CanonicalName(n.Hdr.Name) == name {
			return n
		}
	}
	// covering NSEC
	var best *dns.NSEC
	for _, n := range z.nsecs {
		if canonicalLess(n.Hdr.Name, name) {
			best = n
		}
	}
	if best == nil {
		best = z.nsecs[len(z.nsecs)-1]
	}
	return best
}

func (z *testZone) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	q := r.Question[0]
	qname := dns.CanonicalName(q.Name)
	if q.Qtype == dns.TypeDS {
		z.dsQueries.Add(1)
	}
	if q.Qtype == dns.TypeDS && (z.dropDS.Load() || (z.dropDSNoCD.Load() && !r.CheckingDisabled)) {
		return // simulate packet loss / timeout
	}
	do := r.IsEdns0() != nil && r.IsEdns0().Do()
	add := func(section *[]dns.RR, rrset []dns.RR) {
		if do {
			*section = append(*section, z.sign(rrset)...)
		} else {
			*section = append(*section, rrset...)
		}
	}
	defer func() {
		if r.IsEdns0() != nil {
			m.SetEdns0(4096, do)
		}
		_ = w.WriteMsg(m)
	}()

	// Referral (DS at a cut is answered by the parent).
	for cut := range z.cuts {
		if dns.IsSubDomain(cut, qname) && !(qname == cut && q.Qtype == dns.TypeDS) {
			m.Authoritative = false
			m.Ns = append(m.Ns, z.rrs[cut][dns.TypeNS]...)
			if do {
				if ds := z.rrs[cut][dns.TypeDS]; len(ds) > 0 {
					m.Ns = append(m.Ns, z.sign(ds)...)
				} else {
					m.Ns = append(m.Ns, z.sign([]dns.RR{z.nsecFor(cut)})...) // proof of an insecure delegation
				}
			}
			for _, ns := range z.rrs[cut][dns.TypeNS] {
				m.Extra = append(m.Extra, z.rrs[dns.CanonicalName(ns.(*dns.NS).Ns)][dns.TypeA]...)
			}
			return
		}
	}

	if set, ok := z.rrs[qname]; ok {
		if rrset, ok := set[q.Qtype]; ok {
			add(&m.Answer, rrset)
			if z.coreDNSStyle {
				add(&m.Ns, z.rrs[z.name][dns.TypeNS])
				m.Extra = append(m.Extra, z.rrs[z.nsName()][dns.TypeA]...) // glue is never signed
			}
			return
		}
		// NODATA
		add(&m.Ns, z.rrs[z.name][dns.TypeSOA])
		add(&m.Ns, []dns.RR{z.nsecFor(qname)})
		return
	}

	// Wildcard: synthesise the answer from *.<zone>, with an NSEC proving that qname
	// itself does not exist (RFC 4035 §3.1.3.3).
	if rrset, ok := z.rrs["*."+z.name][q.Qtype]; ok && dns.IsSubDomain(z.name, qname) {
		signed := rrset
		if do {
			signed = z.sign(rrset)
		}
		for _, rr := range signed {
			rr = dns.Copy(rr)
			rr.Header().Name = qname
			m.Answer = append(m.Answer, rr)
		}
		if do {
			add(&m.Ns, []dns.RR{z.nsecFor(qname)})
		}
		return
	}

	m.Rcode = dns.RcodeNameError
	add(&m.Ns, z.rrs[z.name][dns.TypeSOA])
	add(&m.Ns, []dns.RR{z.nsecFor(qname)})
	if apex := z.nsecFor(z.name); apex != z.nsecFor(qname) {
		add(&m.Ns, []dns.RR{apex})
	}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	for i := 0; i < 20; i++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		port := pc.LocalAddr().(*net.UDPAddr).Port
		pc.Close()
		ok := true
		for _, ip := range []string{"127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"} {
			c, err := net.ListenPacket("udp", fmt.Sprintf("%s:%d", ip, port))
			if err != nil {
				ok = false
				break
			}
			c.Close()
		}
		if ok {
			return port
		}
	}
	t.Skip("could not find a free port on 127.0.0.1-5")
	return 0
}

// startTestHierarchy starts the four authoritative servers and returns a resolver
// pointed at them.
func startTestHierarchy(t *testing.T, opts ...Option) (*Resolver, map[string]*testZone) {
	return startTestHierarchyTTL(t, 3600, 3600, opts...)
}

// startTestHierarchyTTL is startTestHierarchy with custom TTLs on the delegations
// test. -> parent.test. and parent.test. -> child.parent.test. (and insecure.parent.test.)
func startTestHierarchyTTL(t *testing.T, parentNSTTL, childNSTTL uint32, opts ...Option) (*Resolver, map[string]*testZone) {
	t.Helper()

	root := newTestZone(t, ".", "127.0.0.1")
	tld := newTestZone(t, "test.", "127.0.0.2")
	parent := newTestZone(t, "parent.test.", "127.0.0.3")
	child := newTestZone(t, "child.parent.test.", "127.0.0.4")
	insecure := newTestZone(t, "insecure.parent.test.", "127.0.0.5") // unsigned, like the testbed's NA zones
	insecure.unsigned = true
	delete(insecure.rrs[insecure.name], dns.TypeDNSKEY)

	root.delegate(tld)
	tld.delegateTTL(parent, parentNSTTL)
	parent.delegateTTL(child, childNSTTL)
	parent.delegateTTL(insecure, childNSTTL)
	insecure.add(&dns.A{Hdr: dns.RR_Header{Name: "www." + insecure.name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("192.0.2.2")})
	for _, l := range []string{"www", "www2", "www3", "*"} {
		child.add(&dns.A{Hdr: dns.RR_Header{Name: l + "." + child.name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("192.0.2.1")})
	}
	zones := map[string]*testZone{".": root, "test.": tld, "parent.test.": parent, child.name: child, insecure.name: insecure}
	for _, z := range zones {
		z.finalise()
	}

	port := freeUDPPort(t)
	for _, z := range zones {
		for _, netw := range []string{"udp", "tcp"} {
			var wg sync.WaitGroup
			wg.Add(1)
			srv := &dns.Server{Addr: fmt.Sprintf("%s:%d", z.ip, port), Net: netw, Handler: z, NotifyStartedFunc: wg.Done}
			go func() { _ = srv.ListenAndServe() }()
			wg.Wait()
			t.Cleanup(func() { _ = srv.Shutdown() })
		}
	}

	// Root hints + trust anchor files.
	dir := t.TempDir()
	hints := fmt.Sprintf(".\t3600000\tNS\t%s\n%s\t3600000\tA\t%s\n", root.nsName(), root.nsName(), root.ip)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "named.root"), []byte(hints), 0o644))
	ds := root.key.ToDS(dns.SHA256)
	anchors := fmt.Sprintf(`<TrustAnchor id="test" source="test"><Zone>.</Zone>
<KeyDigest id="k" validFrom="2000-01-01T00:00:00+00:00"><KeyTag>%d</KeyTag><Algorithm>%d</Algorithm><DigestType>%d</DigestType><Digest>%s</Digest></KeyDigest></TrustAnchor>`,
		ds.KeyTag, ds.Algorithm, ds.DigestType, strings.ToUpper(ds.Digest))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "anchors.xml"), []byte(anchors), 0o644))

	opts = append([]Option{
		WithCustomRoot(filepath.Join(dir, "named.root"), filepath.Join(dir, "anchors.xml")),
		WithDNSPort(port),
		WithClients("udp", "tcp"),
		WithCache(1000),
		WithTimeouts(time.Second, time.Second, time.Second, time.Second),
	}, opts...)
	r := NewResolver(ConfigBuilder(opts...))
	return r, zones
}

func dsTestQuery(name string, qtype uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	q.SetEdns0(1232, true)
	return q
}

// Sanity: the hierarchy validates as Secure on a cold and on a warm resolver.
func TestIntegration_SecureChain(t *testing.T) {
	r, _ := startTestHierarchy(t)
	ctx := context.Background()

	resp := r.Exchange(ctx, dsTestQuery("www.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)

	// Warm: zones are now known, DS records are fetched via addDelegationSignerLink.
	resp = r.Exchange(ctx, dsTestQuery("www2.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)
}

// A DS query for a zone apex must be answered by the parent, even when the
// child zone is already known to the resolver (RFC 4035 §3.1.4.1 / RFC 4033 §5).
func TestIntegration_DSQueryForKnownZoneGoesToParent(t *testing.T) {
	r, zones := startTestHierarchy(t)
	ctx := context.Background()
	child := zones["child.parent.test."]

	// Learn the child zone.
	resp := r.Exchange(ctx, dsTestQuery("www.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)

	resp = r.Exchange(ctx, dsTestQuery(child.name, dns.TypeDS))
	require.NoError(t, resp.Err)
	require.Equal(t, dns.RcodeSuccess, resp.Msg.Rcode)
	require.True(t, recordsOfTypeExist(resp.Msg.Answer, dns.TypeDS), "expected the DS RRset from the parent, got:\n%s", resp.Msg)
	require.Equal(t, dnssec.Secure, resp.Auth)
}

// Reproduces: "resolver failed: missing DS record: child.parent.test."
// After someone asks for the DS of a known zone, all later DNSSEC queries for
// names in that zone fail until the cache entry expires (or a restart).
func TestIntegration_DSQueryDoesNotPoisonValidation(t *testing.T) {
	r, zones := startTestHierarchy(t)
	ctx := context.Background()
	child := zones["child.parent.test."]

	resp := r.Exchange(ctx, dsTestQuery("www.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)

	_ = r.Exchange(ctx, dsTestQuery(child.name, dns.TypeDS))

	resp = r.Exchange(ctx, dsTestQuery("www3.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)
}

// A lost DS prefetch (timeout, packet loss) on the warm path used to leave a gap in the
// chain that surfaced as "missing DS record". The authenticator now re-fetches it.
func TestIntegration_LostDSPrefetchIsRepaired(t *testing.T) {
	r, zones := startTestHierarchy(t, WithTimeouts(200*time.Millisecond, 200*time.Millisecond, time.Second, time.Second))
	ctx := context.Background()
	parent := zones["parent.test."]

	resp := r.Exchange(ctx, dsTestQuery("www.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)

	parent.dropDSNoCD.Store(true) // the prefetch is lost, the re-fetch gets through
	resp = r.Exchange(ctx, dsTestQuery("www2.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)
}

// If the DS can't be fetched at all, the error must say so (and not stick).
func TestIntegration_UnreachableDSReportsCause(t *testing.T) {
	r, zones := startTestHierarchy(t, WithTimeouts(200*time.Millisecond, 200*time.Millisecond, time.Second, time.Second))
	ctx := context.Background()
	parent := zones["parent.test."]

	resp := r.Exchange(ctx, dsTestQuery("www.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)

	parent.dropDS.Store(true)
	resp = r.Exchange(ctx, dsTestQuery("www2.child.parent.test.", dns.TypeA))
	require.ErrorIs(t, resp.Err, dnssec.ErrUnableToFetchDSRecord)
	require.NotEqual(t, dnssec.Secure, resp.Auth)

	parent.dropDS.Store(false)
	resp = r.Exchange(ctx, dsTestQuery("www3.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)
}

// Several missing links (e.g. uk. answering for co.uk. and example.co.uk. without
// referrals): the fetch recurses until the chain connects to a trusted DS.
func TestIntegration_MissingDSFetchRecurses(t *testing.T) {
	r, zones := startTestHierarchy(t)
	ctx := context.Background()

	// Learn all zones.
	resp := r.Exchange(ctx, dsTestQuery("www.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)

	get := func(name string, qtype uint16, z *testZone) *dns.Msg {
		c := new(dns.Client)
		port := r.config.dnsPort
		m, _, err := c.Exchange(dsTestQuery(name, qtype), net.JoinHostPort(z.ip, port))
		require.NoError(t, err)
		return m
	}

	q := dns.Question{Name: "www.child.parent.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	a := dnssec.NewAuth(ctx, q, dnssec.WithTrustAnchors(r.config.trustAnchors), dnssec.WithDSFetcher(r.fetchDS))
	wrap := func(name string) dnssec.Zone { return &authZoneWrapper{ctx: ctx, zone: r.zones.get(name)} }

	// Only the root's DS for test. and the final answer: test.->parent and parent->child are missing.
	require.NoError(t, a.AddResponse(wrap("."), get("test.", dns.TypeDS, zones["."])))
	require.NoError(t, a.AddResponse(wrap("child.parent.test."), get(q.Name, dns.TypeA, zones["child.parent.test."])))

	state, _, err := a.Result()
	require.NoError(t, err)
	require.Equal(t, dnssec.Secure, state)
}

// CoreDNS adds the zone's NS RRset and unsigned glue to positive answers. The
// unsigned glue must not end up in the cache as Secure data.
func TestIntegration_UnsignedGlueNotCachedAsSecure(t *testing.T) {
	r, zones := startTestHierarchy(t)
	ctx := context.Background()
	child := zones["child.parent.test."]
	child.coreDNSStyle = true

	resp := r.Exchange(ctx, dsTestQuery("www.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)

	resp = r.Exchange(ctx, dsTestQuery(child.nsName(), dns.TypeA))
	require.NoError(t, resp.Err, "query for the nameserver name failed after its glue was cached")
	require.Equal(t, dnssec.Secure, resp.Auth)
	require.True(t, recordsOfTypeExist(resp.Msg.Answer, dns.TypeRRSIG))
}

// A cancelled context stops resolution instead of running to completion.
func TestIntegration_ContextCancelled(t *testing.T) {
	r, _ := startTestHierarchy(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	resp := r.Exchange(ctx, dsTestQuery("www.child.parent.test.", dns.TypeA))
	require.ErrorIs(t, resp.Err, context.Canceled)
}

// The parent's delegation (parent.test. NS, TTL 1s) expires while the child zone
// (child.parent.test.) is still cached. The next query re-learns parent.test.
// from test., then skips straight to the cached child zone, so parent.test. never hands
// out the child's DS.
func TestIntegration_ParentZoneExpiresBeforeChild(t *testing.T) {
	r, _ := startTestHierarchyTTL(t, 1, 3600)
	ctx := context.Background()

	resp := r.Exchange(ctx, dsTestQuery("www.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)

	time.Sleep(2100 * time.Millisecond) // parent.test. expires, child.parent.test. does not

	resp = r.Exchange(ctx, dsTestQuery("www2.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)
}

// The child's delegation (child.parent.test. NS, TTL 1s) expires while its
// answer (TTL 300s) is still cached. The next query for the same name is sent to the
// parent zone parent.test., expecting a referral, but the cache returns the child's
// signed answer, which then gets attributed to parent.test.
// Old code: "missing DS record"; v1.1.2: "domain names are the same ... parent.test.".
func TestIntegration_ChildZoneExpiresBeforeCachedAnswer(t *testing.T) {
	r, _ := startTestHierarchyTTL(t, 3600, 1)
	ctx := context.Background()

	resp := r.Exchange(ctx, dsTestQuery("www.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)

	time.Sleep(2100 * time.Millisecond) // the child zone expires, its answer stays cached

	resp = r.Exchange(ctx, dsTestQuery("www.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)
}

// Same as above, for an unsigned (insecure) child zone: its cached answer carries no
// signatures, so "signed by another zone" can't catch it.
func TestIntegration_UnsignedChildZoneExpiresBeforeCachedAnswer(t *testing.T) {
	r, _ := startTestHierarchyTTL(t, 3600, 1)
	ctx := context.Background()

	resp := r.Exchange(ctx, dsTestQuery("www.insecure.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Insecure, resp.Auth)

	time.Sleep(2100 * time.Millisecond) // the insecure zone expires, its answer stays cached

	resp = r.Exchange(ctx, dsTestQuery("www.insecure.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Insecure, resp.Auth)
	require.Equal(t, dns.RcodeSuccess, resp.Msg.Rcode)
}

// A wildcard answer is only valid together with the NSEC proof that the exact name
// does not exist. Asking the same wildcard name twice must also validate the second
// time, when the answer comes from the cache.
func TestIntegration_WildcardAnswerFromCache(t *testing.T) {
	r, _ := startTestHierarchy(t)
	ctx := context.Background()

	for i := 1; i <= 2; i++ {
		resp := r.Exchange(ctx, dsTestQuery("doesanysubdomainwork.child.parent.test.", dns.TypeA))
		require.NoError(t, resp.Err, "query %d", i)
		require.Equal(t, dnssec.Secure, resp.Auth, "query %d", i)
		require.True(t, recordsOfTypeExist(resp.Msg.Answer, dns.TypeA), "query %d", i)
	}
}

// DS records fetched while validating a chain (the DS prefetch on the warm path) are
// cached as Secure, under the parent zone that served them: a second query for a name
// in the same zone does not ask the parent for the DS again.
func TestIntegration_ValidatedDSIsCached(t *testing.T) {
	r, zones := startTestHierarchy(t)
	ctx := context.Background()
	parent := zones["parent.test."]
	child := zones["child.parent.test."]

	resp := r.Exchange(ctx, dsTestQuery("www.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)

	// Warm path: the child's DS is prefetched from parent.test. and validated.
	resp = r.Exchange(ctx, dsTestQuery("www2.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)

	cached, err := r.config.cache.Get(dsTestQuery(child.name, dns.TypeDS), parent.name)
	require.NoError(t, err, "the validated DS RRset should be in the cache")
	require.True(t, cached.AuthenticatedData, "the DS RRset should be cached as Secure")
	require.True(t, recordsOfTypeExist(cached.Answer, dns.TypeDS))
	require.True(t, recordsOfTypeExist(cached.Answer, dns.TypeRRSIG))

	// It is only served for the zone that answered it.
	_, err = r.config.cache.Get(dsTestQuery(child.name, dns.TypeDS), child.name)
	require.Error(t, err)

	parent.dsQueries.Store(0)
	resp = r.Exchange(ctx, dsTestQuery("www3.child.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)
	require.Zero(t, parent.dsQueries.Load(), "the DS should have come from the cache")
}

// The proof that an insecure delegation has no DS is cached as Secure as well, and
// still yields Insecure for names below it.
func TestIntegration_ValidatedDSDenialIsCached(t *testing.T) {
	r, zones := startTestHierarchy(t)
	ctx := context.Background()
	parent := zones["parent.test."]
	insecure := zones["insecure.parent.test."]

	for i := 1; i <= 2; i++ {
		resp := r.Exchange(ctx, dsTestQuery(fmt.Sprintf("www%d.insecure.parent.test.", i), dns.TypeA))
		require.NoError(t, resp.Err)
		require.Equal(t, dnssec.Insecure, resp.Auth)
	}

	cached, err := r.config.cache.Get(dsTestQuery(insecure.name, dns.TypeDS), parent.name)
	require.NoError(t, err, "the validated DS denial should be in the cache")
	require.True(t, cached.AuthenticatedData)
	require.False(t, recordsOfTypeExist(cached.Answer, dns.TypeDS))
	require.True(t, recordsOfTypeExist(cached.Ns, dns.TypeNSEC))

	parent.dsQueries.Store(0)
	resp := r.Exchange(ctx, dsTestQuery("www3.insecure.parent.test.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Insecure, resp.Auth)
	require.Zero(t, parent.dsQueries.Load(), "the DS denial should have come from the cache")
}

// A query without DNSSEC validation (no DO bit) must not put anything in the cache as
// Secure: DS responses are only cached once they have been validated.
func TestIntegration_UnvalidatedDSNotCachedAsSecure(t *testing.T) {
	r, zones := startTestHierarchy(t)
	ctx := context.Background()
	parent := zones["parent.test."]
	child := zones["child.parent.test."]

	for i := 1; i <= 2; i++ {
		q := new(dns.Msg)
		q.SetQuestion(fmt.Sprintf("www%d.child.parent.test.", i), dns.TypeA)
		resp := r.Exchange(ctx, q)
		require.NoError(t, resp.Err)
	}

	_, err := r.config.cache.Get(dsTestQuery(child.name, dns.TypeDS), parent.name)
	require.Error(t, err)
}
