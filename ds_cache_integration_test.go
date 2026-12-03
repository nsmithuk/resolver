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

// This file builds a small, fully signed DNS hierarchy served by in-process
// authoritative servers on loopback addresses:
//
//	.                              127.0.0.1
//	au.                            127.0.0.2
//	hydra-dns.au.                  127.0.0.3
//	falcon512-sydney.hydra-dns.au. 127.0.0.4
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

	dropDS       atomic.Bool // fault injection: don't answer DS queries
	dropDSNoCD   atomic.Bool // fault injection: only drop DS queries without CD (i.e. the DS prefetch)
	coreDNSStyle bool        // add apex NS to authority and glue to additional on answers
	unsigned     bool        // serve the zone without DNSSEC (an insecure delegation)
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
		return "ns.root-servers.test."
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
		Labels:      uint8(dns.CountLabel(h.Name)),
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
	t.Skip("could not find a free port on 127.0.0.1-4")
	return 0
}

// startTestHierarchy starts the four authoritative servers and returns a resolver
// pointed at them.
func startTestHierarchy(t *testing.T, opts ...Option) (*Resolver, map[string]*testZone) {
	return startTestHierarchyTTL(t, 3600, 3600, opts...)
}

// startTestHierarchyTTL is startTestHierarchy with custom TTLs on the delegations
// au. -> hydra-dns.au. and hydra-dns.au. -> falcon512-sydney.hydra-dns.au.
func startTestHierarchyTTL(t *testing.T, hydraNSTTL, falconNSTTL uint32, opts ...Option) (*Resolver, map[string]*testZone) {
	t.Helper()

	root := newTestZone(t, ".", "127.0.0.1")
	au := newTestZone(t, "au.", "127.0.0.2")
	hydra := newTestZone(t, "hydra-dns.au.", "127.0.0.3")
	falcon := newTestZone(t, "falcon512-sydney.hydra-dns.au.", "127.0.0.4")
	na := newTestZone(t, "na-sydney.hydra-dns.au.", "127.0.0.5") // unsigned, like the testbed's NA zone
	na.unsigned = true
	delete(na.rrs[na.name], dns.TypeDNSKEY)

	root.delegate(au)
	au.delegateTTL(hydra, hydraNSTTL)
	hydra.delegateTTL(falcon, falconNSTTL)
	hydra.delegateTTL(na, falconNSTTL)
	na.add(&dns.A{Hdr: dns.RR_Header{Name: "test." + na.name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("192.0.2.2")})
	for _, l := range []string{"test", "test2", "test3"} {
		falcon.add(&dns.A{Hdr: dns.RR_Header{Name: l + "." + falcon.name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("192.0.2.1")})
	}
	zones := map[string]*testZone{".": root, "au.": au, "hydra-dns.au.": hydra, falcon.name: falcon, na.name: na}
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

	resp := r.Exchange(ctx, dsTestQuery("test.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)

	// Warm: zones are now known, DS records are fetched via addDelegationSignerLink.
	resp = r.Exchange(ctx, dsTestQuery("test2.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)
}

// A DS query for a zone apex must be answered by the parent, even when the
// child zone is already known to the resolver (RFC 4035 §3.1.4.1 / RFC 4033 §5).
func TestIntegration_DSQueryForKnownZoneGoesToParent(t *testing.T) {
	r, zones := startTestHierarchy(t)
	ctx := context.Background()
	falcon := zones["falcon512-sydney.hydra-dns.au."]

	// Learn the falcon zone.
	resp := r.Exchange(ctx, dsTestQuery("test.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)

	resp = r.Exchange(ctx, dsTestQuery(falcon.name, dns.TypeDS))
	require.NoError(t, resp.Err)
	require.Equal(t, dns.RcodeSuccess, resp.Msg.Rcode)
	require.True(t, recordsOfTypeExist(resp.Msg.Answer, dns.TypeDS), "expected the DS RRset from the parent, got:\n%s", resp.Msg)
	require.Equal(t, dnssec.Secure, resp.Auth)
}

// Reproduces: "resolver failed: missing DS record: falcon512-sydney.hydra-dns.au."
// After someone asks for the DS of a known zone, all later DNSSEC queries for
// names in that zone fail until the cache entry expires (or a restart).
func TestIntegration_DSQueryDoesNotPoisonValidation(t *testing.T) {
	r, zones := startTestHierarchy(t)
	ctx := context.Background()
	falcon := zones["falcon512-sydney.hydra-dns.au."]

	resp := r.Exchange(ctx, dsTestQuery("test.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)

	_ = r.Exchange(ctx, dsTestQuery(falcon.name, dns.TypeDS))

	resp = r.Exchange(ctx, dsTestQuery("test3.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)
}

// A lost DS prefetch (timeout, packet loss) on the warm path used to leave a gap in the
// chain that surfaced as "missing DS record". The authenticator now re-fetches it.
func TestIntegration_LostDSPrefetchIsRepaired(t *testing.T) {
	r, zones := startTestHierarchy(t, WithTimeouts(200*time.Millisecond, 200*time.Millisecond, time.Second, time.Second))
	ctx := context.Background()
	hydra := zones["hydra-dns.au."]

	resp := r.Exchange(ctx, dsTestQuery("test.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)

	hydra.dropDSNoCD.Store(true) // the prefetch is lost, the re-fetch gets through
	resp = r.Exchange(ctx, dsTestQuery("test2.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)
}

// If the DS can't be fetched at all, the error must say so (and not stick).
func TestIntegration_UnreachableDSReportsCause(t *testing.T) {
	r, zones := startTestHierarchy(t, WithTimeouts(200*time.Millisecond, 200*time.Millisecond, time.Second, time.Second))
	ctx := context.Background()
	hydra := zones["hydra-dns.au."]

	resp := r.Exchange(ctx, dsTestQuery("test.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)

	hydra.dropDS.Store(true)
	resp = r.Exchange(ctx, dsTestQuery("test2.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.ErrorIs(t, resp.Err, dnssec.ErrUnableToFetchDSRecord)
	require.NotEqual(t, dnssec.Secure, resp.Auth)

	hydra.dropDS.Store(false)
	resp = r.Exchange(ctx, dsTestQuery("test3.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)
}

// Several missing links (e.g. uk. answering for co.uk. and example.co.uk. without
// referrals): the fetch recurses until the chain connects to a trusted DS.
func TestIntegration_MissingDSFetchRecurses(t *testing.T) {
	r, zones := startTestHierarchy(t)
	ctx := context.Background()

	// Learn all zones.
	resp := r.Exchange(ctx, dsTestQuery("test.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)

	get := func(name string, qtype uint16, z *testZone) *dns.Msg {
		c := new(dns.Client)
		port := r.config.dnsPort
		m, _, err := c.Exchange(dsTestQuery(name, qtype), net.JoinHostPort(z.ip, port))
		require.NoError(t, err)
		return m
	}

	q := dns.Question{Name: "test.falcon512-sydney.hydra-dns.au.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	a := dnssec.NewAuth(ctx, q, dnssec.WithTrustAnchors(r.config.trustAnchors), dnssec.WithDSFetcher(r.fetchDS))
	wrap := func(name string) dnssec.Zone { return &authZoneWrapper{ctx: ctx, zone: r.zones.get(name)} }

	// Only the root's DS for au. and the final answer: au.->hydra and hydra->falcon are missing.
	require.NoError(t, a.AddResponse(wrap("."), get("au.", dns.TypeDS, zones["."])))
	require.NoError(t, a.AddResponse(wrap("falcon512-sydney.hydra-dns.au."), get(q.Name, dns.TypeA, zones["falcon512-sydney.hydra-dns.au."])))

	state, _, err := a.Result()
	require.NoError(t, err)
	require.Equal(t, dnssec.Secure, state)
}

// CoreDNS adds the zone's NS RRset and unsigned glue to positive answers. The
// unsigned glue must not end up in the cache as Secure data.
func TestIntegration_UnsignedGlueNotCachedAsSecure(t *testing.T) {
	r, zones := startTestHierarchy(t)
	ctx := context.Background()
	falcon := zones["falcon512-sydney.hydra-dns.au."]
	falcon.coreDNSStyle = true

	resp := r.Exchange(ctx, dsTestQuery("test.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)

	resp = r.Exchange(ctx, dsTestQuery(falcon.nsName(), dns.TypeA))
	require.NoError(t, resp.Err, "query for the nameserver name failed after its glue was cached")
	require.Equal(t, dnssec.Secure, resp.Auth)
	require.True(t, recordsOfTypeExist(resp.Msg.Answer, dns.TypeRRSIG))
}

// A cancelled context stops resolution instead of running to completion.
func TestIntegration_ContextCancelled(t *testing.T) {
	r, _ := startTestHierarchy(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	resp := r.Exchange(ctx, dsTestQuery("test.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.ErrorIs(t, resp.Err, context.Canceled)
}

// The parent's delegation (hydra-dns.au. NS, TTL 1s) expires while the child zone
// (falcon512-sydney.hydra-dns.au.) is still cached. The next query re-learns hydra-dns.au.
// from au., then skips straight to the cached child zone, so hydra-dns.au. never hands
// out the child's DS.
func TestIntegration_ParentZoneExpiresBeforeChild(t *testing.T) {
	r, _ := startTestHierarchyTTL(t, 1, 3600)
	ctx := context.Background()

	resp := r.Exchange(ctx, dsTestQuery("test.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)

	time.Sleep(2100 * time.Millisecond) // hydra-dns.au. expires, falcon512-sydney.hydra-dns.au. does not

	resp = r.Exchange(ctx, dsTestQuery("test2.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)
}

// The child's delegation (falcon512-sydney.hydra-dns.au. NS, TTL 1s) expires while its
// answer (TTL 300s) is still cached. The next query for the same name is sent to the
// parent zone hydra-dns.au., expecting a referral, but the cache returns the child's
// signed answer, which then gets attributed to hydra-dns.au.
// Old code: "missing DS record"; v1.1.2: "domain names are the same ... hydra-dns.au.".
func TestIntegration_ChildZoneExpiresBeforeCachedAnswer(t *testing.T) {
	r, _ := startTestHierarchyTTL(t, 3600, 1)
	ctx := context.Background()

	resp := r.Exchange(ctx, dsTestQuery("test.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)

	time.Sleep(2100 * time.Millisecond) // the falcon zone expires, its answer stays cached

	resp = r.Exchange(ctx, dsTestQuery("test.falcon512-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Secure, resp.Auth)
}

// Same as above, for an unsigned (insecure) child zone: its cached answer carries no
// signatures, so "signed by another zone" can't catch it.
func TestIntegration_UnsignedChildZoneExpiresBeforeCachedAnswer(t *testing.T) {
	r, _ := startTestHierarchyTTL(t, 3600, 1)
	ctx := context.Background()

	resp := r.Exchange(ctx, dsTestQuery("test.na-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Insecure, resp.Auth)

	time.Sleep(2100 * time.Millisecond) // the NA zone expires, its answer stays cached

	resp = r.Exchange(ctx, dsTestQuery("test.na-sydney.hydra-dns.au.", dns.TypeA))
	require.NoError(t, resp.Err)
	require.Equal(t, dnssec.Insecure, resp.Auth)
	require.Equal(t, dns.RcodeSuccess, resp.Msg.Rcode)
}
