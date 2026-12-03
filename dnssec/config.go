package dnssec

import (
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"time"

	"github.com/miekg/dns"
	"github.com/mr-torgue/resolver-lib/log"
)

const (
	DefaultRequireAllSignaturesValid = false

	DefaultMaxAllowedTTL = uint32(60 * 60 * 48) // 48 Hours
)

// Log is the package-level default logger. It defaults to doing nothing.
var Log log.Logger = log.NopLogger{}

// SetLogger allows external users to override the package-level default logger.
// It only affects Authenticator instances created afterwards.
func SetLogger(l log.Logger) {
	if l == nil {
		Log = log.NopLogger{}
		return
	}
	Log = l
}

// Config holds the per-instance configuration of an Authenticator.
type Config struct {
	TrustAnchors              []*dns.DS
	MaxAllowedTTL             uint32
	RequireAllSignaturesValid bool
	Logger                    log.Logger

	// DSFetcher, if set, is used to fetch a DS RRset that is missing from the chain of
	// trust (see MissingDSRecordError). It must return the response of the zone that
	// holds the DS RRset, i.e. the parent side of the zone cut, together with that zone.
	// The response is validated as part of the chain, so the fetcher need not validate it.
	DSFetcher DSFetcher
}

// DSFetcher looks up the DS RRset for name at the parent side of the zone cut.
type DSFetcher func(ctx context.Context, name string) (Zone, *dns.Msg, error)

// DefaultConfig returns a Config populated from the package-level defaults.
func DefaultConfig() Config {
	return Config{
		TrustAnchors:              []*dns.DS{},
		MaxAllowedTTL:             DefaultMaxAllowedTTL,
		RequireAllSignaturesValid: DefaultRequireAllSignaturesValid,
		Logger:                    Log,
	}
}

// Option customises an Authenticator's Config.
type Option func(*Config)

// WithTrustAnchors sets the trust anchors used to start the chain of trust.
func WithTrustAnchors(anchors []*dns.DS) Option {
	return func(c *Config) { c.TrustAnchors = anchors }
}

// WithMaxAllowedTTL sets the maximum TTL calculated for any record.
func WithMaxAllowedTTL(ttl uint32) Option {
	return func(c *Config) { c.MaxAllowedTTL = ttl }
}

// WithRequireAllSignaturesValid sets the signature validation policy.
func WithRequireAllSignaturesValid(requireAll bool) Option {
	return func(c *Config) { c.RequireAllSignaturesValid = requireAll }
}

// WithDSFetcher sets the function used to fetch DS records missing from the chain.
func WithDSFetcher(f DSFetcher) Option {
	return func(c *Config) { c.DSFetcher = f }
}

// WithLogger sets the logger for this instance.
func WithLogger(l log.Logger) Option {
	return func(c *Config) {
		if l == nil {
			c.Logger = log.NopLogger{}
			return
		}
		c.Logger = l
	}
}

// TrustAnchor represents the root XML element.
type TrustAnchor struct {
	XMLName    xml.Name    `xml:"TrustAnchor"`
	ID         string      `xml:"id,attr"`
	Source     string      `xml:"source,attr"`
	Zone       string      `xml:"Zone"`
	KeyDigests []KeyDigest `xml:"KeyDigest"`
}

// KeyDigest represents the KeyDigest elements within the TrustAnchor.
type KeyDigest struct {
	ID         string    `xml:"id,attr"`
	ValidFrom  time.Time `xml:"validFrom,attr"`
	ValidUntil time.Time `xml:"validUntil,attr,omitempty"`
	KeyTag     uint16    `xml:"KeyTag"`
	Algorithm  uint8     `xml:"Algorithm"`
	DigestType uint8     `xml:"DigestType"`
	Digest     string    `xml:"Digest"`
}

// ParseAnchors loads an anchor file and returns the valid trust anchors.
// Unlike LoadAnchors it does not touch any package-level state, so it is safe
// to call concurrently for independent instances.
func ParseAnchors(anchorfile string) ([]*dns.DS, error) {
	f, err := os.Open(anchorfile)
	if err != nil {
		return nil, fmt.Errorf("root anchors file not found: %w", err)
	}
	defer f.Close()

	anchors := []*dns.DS{}

	var ta TrustAnchor
	if err := xml.NewDecoder(f).Decode(&ta); err != nil {
		return nil, fmt.Errorf("failed to decode root anchors: %w", err)
	}

	for _, kd := range ta.KeyDigests {
		// validity check
		now := time.Now()

		// If time t is before this record is valid
		if now.Before(kd.ValidFrom) {
			continue
		}

		// If we have validUntil time, and time t is after it
		if !kd.ValidUntil.IsZero() && now.After(kd.ValidUntil) {
			continue
		}

		ds := &dns.DS{
			Hdr: dns.RR_Header{
				Name:   ".",
				Rrtype: dns.TypeDS,
				Class:  dns.ClassINET,
				Ttl:    86400,
			},
			KeyTag:     kd.KeyTag,
			Algorithm:  kd.Algorithm,
			DigestType: kd.DigestType,
			Digest:     kd.Digest,
		}
		anchors = append(anchors, ds)
	}

	return anchors, nil
}
