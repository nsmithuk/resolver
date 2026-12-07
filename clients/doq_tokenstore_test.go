package clients

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

// countingTokenStore wraps a token store and counts the tokens stored and handed out.
type countingTokenStore struct {
	quic.TokenStore
	puts, hits atomic.Int32
}

func (s *countingTokenStore) Put(key string, token *quic.ClientToken) {
	if token != nil {
		s.puts.Add(1)
	}
	s.TokenStore.Put(key, token)
}

func (s *countingTokenStore) Pop(key string) *quic.ClientToken {
	token := s.TokenStore.Pop(key)
	if token != nil {
		s.hits.Add(1)
	}
	return token
}

// startDoQServer starts a minimal DoQ server on loopback that answers every query
// with an empty NOERROR response, and returns its port.
func startDoQServer(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"doq"},
	}

	ln, err := quic.ListenAddr("127.0.0.1:0", tlsConf, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				stream, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				buf, err := io.ReadAll(stream)
				if err != nil || len(buf) < 2 {
					return
				}
				q := new(dns.Msg)
				if q.Unpack(buf[2:]) != nil {
					return
				}
				m := new(dns.Msg)
				m.SetReply(q)
				b, _ := m.Pack()
				out := make([]byte, 2+len(b))
				binary.BigEndian.PutUint16(out, uint16(len(b)))
				copy(out[2:], b)
				_, _ = stream.Write(out)
				_ = stream.Close()
			}()
		}
	}()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	return port
}

// The DoQ client keeps the address validation tokens a server hands out, and presents
// one on the next connection to that server.
func TestDoQTokenStore(t *testing.T) {
	port := startDoQServer(t)
	store := &countingTokenStore{TokenStore: quic.NewLRUTokenStore(10, 4)}
	client := DOQClient{
		Port:       port,
		Timeout:    2 * time.Second,
		TLSConfig:  &tls.Config{NextProtos: []string{"doq"}, InsecureSkipVerify: true},
		TokenStore: store,
	}

	q := new(dns.Msg)
	q.SetQuestion("example.test.", dns.TypeA)

	_, _, err := client.ExchangeContext(context.Background(), q, "127.0.0.1")
	require.NoError(t, err)
	require.Eventually(t, func() bool { return store.puts.Load() > 0 }, 2*time.Second, 10*time.Millisecond,
		"the server's NEW_TOKEN should have been stored")

	_, _, err = client.ExchangeContext(context.Background(), q, "127.0.0.1")
	require.NoError(t, err)
	require.Positive(t, store.hits.Load(), "the stored token should have been used on the next connection")
}

// Without a token store the client still works.
func TestDoQWithoutTokenStore(t *testing.T) {
	port := startDoQServer(t)
	client := DOQClient{
		Port:      port,
		Timeout:   2 * time.Second,
		TLSConfig: &tls.Config{NextProtos: []string{"doq"}, InsecureSkipVerify: true},
	}
	q := new(dns.Msg)
	q.SetQuestion("example.test.", dns.TypeA)
	rsp, _, err := client.ExchangeContext(context.Background(), q, "127.0.0.1")
	require.NoError(t, err)
	require.Equal(t, q.Id, rsp.Id)
}
