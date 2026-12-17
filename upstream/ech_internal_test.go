package upstream

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testECHOuterName = "public.example"
	testECHInnerName = "secret.example"
)

type testECHMaterial struct {
	config    []byte
	configs   []byte
	private   []byte
	tlsConfig *tls.Config
	rootCAs   *x509.CertPool
}

func newTestECHMaterial(
	t testing.TB,
	id uint8,
	nextProtos []string,
	includeOldKey bool,
) (m *testECHMaterial) {
	t.Helper()

	kem := hpke.DHKEM(ecdh.X25519())
	priv, err := kem.GenerateKey()
	require.NoError(t, err)

	privBytes, err := priv.Bytes()
	require.NoError(t, err)

	cfg := marshalTestECHConfig(t, id, priv.PublicKey().Bytes())
	keys := []tls.EncryptedClientHelloKey{{
		Config:      cfg,
		PrivateKey:  privBytes,
		SendAsRetry: true,
	}}
	if includeOldKey {
		old, oldErr := kem.GenerateKey()
		require.NoError(t, oldErr)
		oldBytes, oldBytesErr := old.Bytes()
		require.NoError(t, oldBytesErr)
		keys = append([]tls.EncryptedClientHelloKey{{
			Config:      marshalTestECHConfig(t, id+1, old.PublicKey().Bytes()),
			PrivateKey:  oldBytes,
			SendAsRetry: true,
		}}, keys...)
	}

	tlsConf, roots := newTestCertWithNames(t, []string{testECHOuterName, testECHInnerName})
	tlsConf.MinVersion = tls.VersionTLS13
	tlsConf.NextProtos = nextProtos
	tlsConf.EncryptedClientHelloKeys = keys

	return &testECHMaterial{
		config:    cfg,
		configs:   marshalTestECHConfigList(cfg),
		private:   privBytes,
		tlsConfig: tlsConf,
		rootCAs:   roots,
	}
}

func marshalTestECHConfig(t testing.TB, id uint8, publicKey []byte) []byte {
	t.Helper()

	body := make([]byte, 0, 64)
	body = append(body, id)
	body = binary.BigEndian.AppendUint16(body, 0x0020) // DHKEM(X25519, HKDF-SHA256)
	body = binary.BigEndian.AppendUint16(body, uint16(len(publicKey)))
	body = append(body, publicKey...)
	body = binary.BigEndian.AppendUint16(body, 4)
	body = binary.BigEndian.AppendUint16(body, 0x0001) // HKDF-SHA256
	body = binary.BigEndian.AppendUint16(body, 0x0001) // AES-128-GCM
	body = append(body, 32)
	body = append(body, byte(len(testECHOuterName)))
	body = append(body, testECHOuterName...)
	body = binary.BigEndian.AppendUint16(body, 0) // extensions

	cfg := binary.BigEndian.AppendUint16(nil, 0xfe0d)
	cfg = binary.BigEndian.AppendUint16(cfg, uint16(len(body)))
	cfg = append(cfg, body...)

	return cfg
}

func marshalTestECHConfigList(configs ...[]byte) []byte {
	list := make([]byte, 2)
	for _, cfg := range configs {
		list = append(list, cfg...)
	}
	binary.BigEndian.PutUint16(list, uint16(len(list)-2))

	return list
}

func newTestCertWithNames(
	t testing.TB,
	names []string,
) (conf *tls.Config, roots *x509.CertPool) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	roots = x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(certPEM))

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}, roots
}

var _ ECHDiscovery = (*testECHDiscovery)(nil)

type testECHDiscovery struct {
	records map[string][]dns.RR
	rcode   int
	calls   atomic.Int32
}

func (d *testECHDiscovery) Exchange(_ context.Context, req *dns.Msg) (resp *dns.Msg, err error) {
	d.calls.Add(1)

	resp = new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true
	resp.Rcode = d.rcode
	if resp.Rcode == 0 {
		resp.Rcode = dns.RcodeSuccess
	}
	q := req.Question[0]
	resp.Answer = append(resp.Answer, d.records[dns.CanonicalName(q.Name)]...)

	return resp, nil
}

func newTestSVCB(
	owner string,
	port uint16,
	alpn []string,
	echConfigList []byte,
) *dns.HTTPS {
	rr := &dns.HTTPS{SVCB: dns.SVCB{
		Hdr: dns.RR_Header{
			Name:   dns.Fqdn(owner),
			Rrtype: dns.TypeHTTPS,
			Class:  dns.ClassINET,
			Ttl:    600,
		},
		Priority: 1,
		Target:   ".",
		Value: []dns.SVCBKeyValue{
			&dns.SVCBAlpn{Alpn: alpn},
			&dns.SVCBPort{Port: port},
			&dns.SVCBECHConfig{ECH: echConfigList},
		},
	}}

	return rr
}

func startTestECHDoHServer(
	t testing.TB,
	m *testECHMaterial,
	requests *atomic.Int32,
) (addr string) {
	t.Helper()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		createDoHHandlerFunc().ServeHTTP(w, r)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	server := &http.Server{
		Handler:  handler,
		ErrorLog: nil,
	}
	tlsLn := tls.NewListener(ln, m.tlsConfig.Clone())
	go func() {
		_ = server.Serve(tlsLn)
	}()
	t.Cleanup(func() { _ = server.Close() })

	return ln.Addr().String()
}

func startTestECHDoTServer(
	t testing.TB,
	m *testECHMaterial,
	requests *atomic.Int32,
) (addr string) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	tlsLn := tls.NewListener(ln, m.tlsConfig.Clone())
	t.Cleanup(func() { _ = tlsLn.Close() })

	go func() {
		for {
			conn, acceptErr := tlsLn.Accept()
			if acceptErr != nil {
				return
			}

			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				dnsConn := &dns.Conn{Conn: conn}
				for {
					req, readErr := dnsConn.ReadMsg()
					if readErr != nil {
						return
					}
					requests.Add(1)
					resp := respondToTestMessage(req)
					if writeErr := dnsConn.WriteMsg(resp); writeErr != nil {
						return
					}
				}
			}(conn)
		}
	}()

	return ln.Addr().String()
}

func startTestECHDoQServer(
	t testing.TB,
	m *testECHMaterial,
	requests *atomic.Int32,
) (addr string) {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	tr := &quic.Transport{Conn: pc}
	ln, err := tr.ListenEarly(m.tlsConfig.Clone(), &quic.Config{})
	require.NoError(t, err)

	t.Cleanup(func() {
		_ = ln.Close()
		_ = tr.Close()
	})

	go func() {
		for {
			conn, acceptErr := ln.Accept(context.Background())
			if acceptErr != nil {
				return
			}

			go func(conn *quic.Conn) {
				for {
					stream, streamErr := conn.AcceptStream(context.Background())
					if streamErr != nil {
						return
					}

					go func(stream *quic.Stream) {
						defer func() { _ = stream.Close() }()

						var lenBuf [2]byte
						if _, readErr := io.ReadFull(stream, lenBuf[:]); readErr != nil {
							return
						}
						buf := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
						if _, readErr := io.ReadFull(stream, buf); readErr != nil {
							return
						}

						req := new(dns.Msg)
						if unpackErr := req.Unpack(buf); unpackErr != nil {
							return
						}

						requests.Add(1)
						resp := respondToTestMessage(req)
						respBuf, packErr := resp.Pack()
						if packErr != nil {
							return
						}

						binary.BigEndian.PutUint16(lenBuf[:], uint16(len(respBuf)))
						_, _ = stream.Write(lenBuf[:])
						_, _ = stream.Write(respBuf)
					}(stream)
				}
			}(conn)
		}
	}()

	return pc.LocalAddr().String()
}

func startTestECHH3Server(
	t testing.TB,
	m *testECHMaterial,
	requests *atomic.Int32,
) (addr string) {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		createDoHHandlerFunc().ServeHTTP(w, r)
	})

	tr := &quic.Transport{Conn: pc}
	ln, err := tr.ListenEarly(m.tlsConfig.Clone(), &quic.Config{Allow0RTT: true})
	require.NoError(t, err)

	server := &http3.Server{Handler: handler}
	go func() {
		_ = server.ServeListener(ln)
	}()

	t.Cleanup(func() {
		_ = server.Close()
		_ = ln.Close()
		_ = tr.Close()
	})

	return pc.LocalAddr().String()
}

func echTestQuery() (req *dns.Msg) {
	req = new(dns.Msg)
	req.SetQuestion("example.test.", dns.TypeA)

	return req
}

func TestECHState_ResolveDiscovery(t *testing.T) {
	port := uint16(8443)
	m := newTestECHMaterial(t, 7, []string{"h2"}, false)
	disc := &testECHDiscovery{records: map[string][]dns.RR{
		dns.Fqdn(testECHInnerName): {
			newTestSVCB(testECHInnerName, port, []string{"h2"}, m.configs),
		},
	}}
	state, err := newECHState(
		&ECHConfig{Mode: ECHModeAuto, Discovery: disc},
		nil,
		testECHInnerName,
		port,
		echTransportDoH,
	)
	require.NoError(t, err)

	list, available, err := state.resolve(context.Background())
	require.NoError(t, err)
	assert.True(t, available)
	assert.Equal(t, m.configs, list)
	assert.Equal(t, int32(1), disc.calls.Load())

	// A second lookup inside the TTL must use the cache.
	list, available, err = state.resolve(context.Background())
	require.NoError(t, err)
	assert.True(t, available)
	assert.Equal(t, m.configs, list)
	assert.Equal(t, int32(1), disc.calls.Load())
}

func TestECHState_DiscoveryNoAdvertisement(t *testing.T) {
	disc := &testECHDiscovery{records: map[string][]dns.RR{
		dns.Fqdn(testECHInnerName): {
			newTestSVCB(testECHInnerName, 443, []string{"h2"}, nil),
		},
	}}
	state, err := newECHState(
		&ECHConfig{Mode: ECHModeAuto, Discovery: disc},
		nil,
		testECHInnerName,
		443,
		echTransportDoH,
	)
	require.NoError(t, err)

	list, available, err := state.resolve(context.Background())
	require.NoError(t, err)
	assert.False(t, available)
	assert.Empty(t, list)
}

func TestECHState_DiscoveryAliasAndCycle(t *testing.T) {
	port := uint16(443)
	m := newTestECHMaterial(t, 9, []string{"h2"}, false)
	disc := &testECHDiscovery{records: map[string][]dns.RR{
		dns.Fqdn(testECHInnerName): {
			&dns.HTTPS{SVCB: dns.SVCB{
				Hdr: dns.RR_Header{
					Name:   dns.Fqdn(testECHInnerName),
					Rrtype: dns.TypeHTTPS,
					Class:  dns.ClassINET,
					Ttl:    60,
				},
				Target: "alias.example.",
			}},
		},
		"alias.example.": {
			newTestSVCB("alias.example", port, []string{"h2"}, m.configs),
		},
	}}
	state, err := newECHState(
		&ECHConfig{Mode: ECHModeAuto, Discovery: disc},
		nil,
		testECHInnerName,
		port,
		echTransportDoH,
	)
	require.NoError(t, err)

	list, available, err := state.resolve(context.Background())
	require.NoError(t, err)
	assert.True(t, available)
	assert.Equal(t, m.configs, list)
	assert.Equal(t, int32(2), disc.calls.Load())

	cycleNames := []string{testECHInnerName, "other.example"}
	disc = &testECHDiscovery{records: map[string][]dns.RR{
		dns.Fqdn(cycleNames[0]): {
			&dns.HTTPS{SVCB: dns.SVCB{
				Hdr: dns.RR_Header{
					Name:   dns.Fqdn(cycleNames[0]),
					Rrtype: dns.TypeHTTPS,
					Class:  dns.ClassINET,
					Ttl:    60,
				},
				Target: dns.Fqdn(cycleNames[1]),
			}},
		},
		dns.Fqdn(cycleNames[1]): {
			&dns.HTTPS{SVCB: dns.SVCB{
				Hdr: dns.RR_Header{
					Name:   dns.Fqdn(cycleNames[1]),
					Rrtype: dns.TypeHTTPS,
					Class:  dns.ClassINET,
					Ttl:    60,
				},
				Target: dns.Fqdn(cycleNames[0]),
			}},
		},
	}}
	state, err = newECHState(
		&ECHConfig{Mode: ECHModeAuto, Discovery: disc},
		nil,
		testECHInnerName,
		port,
		echTransportDoH,
	)
	require.NoError(t, err)

	_, _, err = state.resolve(context.Background())
	require.ErrorContains(t, err, "alias cycle")
}

func TestECHState_RequiredNeedsSource(t *testing.T) {
	_, err := newECHState(
		&ECHConfig{Mode: ECHModeRequired},
		nil,
		testECHInnerName,
		443,
		echTransportDoH,
	)
	require.Error(t, err)
}

func TestECH_DoHExplicitAndRejectedNoRetry(t *testing.T) {
	var requests atomic.Int32
	m := newTestECHMaterial(t, 11, []string{"h2", "http/1.1"}, false)
	addr := startTestECHDoHServer(t, m, &requests)
	host, _, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", host)

	up, err := AddressToUpstream(
		"https://"+testECHInnerName+":"+addr[len(host)+1:]+"/dns-query",
		&Options{
			Bootstrap: StaticResolver{netip.MustParseAddr("127.0.0.1")},
			RootCAs:   m.rootCAs,
			Timeout:   5 * time.Second,
			ECH: &ECHConfig{
				Mode:       ECHModeRequired,
				ConfigList: m.configs,
			},
		},
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })

	resp, err := up.Exchange(context.Background(), echTestQuery())
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, int32(1), requests.Load())

	provider, ok := up.(ECHStatusProvider)
	require.True(t, ok)
	st := provider.ECHStatus()
	assert.True(t, st.ECHAccepted)
	assert.True(t, st.ConfigReady)
	assert.False(t, st.Rejected)

	// A server key that does not match the client's config and does not offer
	// a retry list must fail without sending DNS data.
	var leaked atomic.Int32
	bad := newTestECHMaterial(t, 29, []string{"h2", "http/1.1"}, false)
	for i := range bad.tlsConfig.EncryptedClientHelloKeys {
		bad.tlsConfig.EncryptedClientHelloKeys[i].SendAsRetry = false
	}
	badAddr := startTestECHDoHServer(t, bad, &leaked)
	upBad, err := AddressToUpstream(
		"https://"+testECHInnerName+":"+badAddr[len(host)+1:]+"/dns-query",
		&Options{
			Bootstrap: StaticResolver{netip.MustParseAddr("127.0.0.1")},
			RootCAs:   bad.rootCAs,
			Timeout:   2 * time.Second,
			ECH: &ECHConfig{
				Mode:       ECHModeRequired,
				ConfigList: m.configs,
			},
		},
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = upBad.Close() })

	_, err = upBad.Exchange(context.Background(), echTestQuery())
	require.Error(t, err)
	assert.Equal(t, int32(0), leaked.Load(), "DNS payload must not reach a rejected fallback")
}

func TestECH_DoHRejectionRetryOnce(t *testing.T) {
	var requests atomic.Int32

	// The server only has the new key.  The client starts with an older key
	// and must retry once using the authenticated RetryConfigList.
	serverMat := newTestECHMaterial(t, 41, []string{"h2", "http/1.1"}, false)
	oldMat := newTestECHMaterial(t, 40, []string{"h2", "http/1.1"}, false)
	addr := startTestECHDoHServer(t, serverMat, &requests)
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)

	up, err := AddressToUpstream(
		"https://"+testECHInnerName+":"+port+"/dns-query",
		&Options{
			Bootstrap: StaticResolver{netip.MustParseAddr("127.0.0.1")},
			RootCAs:   serverMat.rootCAs,
			Timeout:   5 * time.Second,
			ECH: &ECHConfig{
				Mode:       ECHModeRequired,
				ConfigList: oldMat.configs,
			},
		},
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })

	resp, err := up.Exchange(context.Background(), echTestQuery())
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, int32(1), requests.Load())
	assert.True(t, up.(ECHStatusProvider).ECHStatus().ECHAccepted)
}

func TestECH_DoHDiscoveryAcceptedAndOrdinary(t *testing.T) {
	var requests atomic.Int32
	m := newTestECHMaterial(t, 51, []string{"h2", "http/1.1"}, false)
	addr := startTestECHDoHServer(t, m, &requests)
	_, portText, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	port, err := endpointPort(":"+portText, 443)
	require.NoError(t, err)

	disc := &testECHDiscovery{records: map[string][]dns.RR{
		dns.Fqdn(testECHInnerName): {
			newTestSVCB(testECHInnerName, port, []string{"h2"}, m.configs),
		},
	}}
	up, err := AddressToUpstream(
		"https://"+testECHInnerName+":"+portText+"/dns-query",
		&Options{
			Bootstrap: StaticResolver{netip.MustParseAddr("127.0.0.1")},
			RootCAs:   m.rootCAs,
			Timeout:   5 * time.Second,
			ECH: &ECHConfig{
				Mode:      ECHModeAuto,
				Discovery: disc,
			},
		},
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })

	resp, err := up.Exchange(context.Background(), echTestQuery())
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.True(t, up.(ECHStatusProvider).ECHStatus().ECHAccepted)
	assert.Equal(t, int32(1), disc.calls.Load())

	// Trusted discovery confirms no ECH, so Auto uses ordinary TLS.
	noECH := newTestECHMaterial(t, 52, []string{"h2", "http/1.1"}, false)
	noECH.tlsConfig.EncryptedClientHelloKeys = nil
	var ordinaryRequests atomic.Int32
	addr = startTestECHDoHServer(t, noECH, &ordinaryRequests)
	_, portText, err = net.SplitHostPort(addr)
	require.NoError(t, err)
	port, err = endpointPort(":"+portText, 443)
	require.NoError(t, err)
	disc = &testECHDiscovery{records: map[string][]dns.RR{
		dns.Fqdn(testECHInnerName): {
			newTestSVCB(testECHInnerName, port, []string{"h2"}, nil),
		},
	}}
	up, err = AddressToUpstream(
		"https://"+testECHInnerName+":"+portText+"/dns-query",
		&Options{
			Bootstrap: StaticResolver{netip.MustParseAddr("127.0.0.1")},
			RootCAs:   noECH.rootCAs,
			Timeout:   5 * time.Second,
			ECH: &ECHConfig{
				Mode:      ECHModeAuto,
				Discovery: disc,
			},
		},
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })

	_, err = up.Exchange(context.Background(), echTestQuery())
	require.NoError(t, err)
	assert.False(t, up.(ECHStatusProvider).ECHStatus().ECHAccepted)
	assert.Equal(t, int32(1), ordinaryRequests.Load())
}

func TestECH_DoHHTTP11Accepted(t *testing.T) {
	var requests atomic.Int32
	m := newTestECHMaterial(t, 61, []string{"http/1.1"}, false)
	addr := startTestECHDoHServer(t, m, &requests)
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)

	up, err := AddressToUpstream(
		"https://"+testECHInnerName+":"+port+"/dns-query",
		&Options{
			Bootstrap:    StaticResolver{netip.MustParseAddr("127.0.0.1")},
			RootCAs:      m.rootCAs,
			Timeout:      5 * time.Second,
			HTTPVersions: []HTTPVersion{HTTPVersion11},
			ECH: &ECHConfig{
				Mode:       ECHModeRequired,
				ConfigList: m.configs,
			},
		},
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })

	_, err = up.Exchange(context.Background(), echTestQuery())
	require.NoError(t, err)
	assert.Equal(t, int32(1), requests.Load())
	assert.True(t, up.(ECHStatusProvider).ECHStatus().ECHAccepted)
}

func TestECH_DoTAccepted(t *testing.T) {
	var requests atomic.Int32
	m := newTestECHMaterial(t, 71, []string{"dot"}, false)
	addr := startTestECHDoTServer(t, m, &requests)
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)

	up, err := AddressToUpstream(
		"tls://"+testECHInnerName+":"+port,
		&Options{
			Bootstrap: StaticResolver{netip.MustParseAddr("127.0.0.1")},
			RootCAs:   m.rootCAs,
			Timeout:   5 * time.Second,
			ECH: &ECHConfig{
				Mode:       ECHModeRequired,
				ConfigList: m.configs,
			},
		},
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })

	_, err = up.Exchange(context.Background(), echTestQuery())
	require.NoError(t, err)
	assert.Equal(t, int32(1), requests.Load())

	st := up.(ECHStatusProvider).ECHStatus()
	assert.True(t, st.ECHAccepted)
	assert.True(t, st.ConfigReady)
}

func TestECH_DoQAccepted(t *testing.T) {
	var requests atomic.Int32
	m := newTestECHMaterial(t, 81, compatProtoDQ, false)
	addr := startTestECHDoQServer(t, m, &requests)
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)

	up, err := AddressToUpstream(
		"quic://"+testECHInnerName+":"+port,
		&Options{
			Bootstrap: StaticResolver{netip.MustParseAddr("127.0.0.1")},
			RootCAs:   m.rootCAs,
			Timeout:   5 * time.Second,
			ECH: &ECHConfig{
				Mode:       ECHModeRequired,
				ConfigList: m.configs,
			},
		},
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })

	_, err = up.Exchange(context.Background(), echTestQuery())
	require.NoError(t, err)
	assert.Equal(t, int32(1), requests.Load())
	assert.True(t, up.(ECHStatusProvider).ECHStatus().ECHAccepted)
}

func TestECH_DoHHTTP3Accepted(t *testing.T) {
	var requests atomic.Int32
	m := newTestECHMaterial(t, 91, []string{string(HTTPVersion3)}, false)
	addr := startTestECHH3Server(t, m, &requests)
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)

	up, err := AddressToUpstream(
		"h3://"+testECHInnerName+":"+port+"/dns-query",
		&Options{
			Bootstrap: StaticResolver{netip.MustParseAddr("127.0.0.1")},
			RootCAs:   m.rootCAs,
			Timeout:   5 * time.Second,
			ECH: &ECHConfig{
				Mode:       ECHModeRequired,
				ConfigList: m.configs,
			},
		},
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = up.Close() })

	_, err = up.Exchange(context.Background(), echTestQuery())
	require.NoError(t, err)
	assert.Equal(t, int32(1), requests.Load())
	assert.True(t, up.(ECHStatusProvider).ECHStatus().ECHAccepted)
}
