package upstream

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// ECHMode is the Encrypted Client Hello policy for an upstream.
type ECHMode string

const (
	// ECHModeOff disables ECH and preserves the pre-ECH transport behavior.
	ECHModeOff ECHMode = "off"

	// ECHModeAuto uses ECH when trusted discovery or explicit configuration
	// provides an ECHConfigList.  It permits ordinary TLS only when trusted
	// discovery confirms that the endpoint does not advertise ECH.
	ECHModeAuto ECHMode = "auto"

	// ECHModeRequired fails closed unless the connection uses accepted ECH.
	ECHModeRequired ECHMode = "required"
)

const (
	maxECHDiscoveryDepth = 8
	minECHCacheTTL       = time.Second
	maxECHCacheTTL       = 24 * time.Hour
)

// ECHDiscovery is the minimal capability required from a trusted resolver
// used to discover HTTPS/SVCB service bindings.  An encrypted dnsproxy
// upstream, including an [*UpstreamResolver], implements this interface.
type ECHDiscovery interface {
	Exchange(ctx context.Context, req *dns.Msg) (resp *dns.Msg, err error)
}

// ECHConfig is the ECH configuration for one encrypted upstream.
type ECHConfig struct {
	// Discovery is an independently trusted resolver used to query HTTPS and
	// SVCB records.  It must not be this upstream or a plaintext resolver.
	Discovery ECHDiscovery

	// ConfigList is a serialized tls.ECHConfigList.  When set, it takes
	// precedence over initial discovery.
	ConfigList []byte

	// Mode is the ECH policy.  The zero value is treated as [ECHModeOff].
	Mode ECHMode
}

// ECHStatus is a snapshot of an upstream's ECH state.  It contains no key
// material or ECH configuration bytes.
type ECHStatus struct {
	LastHandshake time.Time
	LastError     string
	Mode          ECHMode
	ConfigReady   bool
	ECHAccepted   bool
	Rejected      bool
}

// ECHStatusProvider is implemented by encrypted upstreams that support ECH.
type ECHStatusProvider interface {
	ECHStatus() ECHStatus
}

// echState owns ECH discovery, caching, and status for one upstream.
type echState struct {
	discovery ECHDiscovery
	host      string
	port      uint16
	transport echTransport

	refreshDone chan struct{}
	refreshErr  error
	refreshList []byte
	refreshOK   bool
	refreshAt   time.Time

	mu          sync.Mutex
	configList  []byte
	expires     time.Time
	haveResult  bool
	available   bool
	refreshing  bool
	mode        ECHMode
	lastState   ECHStatus
	lastRefresh time.Time
}

// newECHState validates cfg and returns nil for disabled ECH.
func newECHState(
	cfg *ECHConfig,
	owner Upstream,
	host string,
	port uint16,
	transport echTransport,
) (s *echState, err error) {
	if cfg == nil {
		return nil, nil
	}

	mode := cfg.Mode
	if mode == "" {
		mode = ECHModeOff
	}

	switch mode {
	case ECHModeOff:
		return nil, nil
	case ECHModeAuto, ECHModeRequired:
		// Continue.
	default:
		return nil, fmt.Errorf("invalid ech mode %q", mode)
	}

	if len(cfg.ConfigList) == 0 && cfg.Discovery == nil {
		return nil, fmt.Errorf(
			"ech mode %q requires an ECHConfigList or a trusted discovery resolver",
			mode,
		)
	}

	if cfg.Discovery != nil {
		if _, ok := cfg.Discovery.(*plainDNS); ok {
			return nil, fmt.Errorf("ech discovery resolver must be encrypted")
		}

		if sameUpstream(cfg.Discovery, owner) {
			return nil, fmt.Errorf("ech discovery resolver cannot be the upstream itself")
		}
	}

	s = &echState{
		discovery: cfg.Discovery,
		mode:      mode,
		host:      strings.ToLower(strings.TrimSuffix(host, ".")),
		port:      port,
		transport: transport,
	}
	s.lastState.Mode = mode

	if len(cfg.ConfigList) > 0 {
		s.configList = slices.Clone(cfg.ConfigList)
		s.available = true
		s.haveResult = true
	}

	return s, nil
}

// sameUpstream reports whether a and b refer to the same pointer-backed
// upstream without risking a panic on a non-comparable interface value.
func sameUpstream(a, b any) (ok bool) {
	if a == nil || b == nil {
		return false
	}

	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if va.Kind() != reflect.Pointer || vb.Kind() != reflect.Pointer || va.Type() != vb.Type() {
		return false
	}

	return va.Pointer() == vb.Pointer()
}

// prepareTLSConfig clones base and applies the currently valid ECH policy.
// For Auto, a nil config list is returned only after trusted discovery
// confirms that no ECH is advertised.
func (s *echState) prepareTLSConfig(
	ctx context.Context,
	base *tls.Config,
) (conf *tls.Config, err error) {
	if s == nil {
		return base.Clone(), nil
	}

	list, available, err := s.resolve(ctx)
	if err != nil {
		s.recordError(err)

		return nil, err
	}

	conf = base.Clone()
	if !available {
		if s.mode == ECHModeRequired {
			err = fmt.Errorf("ech mode %q: no ECHConfigList is available", s.mode)
			s.recordError(err)

			return nil, err
		}

		return conf, nil
	}

	conf.MinVersion = tls.VersionTLS13
	conf.EncryptedClientHelloConfigList = slices.Clone(list)

	return conf, nil
}

// retryConfig returns a non-empty retry list from an ECH rejection.  The list
// is used for one new connection attempt and is deliberately not persisted.
func (s *echState) retryConfig(err error, attempted []byte) (retry []byte, ok bool) {
	if s == nil {
		return nil, false
	}

	var rej *tls.ECHRejectionError
	ok = errors.As(err, &rej)
	if !ok || len(rej.RetryConfigList) == 0 || bytes.Equal(rej.RetryConfigList, attempted) {
		if ok {
			s.recordRejection()
		}

		return nil, false
	}

	return slices.Clone(rej.RetryConfigList), true
}

// recordHandshake records the result of a completed TLS handshake.
func (s *echState) recordHandshake(state tls.ConnectionState) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.lastState.LastHandshake = time.Now()
	s.lastState.ECHAccepted = state.ECHAccepted
	if state.ECHAccepted {
		s.lastState.LastError = ""
		s.lastState.Rejected = false
	}
}

// recordError records a sanitized handshake error for status reporting.
func (s *echState) recordError(err error) {
	if s == nil || err == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.lastState.LastError = err.Error()
}

// recordRejection records that the endpoint rejected ECH.
func (s *echState) recordRejection() {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.lastState.Rejected = true
	s.lastState.ECHAccepted = false
	s.lastState.LastError = "server rejected ECH"
}

// status returns a copy of the current ECH status.
func (s *echState) status() (st ECHStatus) {
	if s == nil {
		return ECHStatus{Mode: ECHModeOff}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	st = s.lastState
	st.ConfigReady = s.haveResult && s.available

	return st
}

// resolve returns the current ECHConfigList, or available=false when trusted
// discovery has confirmed that no ECH is advertised.
func (s *echState) resolve(ctx context.Context) (list []byte, available bool, err error) {
	if s == nil {
		return nil, false, nil
	}

	s.mu.Lock()
	if s.isFreshLocked(time.Now()) {
		list, available = slices.Clone(s.configList), s.available
		s.mu.Unlock()

		return list, available, nil
	}

	if s.refreshing {
		done := s.refreshDone
		s.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-done:
		}

		s.mu.Lock()
		defer s.mu.Unlock()

		if s.refreshErr != nil {
			return nil, false, s.refreshErr
		}

		return slices.Clone(s.refreshList), s.refreshOK, nil
	}

	if s.discovery == nil {
		// A configured list without discovery has no TTL and stays usable
		// until a connection is rejected.
		if len(s.configList) > 0 {
			list = slices.Clone(s.configList)
			s.mu.Unlock()

			return list, true, nil
		}

		s.mu.Unlock()

		return nil, false, fmt.Errorf("ech discovery resolver is not configured")
	}

	done := make(chan struct{})
	s.refreshing = true
	s.refreshDone = done
	s.refreshAt = time.Now()
	s.mu.Unlock()

	var ttl time.Duration
	list, available, ttl, err = s.discover(ctx)

	s.mu.Lock()
	s.refreshing = false
	s.refreshErr = err
	s.refreshList = slices.Clone(list)
	s.refreshOK = available
	s.lastRefresh = s.refreshAt
	if err == nil {
		s.configList = slices.Clone(list)
		s.available = available
		s.haveResult = true
		s.expires = time.Now().Add(ttl)
		s.lastState.ConfigReady = available
		s.lastState.LastError = ""
	} else {
		s.lastState.LastError = err.Error()
	}

	close(done)
	s.mu.Unlock()

	if err != nil {
		return nil, false, err
	}

	return slices.Clone(list), available, nil
}

// isFreshLocked reports whether the cached discovery result is usable.  A
// configured ECHConfigList has a zero expiry and is fresh until rejection.
func (s *echState) isFreshLocked(now time.Time) (ok bool) {
	if !s.haveResult {
		return false
	}

	return s.expires.IsZero() || now.Before(s.expires)
}

// echTransport selects which service binding applies to an upstream
// transport.
type echTransport uint8

const (
	echTransportDoH echTransport = iota
	echTransportDoT
	echTransportDoQ
)

type echBinding struct {
	ech      []byte
	alias    string
	priority uint16
	matches  bool
}

// discover fetches and parses the applicable HTTPS or SVCB service binding.
func (s *echState) discover(
	ctx context.Context,
) (list []byte, available bool, cacheTTL time.Duration, err error) {
	qname := s.host
	qtype := uint16(dns.TypeHTTPS)
	if s.transport != echTransportDoH {
		qname = "_dns." + qname
		qtype = dns.TypeSVCB
	}

	seen := map[string]struct{}{}
	for range maxECHDiscoveryDepth {
		qname = dns.CanonicalName(qname)
		if _, ok := seen[qname]; ok {
			return nil, false, 0, fmt.Errorf("ech discovery alias cycle at %q", qname)
		}
		seen[qname] = struct{}{}

		resp, exErr := s.exchange(ctx, qname, qtype)
		if exErr != nil {
			return nil, false, 0, exErr
		}

		binding, shortestTTL, ok := findECHBinding(resp, qname, s.port, s.transport)
		if !ok {
			if resp.Rcode != dns.RcodeSuccess {
				return nil, false, echNegativeTTL(resp), nil
			}

			// A trusted NOERROR response without a matching service binding
			// confirms that no ECH is advertised for this endpoint.
			return nil, false, echNegativeTTL(resp), nil
		}

		cacheTTL = clampECHTTL(shortestTTL)
		if binding.alias != "" {
			qname = binding.alias
			if s.transport != echTransportDoH {
				qname = "_dns." + qname
			}

			continue
		}

		if len(binding.ech) > 0 {
			return slices.Clone(binding.ech), true, cacheTTL, nil
		}

		return nil, false, cacheTTL, nil
	}

	return nil, false, 0, fmt.Errorf("ech discovery alias depth exceeds %d", maxECHDiscoveryDepth)
}

func (s *echState) exchange(
	ctx context.Context,
	qname string,
	qtype uint16,
) (resp *dns.Msg, err error) {
	req := new(dns.Msg)
	req.SetQuestion(qname, qtype)
	req.RecursionDesired = true

	resp, err = s.discovery.Exchange(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("discovering ECH for %s: %w", qname, err)
	}
	if resp == nil {
		return nil, fmt.Errorf("discovering ECH for %s: nil response", qname)
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return nil, fmt.Errorf(
			"discovering ECH for %s: unexpected rcode %s",
			qname,
			dns.RcodeToString[resp.Rcode],
		)
	}

	return resp, nil
}

// findECHBinding returns the applicable service binding and shortest TTL
// among relevant records.  ok is false when no applicable record exists.
func findECHBinding(
	resp *dns.Msg,
	qname string,
	port uint16,
	transport echTransport,
) (binding echBinding, shortestTTL uint32, ok bool) {
	var aliases []string
	for _, rr := range resp.Answer {
		switch r := rr.(type) {
		case *dns.HTTPS:
			if transport == echTransportDoH {
				aliases, binding, shortestTTL, ok = collectBinding(
					r.SVCB,
					qname,
					port,
					transport,
					aliases,
					binding,
					shortestTTL,
					ok,
				)
			}
		case *dns.SVCB:
			if transport != echTransportDoH {
				aliases, binding, shortestTTL, ok = collectBinding(
					*r,
					qname,
					port,
					transport,
					aliases,
					binding,
					shortestTTL,
					ok,
				)
			}
		}
	}

	if len(aliases) > 0 && !ok {
		slices.Sort(aliases)
		binding.alias = aliases[0]
		ok = true
	}

	return binding, shortestTTL, ok
}

func collectBinding(
	rr dns.SVCB,
	qname string,
	port uint16,
	transport echTransport,
	aliases []string,
	best echBinding,
	shortestTTL uint32,
	haveBest bool,
) (
	nextAliases []string,
	out echBinding,
	outTTL uint32,
	ok bool,
) {
	if !strings.EqualFold(dns.CanonicalName(rr.Hdr.Name), qname) ||
		rr.Hdr.Class != dns.ClassINET {
		return aliases, best, shortestTTL, haveBest
	}

	if rr.Priority == 0 {
		tmp, valid := aliasTarget(rr.Target)
		if !valid {
			return aliases, best, shortestTTL, haveBest
		}

		return append(aliases, tmp), best, shortestTTL, haveBest
	}

	if !serviceBindingMatches(rr, port, transport) {
		return aliases, best, shortestTTL, haveBest
	}

	// ServiceMode records are ordered by priority.  A lower numeric priority
	// wins; the TTL of every matched record still contributes to the shortest
	// cache lifetime for the endpoint.
	if best.matches && best.priority < rr.Priority {
		return aliases, best, minNonZero(shortestTTL, rr.Hdr.Ttl), haveBest
	}

	best = echBinding{
		priority: rr.Priority,
		matches:  true,
	}
	for _, kv := range rr.Value {
		if e, isECH := kv.(*dns.SVCBECHConfig); isECH {
			best.ech = slices.Clone(e.ECH)
		}
	}

	return aliases, best, minNonZero(shortestTTL, rr.Hdr.Ttl), true
}

func aliasTarget(target string) (name string, ok bool) {
	target = dns.CanonicalName(target)
	if target == "." {
		return "", false
	}
	if _, valid := dns.IsDomainName(target); !valid {
		return "", false
	}

	return target, true
}

func serviceBindingMatches(rr dns.SVCB, port uint16, transport echTransport) (ok bool) {
	values := make(map[dns.SVCBKey]dns.SVCBKeyValue, len(rr.Value))
	for _, kv := range rr.Value {
		values[kv.Key()] = kv
	}

	if mandatory, has := values[dns.SVCB_MANDATORY].(*dns.SVCBMandatory); has {
		for _, key := range mandatory.Code {
			if key == dns.SVCB_MANDATORY {
				return false
			}
			if _, present := values[key]; !present {
				return false
			}
		}
	}

	defaultPort := uint16(443)
	if transport != echTransportDoH {
		defaultPort = 853
	}

	recordPort := defaultPort
	if p, has := values[dns.SVCB_PORT].(*dns.SVCBPort); has {
		recordPort = p.Port
	}
	if recordPort != port {
		return false
	}

	if alpn, has := values[dns.SVCB_ALPN].(*dns.SVCBAlpn); has {
		return alpnMatches(alpn.Alpn, transport)
	}

	return true
}

func alpnMatches(alpns []string, transport echTransport) (ok bool) {
	for _, a := range alpns {
		switch transport {
		case echTransportDoH:
			if a == "h2" || a == "h3" || a == "http/1.1" {
				return true
			}
		case echTransportDoT:
			if a == "dot" {
				return true
			}
		case echTransportDoQ:
			if a == "doq" {
				return true
			}
		}
	}

	return false
}

func clampECHTTL(ttl uint32) time.Duration {
	d := time.Duration(ttl) * time.Second
	if d < minECHCacheTTL {
		return minECHCacheTTL
	}
	if d > maxECHCacheTTL {
		return maxECHCacheTTL
	}

	return d
}

func echNegativeTTL(resp *dns.Msg) time.Duration {
	for _, rr := range resp.Ns {
		soa, ok := rr.(*dns.SOA)
		if !ok {
			continue
		}

		ttl := soa.Hdr.Ttl
		if soa.Minttl < ttl {
			ttl = soa.Minttl
		}

		return clampECHTTL(ttl)
	}

	return 60 * time.Second
}

func minNonZero(a, b uint32) uint32 {
	if a == 0 || b < a {
		return b
	}

	return a
}

// endpointPort extracts a validated port from a URL host, returning
// defaultPort when no port is present.
func endpointPort(host string, defaultPort uint16) (port uint16, err error) {
	_, p, err := net.SplitHostPort(host)
	if err != nil {
		return defaultPort, nil
	}

	v, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid port %q: %w", p, err)
	}

	return uint16(v), nil
}
