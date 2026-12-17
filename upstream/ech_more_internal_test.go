package upstream

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestECHConfigsExactUpstreamSelection(t *testing.T) {
	m := newTestECHMaterial(t, 101, []string{"h2", "http/1.1"}, false)
	addr := "https://dns.example/dns-query"

	opts := &Options{ECHConfigs: map[string]ECHConfig{
		addr: {
			Mode:       ECHModeRequired,
			ConfigList: m.configs,
		},
	}}

	u, err := AddressToUpstream(addr, opts)
	require.NoError(t, err)
	defer func() { _ = u.Close() }()

	provider, ok := u.(ECHStatusProvider)
	require.True(t, ok)
	assert.Equal(t, ECHModeRequired, provider.ECHStatus().Mode)
	assert.True(t, provider.ECHStatus().ConfigReady)

	other, err := AddressToUpstream(addr, &Options{ECHConfigs: map[string]ECHConfig{
		addr + "?different": {
			Mode:       ECHModeRequired,
			ConfigList: m.configs,
		},
	}})
	require.NoError(t, err)
	defer func() { _ = other.Close() }()

	otherProvider, ok := other.(ECHStatusProvider)
	require.True(t, ok)
	assert.Equal(t, ECHModeOff, otherProvider.ECHStatus().Mode)
}

func TestOptionsCloneECHConfigList(t *testing.T) {
	list := []byte("original")
	original := &Options{ECHConfigs: map[string]ECHConfig{
		"https://dns.example/dns-query": {
			Mode:       ECHModeAuto,
			ConfigList: list,
		},
	}}

	clone := original.Clone()
	clone.ECHConfigs["https://dns.example/dns-query"].ConfigList[0] = 'X'

	assert.Equal(t, []byte("original"), original.ECHConfigs["https://dns.example/dns-query"].ConfigList)
}

type testBlockingECHDiscovery struct {
	release chan struct{}
	block   atomic.Bool
	calls   atomic.Int32
	answer  []byte
}

func (d *testBlockingECHDiscovery) Exchange(
	ctx context.Context,
	req *dns.Msg,
) (resp *dns.Msg, err error) {
	d.calls.Add(1)
	if d.block.Load() {
		select {
		case <-d.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	resp = new(dns.Msg)
	resp.SetReply(req)
	q := req.Question[0]
	resp.Answer = []dns.RR{newTestSVCB(q.Name, 443, []string{"h2"}, d.answer)}

	return resp, nil
}

func TestECHStateConcurrentRefreshCoalesced(t *testing.T) {
	m := newTestECHMaterial(t, 102, []string{"h2"}, false)
	discovery := &testBlockingECHDiscovery{
		release: make(chan struct{}),
		answer:  m.configs,
	}
	discovery.block.Store(true)

	state := &echState{
		discovery: discovery,
		mode:      ECHModeAuto,
		host:      "dns.example",
		port:      443,
		transport: echTransportDoH,
	}

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			list, ok, err := state.resolve(ctx)
			if err != nil {
				errs <- err
				return
			}
			if !ok || string(list) != string(m.configs) {
				errs <- fmt.Errorf("unexpected ECH config result: ok=%t len=%d", ok, len(list))
			}
		}()
	}

	require.Eventually(t, func() bool { return discovery.calls.Load() == 1 }, time.Second, 5*time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	close(discovery.release)
	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}
	assert.EqualValues(t, 1, discovery.calls.Load(), "concurrent callers must share one refresh")
}

func TestECHStateCancelledRefreshRetries(t *testing.T) {
	m := newTestECHMaterial(t, 103, []string{"h2"}, false)
	discovery := &testBlockingECHDiscovery{
		release: make(chan struct{}),
		answer:  m.configs,
	}
	discovery.block.Store(true)

	state := &echState{
		discovery: discovery,
		mode:      ECHModeAuto,
		host:      "dns.example",
		port:      443,
		transport: echTransportDoH,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, _, err := state.resolve(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.False(t, state.refreshing)

	discovery.block.Store(false)
	list, ok, err := state.resolve(context.Background())
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, m.configs, list)
	assert.EqualValues(t, 2, discovery.calls.Load())
}
