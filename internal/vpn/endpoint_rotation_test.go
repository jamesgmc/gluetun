package vpn

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_usableEndpointAddresses(t *testing.T) {
	t.Parallel()

	ipv4a := netip.MustParseAddr("198.51.100.1")
	ipv4b := netip.MustParseAddr("198.51.100.2")
	ipv6a := netip.MustParseAddr("2001:db8::1")

	testCases := map[string]struct {
		addresses    []netip.Addr
		ipv6Internet bool
		expected     []netip.Addr
	}{
		"ipv4 only": {
			addresses: []netip.Addr{ipv4a, ipv4b},
			expected:  []netip.Addr{ipv4a, ipv4b},
		},
		"ipv6 is ignored without internet connectivity": {
			addresses:    []netip.Addr{ipv6a, ipv4a},
			ipv6Internet: false,
			expected:     []netip.Addr{ipv4a},
		},
		"ipv6 is preferred with internet connectivity": {
			addresses:    []netip.Addr{ipv4a, ipv6a, ipv4b},
			ipv6Internet: true,
			expected:     []netip.Addr{ipv6a, ipv4a, ipv4b},
		},
		"unusable and duplicate addresses are removed": {
			addresses: []netip.Addr{
				netip.Addr{},
				netip.IPv4Unspecified(),
				ipv4a,
				ipv4a,
			},
			expected: []netip.Addr{ipv4a},
		},
		"no reachable address": {
			addresses: []netip.Addr{ipv6a},
			expected:  []netip.Addr{},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, testCase.expected,
				usableEndpointAddresses(testCase.addresses, testCase.ipv6Internet))
		})
	}
}

func Test_endpointRotator_next(t *testing.T) {
	t.Parallel()

	addresses := []netip.Addr{
		netip.MustParseAddr("198.51.100.1"),
		netip.MustParseAddr("198.51.100.2"),
		netip.MustParseAddr("198.51.100.3"),
	}

	rotator := newEndpointRotator()
	selected, _, rotated := rotator.next("vpn.example", addresses)
	require.Equal(t, addresses[0], selected)
	require.False(t, rotated)

	rotator.failed("vpn.example", selected)
	selected, previous, rotated := rotator.next("vpn.example", addresses)
	require.Equal(t, addresses[1], selected)
	require.Equal(t, addresses[0], previous)
	require.True(t, rotated)

	rotator.failed("vpn.example", selected)
	selected, _, _ = rotator.next("vpn.example", addresses)
	require.Equal(t, addresses[2], selected)

	rotator.failed("vpn.example", selected)
	selected, _, _ = rotator.next("vpn.example", addresses)
	require.Equal(t, addresses[0], selected)
}

func Test_endpointRotator_succeeded(t *testing.T) {
	t.Parallel()

	addresses := []netip.Addr{
		netip.MustParseAddr("198.51.100.1"),
		netip.MustParseAddr("198.51.100.2"),
	}
	rotator := newEndpointRotator()

	first, _, _ := rotator.next("vpn.example", addresses)
	rotator.failed("vpn.example", first)
	second, _, _ := rotator.next("vpn.example", addresses)
	require.Equal(t, addresses[1], second)

	rotator.succeeded("vpn.example", second)
	selected, _, _ := rotator.next("vpn.example", addresses)
	assert.Equal(t, second, selected)

	rotator.failed("vpn.example", second)
	selected, _, _ = rotator.next("vpn.example", addresses)
	assert.Equal(t, first, selected)
}

type endpointSequenceResolver struct {
	addresses [][]netip.Addr
	errors    []error
	calls     int
}

func (r *endpointSequenceResolver) ResolveName(_ context.Context, _ string) (
	[]netip.Addr, error,
) {
	index := r.calls
	r.calls++
	if r.errors[index] != nil {
		return nil, r.errors[index]
	}
	return r.addresses[index], nil
}

func Test_resolveWireguardEndpoint(t *testing.T) {
	t.Parallel()

	firstAddress := netip.MustParseAddr("198.51.100.1")
	secondAddress := netip.MustParseAddr("198.51.100.2")
	changedAddress := netip.MustParseAddr("198.51.100.3")
	resolver := &endpointSequenceResolver{
		addresses: [][]netip.Addr{
			nil,
			{firstAddress, secondAddress},
			{changedAddress},
		},
		errors: []error{
			errors.New("temporary DoH outage"),
			nil,
			nil,
		},
	}
	rotator := newEndpointRotator()
	logger := &mockInfoLogger{}

	_, err := resolveWireguardEndpoint(t.Context(), resolver, "vpn.example", false,
		rotator, logger)
	require.ErrorContains(t, err, "temporary DoH outage")

	resolvedAddress, err := resolveWireguardEndpoint(t.Context(), resolver,
		"vpn.example", false, rotator, logger)
	require.NoError(t, err)
	assert.Equal(t, firstAddress, resolvedAddress)

	rotator.failed("vpn.example", resolvedAddress)
	resolvedAddress, err = resolveWireguardEndpoint(t.Context(), resolver,
		"vpn.example", false, rotator, logger)
	require.NoError(t, err)
	assert.Equal(t, changedAddress, resolvedAddress)
	assert.Equal(t, 3, resolver.calls)
}

func Test_nextBackoff(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		current  time.Duration
		capped   bool
		expected time.Duration
		next     time.Duration
	}{
		"hostname retries double": {
			current:  15 * time.Second,
			capped:   true,
			expected: 15 * time.Second,
			next:     30 * time.Second,
		},
		"hostname retries continue doubling": {
			current:  30 * time.Second,
			capped:   true,
			expected: 30 * time.Second,
			next:     60 * time.Second,
		},
		"hostname retries cap at one minute": {
			current:  60 * time.Second,
			capped:   true,
			expected: 60 * time.Second,
			next:     60 * time.Second,
		},
		"oversized hostname delay is capped": {
			current:  2 * time.Minute,
			capped:   true,
			expected: 60 * time.Second,
			next:     60 * time.Second,
		},
		"other VPN retries retain existing doubling": {
			current:  60 * time.Second,
			capped:   false,
			expected: 60 * time.Second,
			next:     120 * time.Second,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			delay, nextDelay := nextBackoff(testCase.current, testCase.capped)
			assert.Equal(t, testCase.expected, delay)
			assert.Equal(t, testCase.next, nextDelay)
		})
	}
}

func Test_Loop_resetBackoff(t *testing.T) {
	t.Parallel()

	loop := &Loop{backoffTime: time.Minute}
	loop.resetBackoff()

	assert.Equal(t, defaultBackoffTime, loop.backoffTime)
}
