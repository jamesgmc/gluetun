package vpn

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/qdm12/gluetun/internal/configuration/settings"
	"github.com/qdm12/gluetun/internal/constants/vpn"
)

type endpointRotator struct {
	mutex  sync.Mutex
	states map[string]*endpointRotationState
}

type endpointRotationState struct {
	addresses     []netip.Addr
	failureCounts map[netip.Addr]uint
	nextIndex     int
	selected      netip.Addr
}

func newEndpointRotator() *endpointRotator {
	return &endpointRotator{states: make(map[string]*endpointRotationState)}
}

func resolveWireguardEndpoint(ctx context.Context, resolver Resolver,
	hostname string, ipv6Internet bool, rotator *endpointRotator,
	logger interface{ Info(string) },
) (netip.Addr, error) {
	addresses, err := resolver.ResolveName(ctx, hostname)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolving endpoint hostname %q: %w", hostname, err)
	}

	logger.Info(fmt.Sprintf("WireGuard endpoint hostname %q resolved to DNS addresses: %v",
		hostname, addresses))

	addresses = usableEndpointAddresses(addresses, ipv6Internet)
	if len(addresses) == 0 {
		return netip.Addr{}, fmt.Errorf("resolving endpoint hostname %q: no reachable IP addresses found", hostname)
	}

	logger.Info(fmt.Sprintf("WireGuard endpoint hostname %q has reachable addresses: %v",
		hostname, addresses))

	address, previous, rotated := rotator.next(hostname, addresses)
	if rotated {
		logger.Info(fmt.Sprintf("rotating WireGuard endpoint %q from %s to %s",
			hostname, previous, address))
	}
	logger.Info(fmt.Sprintf("selected WireGuard endpoint %q at %s", hostname, address))

	return address, nil
}

func usableEndpointAddresses(addresses []netip.Addr, ipv6Internet bool) []netip.Addr {
	ipv4Addresses := make([]netip.Addr, 0, len(addresses))
	ipv6Addresses := make([]netip.Addr, 0, len(addresses))
	seen := make(map[netip.Addr]struct{}, len(addresses))

	for _, address := range addresses {
		address = address.Unmap()
		if !address.IsValid() || address.IsUnspecified() {
			continue
		}
		if _, exists := seen[address]; exists {
			continue
		}
		seen[address] = struct{}{}

		switch {
		case address.Is4():
			ipv4Addresses = append(ipv4Addresses, address)
		case address.Is6() && ipv6Internet:
			ipv6Addresses = append(ipv6Addresses, address)
		}
	}

	return append(ipv6Addresses, ipv4Addresses...)
}

func (r *endpointRotator) next(hostname string, addresses []netip.Addr) (
	selected, previous netip.Addr, rotated bool,
) {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	state, exists := r.states[hostname]
	if !exists {
		state = &endpointRotationState{
			failureCounts: make(map[netip.Addr]uint),
		}
		r.states[hostname] = state
	}

	available := make(map[netip.Addr]struct{}, len(addresses))
	for _, address := range addresses {
		available[address] = struct{}{}
	}
	for address := range state.failureCounts {
		if _, exists := available[address]; !exists {
			delete(state.failureCounts, address)
		}
	}
	previous = state.selected

	state.addresses = append(state.addresses[:0], addresses...)
	state.nextIndex %= len(addresses)
	selectedIndex := state.nextIndex
	selectedFailures := state.failureCounts[addresses[selectedIndex]]
	for offset := 1; offset < len(addresses); offset++ {
		index := (state.nextIndex + offset) % len(addresses)
		failures := state.failureCounts[addresses[index]]
		if failures < selectedFailures {
			selectedIndex = index
			selectedFailures = failures
		}
	}

	selected = addresses[selectedIndex]
	rotated = state.selected.IsValid() && state.selected != selected
	state.selected = selected
	return selected, previous, rotated
}

func (r *endpointRotator) failed(hostname string, address netip.Addr) {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	state, exists := r.states[hostname]
	if !exists {
		return
	}
	state.failureCounts[address]++
	for index, candidate := range state.addresses {
		if candidate == address {
			state.nextIndex = (index + 1) % len(state.addresses)
			return
		}
	}
}

func (r *endpointRotator) succeeded(hostname string, address netip.Addr) {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	state, exists := r.states[hostname]
	if !exists {
		return
	}
	clear(state.failureCounts)
	state.selected = address
	for index, candidate := range state.addresses {
		if candidate == address {
			state.nextIndex = index
			return
		}
	}
}

func wireguardEndpointHostname(vpnSettings settings.VPN) string {
	if vpnSettings.Type != vpn.Wireguard {
		return ""
	}
	hostname := vpnSettings.Provider.ServerSelection.Wireguard.EndpointHostname
	if hostname == nil {
		return ""
	}
	return *hostname
}

func (l *Loop) usesWireguardEndpointHostname() bool {
	return wireguardEndpointHostname(l.state.GetSettings()) != ""
}

func (l *Loop) recordWireguardEndpointFailure(hostname string, address netip.Addr, err error) {
	if hostname == "" || !address.IsValid() {
		return
	}
	l.endpointRotator.failed(hostname, address)
	l.logger.Warnf("WireGuard endpoint %q at %s failed: %s",
		hostname, address, err)
}

func (l *Loop) recordWireguardEndpointSuccess(hostname string, address netip.Addr) {
	if hostname == "" || !address.IsValid() {
		return
	}
	l.endpointRotator.succeeded(hostname, address)
	l.resetBackoff()
	l.logger.Info("WireGuard endpoint connectivity recovered at " + address.String())
}

func (l *Loop) resetBackoff() {
	l.backoffMu.Lock()
	l.backoffTime = defaultBackoffTime
	l.backoffMu.Unlock()
}

func (l *Loop) nextBackoffTime() time.Duration {
	l.backoffMu.Lock()
	defer l.backoffMu.Unlock()

	delay, nextDelay := nextBackoff(l.backoffTime, l.usesWireguardEndpointHostname())
	l.backoffTime = nextDelay
	return delay
}

func nextBackoff(current time.Duration, capped bool) (delay, next time.Duration) {
	const backoffMultiplier = 2

	delay = current
	if !capped {
		return delay, current * backoffMultiplier
	}

	const maximumBackoffTime = time.Minute
	if delay > maximumBackoffTime {
		delay = maximumBackoffTime
	}
	if delay >= maximumBackoffTime/2 {
		return delay, maximumBackoffTime
	}
	return delay, delay * backoffMultiplier
}

func (l *Loop) waitBeforeRetry(ctx context.Context) bool {
	delay := l.nextBackoffTime()
	l.logger.Info("retrying in " + delay.String())
	timer := time.NewTimer(delay)
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		if !timer.Stop() {
			<-timer.C
		}
		return false
	}
}
