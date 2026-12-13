package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/qdm12/gluetun/internal/models"
	"github.com/qdm12/gluetun/internal/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type vpnRuleImpl struct {
	firewallImpl
	calls              []string
	removeEndpointErr  error
	removeInterfaceErr error
	addEndpointErr     error
}

func (m *vpnRuleImpl) AcceptOutputTrafficToVPN(_ context.Context, intf string,
	connection models.Connection, remove bool,
) error {
	action := "add"
	if remove {
		action = "remove"
	}
	m.calls = append(m.calls, fmt.Sprintf("endpoint:%s:%s:%s:%d:%s",
		intf, connection.IP, connection.Protocol, connection.Port, action))

	if remove {
		return m.removeEndpointErr
	}
	return m.addEndpointErr
}

func (m *vpnRuleImpl) AcceptOutputThroughInterface(_ context.Context,
	intf string, remove bool,
) error {
	action := "add"
	if remove {
		action = "remove"
	}
	m.calls = append(m.calls, fmt.Sprintf("interface:%s:%s", intf, action))
	if remove {
		return m.removeInterfaceErr
	}
	return nil
}

func Test_Config_SetVPNConnection(t *testing.T) {
	t.Parallel()

	oldConnection := models.Connection{
		IP:       netip.MustParseAddr("203.0.113.1"),
		Port:     51820,
		Protocol: "udp",
	}
	newConnection := models.Connection{
		IP:       netip.MustParseAddr("203.0.113.2"),
		Port:     51820,
		Protocol: "udp",
	}

	testCases := map[string]struct {
		removeEndpointErr  error
		expectedCalls      []string
		expectedConnection models.Connection
		errMessage         string
	}{
		"replacing endpoint removes old rules before adding new rules": {
			expectedCalls: []string{
				"endpoint:eth0:203.0.113.1:udp:51820:remove",
				"endpoint:eth1:203.0.113.1:udp:51820:remove",
				"interface:wg0:remove",
				"endpoint:eth0:203.0.113.2:udp:51820:add",
				"endpoint:eth1:203.0.113.2:udp:51820:add",
				"interface:wg1:add",
			},
			expectedConnection: newConnection,
		},
		"failed old rule removal prevents adding new endpoint": {
			removeEndpointErr: errors.New("iptables delete failed"),
			expectedCalls: []string{
				"endpoint:eth0:203.0.113.1:udp:51820:remove",
				"endpoint:eth1:203.0.113.1:udp:51820:remove",
				"interface:wg0:remove",
			},
			expectedConnection: oldConnection,
			errMessage:         "removing outdated VPN connection rules",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			impl := &vpnRuleImpl{removeEndpointErr: testCase.removeEndpointErr}
			config := &Config{
				logger: &testLogger{},
				impl:   impl,
				defaultRoutes: []routing.DefaultRoute{
					{NetInterface: "eth0"},
					{NetInterface: "eth1"},
				},
				enabled:       true,
				vpnConnection: oldConnection,
				vpnIntf:       "wg0",
			}

			err := config.SetVPNConnection(t.Context(), newConnection, "wg1")
			if testCase.errMessage != "" {
				require.ErrorContains(t, err, testCase.errMessage)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, testCase.expectedCalls, impl.calls)
			assert.Equal(t, testCase.expectedConnection, config.vpnConnection)
		})
	}
}

func Test_Config_ClearVPNConnection(t *testing.T) {
	t.Parallel()

	oldConnection := models.Connection{
		IP:       netip.MustParseAddr("203.0.113.1"),
		Port:     51820,
		Protocol: "udp",
	}
	impl := &vpnRuleImpl{}
	config := &Config{
		logger: &testLogger{},
		impl:   impl,
		defaultRoutes: []routing.DefaultRoute{
			{NetInterface: "eth0"},
			{NetInterface: "eth1"},
		},
		enabled:       true,
		vpnConnection: oldConnection,
		vpnIntf:       "wg0",
	}

	err := config.ClearVPNConnection(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{
		"endpoint:eth0:203.0.113.1:udp:51820:remove",
		"endpoint:eth1:203.0.113.1:udp:51820:remove",
		"interface:wg0:remove",
	}, impl.calls)
	assert.Equal(t, models.Connection{}, config.vpnConnection)
	assert.Empty(t, config.vpnIntf)
}

func Test_Config_ClearVPNConnection_attemptsAllRulesOnError(t *testing.T) {
	t.Parallel()

	oldConnection := models.Connection{
		IP:       netip.MustParseAddr("203.0.113.1"),
		Port:     51820,
		Protocol: "udp",
	}
	impl := &vpnRuleImpl{
		removeEndpointErr:  errors.New("iptables endpoint delete failed"),
		removeInterfaceErr: errors.New("iptables interface delete failed"),
	}
	config := &Config{
		logger: &testLogger{},
		impl:   impl,
		defaultRoutes: []routing.DefaultRoute{
			{NetInterface: "eth0"},
			{NetInterface: "eth1"},
		},
		enabled:       true,
		vpnConnection: oldConnection,
		vpnIntf:       "wg0",
	}

	err := config.ClearVPNConnection(t.Context())
	require.ErrorContains(t, err, "removing VPN connection rule")
	require.ErrorContains(t, err, "removing VPN interface rule")
	assert.Equal(t, []string{
		"endpoint:eth0:203.0.113.1:udp:51820:remove",
		"endpoint:eth1:203.0.113.1:udp:51820:remove",
		"interface:wg0:remove",
	}, impl.calls)
	assert.Equal(t, oldConnection, config.vpnConnection)
	assert.Equal(t, "wg0", config.vpnIntf)
}

func Test_Config_SetVPNConnection_rollsBackPartialEndpointRules(t *testing.T) {
	t.Parallel()

	newConnection := models.Connection{
		IP:       netip.MustParseAddr("203.0.113.2"),
		Port:     51820,
		Protocol: "udp",
	}
	impl := &vpnRuleImpl{addEndpointErr: errors.New("iptables add failed")}
	config := &Config{
		logger: &testLogger{},
		impl:   impl,
		defaultRoutes: []routing.DefaultRoute{
			{NetInterface: "eth0"},
			{NetInterface: "eth1"},
		},
		enabled: true,
	}

	err := config.SetVPNConnection(t.Context(), newConnection, "wg0")
	require.ErrorContains(t, err, "allowing output traffic through VPN connection")
	assert.Equal(t, []string{
		"endpoint:eth0:203.0.113.2:udp:51820:add",
		"endpoint:eth0:203.0.113.2:udp:51820:remove",
	}, impl.calls)
	assert.Equal(t, models.Connection{}, config.vpnConnection)
	assert.Empty(t, config.vpnIntf)
}

func Test_Config_SetVPNConnection_tracksRulesWhenRollbackFails(t *testing.T) {
	t.Parallel()

	newConnection := models.Connection{
		IP:       netip.MustParseAddr("203.0.113.2"),
		Port:     51820,
		Protocol: "udp",
	}
	impl := &vpnRuleImpl{
		addEndpointErr:    errors.New("iptables add failed"),
		removeEndpointErr: errors.New("iptables rollback failed"),
	}
	config := &Config{
		logger: &testLogger{},
		impl:   impl,
		defaultRoutes: []routing.DefaultRoute{
			{NetInterface: "eth0"},
			{NetInterface: "eth1"},
		},
		enabled: true,
	}

	err := config.SetVPNConnection(t.Context(), newConnection, "wg0")
	require.ErrorContains(t, err, "iptables rollback failed")
	assert.Equal(t, newConnection, config.vpnConnection)
}
