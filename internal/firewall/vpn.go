package firewall

import (
	"context"
	"errors"
	"fmt"

	"github.com/qdm12/gluetun/internal/models"
)

func (c *Config) SetVPNConnection(ctx context.Context,
	connection models.Connection, vpnIntf string,
) (err error) {
	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()

	if !c.enabled {
		c.logger.Info("firewall disabled, only updating internal VPN connection")
		c.vpnConnection = connection
		c.vpnIntf = vpnIntf
		return nil
	}

	c.logger.Info("allowing VPN connection...")

	if c.vpnConnection.Equal(connection) && c.vpnIntf == vpnIntf {
		return nil
	}

	if err := c.clearVPNConnection(ctx); err != nil {
		return fmt.Errorf("removing outdated VPN connection rules: %w", err)
	}

	for index, defaultRoute := range c.defaultRoutes {
		if err = c.impl.AcceptOutputTrafficToVPN(ctx, defaultRoute.NetInterface, connection, false); err != nil {
			removeErr := c.removeVPNEndpointRules(ctx, connection, index+1)
			if removeErr != nil {
				c.vpnConnection = connection
			}
			return errors.Join(
				fmt.Errorf("allowing output traffic through VPN connection: %w", err),
				removeErr,
			)
		}
	}

	if err = c.impl.AcceptOutputThroughInterface(ctx, vpnIntf, false); err != nil {
		removeErr := errors.Join(
			c.removeVPNEndpointRules(ctx, connection, len(c.defaultRoutes)),
			c.impl.AcceptOutputThroughInterface(ctx, vpnIntf, true),
		)
		if removeErr != nil {
			c.vpnConnection = connection
			c.vpnIntf = vpnIntf
		}
		return errors.Join(
			fmt.Errorf("accepting output traffic through interface %s: %w", vpnIntf, err),
			removeErr,
		)
	}

	c.vpnConnection = connection
	c.vpnIntf = vpnIntf

	return nil
}

func (c *Config) ClearVPNConnection(ctx context.Context) error {
	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()

	return c.clearVPNConnection(ctx)
}

func (c *Config) clearVPNConnection(ctx context.Context) error {
	if !c.enabled {
		c.vpnConnection = models.Connection{}
		c.vpnIntf = ""
		return nil
	}

	const remove = true
	errs := make([]error, 0)
	if c.vpnConnection.IP.IsValid() {
		for _, defaultRoute := range c.defaultRoutes {
			err := c.impl.AcceptOutputTrafficToVPN(ctx, defaultRoute.NetInterface,
				c.vpnConnection, remove)
			if err != nil {
				errs = append(errs, fmt.Errorf("removing VPN connection rule: %w", err))
			}
		}
	}

	if c.vpnIntf != "" {
		err := c.impl.AcceptOutputThroughInterface(ctx, c.vpnIntf, remove)
		if err != nil {
			errs = append(errs, fmt.Errorf("removing VPN interface rule: %w", err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}

	c.vpnConnection = models.Connection{}
	c.vpnIntf = ""
	return nil
}

func (c *Config) removeVPNEndpointRules(ctx context.Context,
	connection models.Connection, routeCount int,
) error {
	const remove = true
	errs := make([]error, 0)
	for _, defaultRoute := range c.defaultRoutes[:routeCount] {
		err := c.impl.AcceptOutputTrafficToVPN(ctx, defaultRoute.NetInterface,
			connection, remove)
		if err != nil {
			errs = append(errs, fmt.Errorf("removing VPN endpoint rule: %w", err))
		}
	}
	return errors.Join(errs...)
}
