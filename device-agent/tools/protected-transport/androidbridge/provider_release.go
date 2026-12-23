//go:build !rs4dev || !ad5platform

package androidbridge

import (
	broker "github.com/QF1987/device-agent/protectedtransport"
	c "github.com/QF1987/deviceops-protected-proto/contract"
)

func installedProvider(identity broker.EmbeddedIdentity) (*c.Authority, broker.EmbeddedOptions, error) {
	a := c.NewReleaseAuthority()
	return a, broker.EmbeddedOptions{Identity: identity}, a.Check(true)
}

func recordPlatformTestError(err error)             {}
func startPlatformTestHelpers(a *c.Authority) error { return nil }
func stopPlatformTestHelpers(a *c.Authority)        {}
