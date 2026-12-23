//go:build darwin || (linux && !android)

package protectedtransport

func nativeWitnessSupported() bool { return true }
