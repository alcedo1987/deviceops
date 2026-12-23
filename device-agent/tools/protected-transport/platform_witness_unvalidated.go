//go:build windows || android

package protectedtransport

// The selected Go native witness is pinned by signed WorkerSHA and schema engine.
func nativeWitnessSupported() bool { return true }
