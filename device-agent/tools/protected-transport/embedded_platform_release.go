//go:build !rs4dev || !ad5platform

package protectedtransport

func platformEmbeddedOptions(o WorkerOptions) (WorkerOptions, error) { return o, nil }
