//go:build !rs4dev || !ad5platform

package main

import (
	"fmt"
	"os"
)

func main() { fmt.Fprintln(os.Stderr, "START_DISABLED: S2 local-test harness absent"); os.Exit(2) }
