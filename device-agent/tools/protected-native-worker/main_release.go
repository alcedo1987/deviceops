//go:build !rs4dev

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "START_DISABLED_NOT_PROVEN: native worker has no real provider loader")
	os.Exit(2)
}
