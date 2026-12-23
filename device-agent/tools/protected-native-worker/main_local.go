//go:build rs4dev

package main

import (
	"fmt"
	"os"
)

func main() {
	if e := serve(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
}
