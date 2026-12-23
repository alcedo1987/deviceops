// Owned fixture target: never an installer, shell or arbitrary package launcher.
package main

import (
	"io"
	"os"
)

func main() {
	if !development {
		os.Exit(2)
	}
	var b [6]byte
	if _, e := io.ReadFull(os.Stdin, b[:]); e != nil || string(b[:]) != "START\n" {
		os.Exit(3)
	}
	if n, e := os.Stdout.Write([]byte("RS4_OWNED_STARTED\n")); e != nil || n != 18 {
		os.Exit(4)
	}
}
