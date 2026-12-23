package main

import (
	"fmt"
	broker "github.com/QF1987/device-agent/protectedtransport"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	"os"
)

func main() {
	_ = broker.ErrUnknown
	a := c.NewReleaseAuthority()
	if a.Check(true) != nil {
		fmt.Fprintln(os.Stderr, "START_DISABLED_NOT_PROVEN: real provider loader absent; local candidate only")
		os.Exit(2)
	}
	os.Exit(2)
}
