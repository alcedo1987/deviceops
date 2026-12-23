package main

import (
	"fmt"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	host "github.com/QF1987/terminal-agent-go/internal/protectedhost"
	"os"
)

func main() {
	_ = host.ErrUnknown
	a := c.NewReleaseAuthority()
	if a.Check(true) != nil {
		fmt.Fprintln(os.Stderr, "START_DISABLED_NOT_PROVEN: real provider loader absent; local candidate only")
		os.Exit(2)
	}
	os.Exit(2)
}
