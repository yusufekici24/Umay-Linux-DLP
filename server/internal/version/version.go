package version

import "fmt"

var (
	Major = "1"
	Minor = "0"
	Patch = "0"

	BuildCommit = "dev"
	BuildDate   = "unknown"
)

func String() string {
	return fmt.Sprintf("%s.%s.%s", Major, Minor, Patch)
}

func Full() string {
	return fmt.Sprintf("%s.%s.%s (commit=%s date=%s)", Major, Minor, Patch, BuildCommit, BuildDate)
}
