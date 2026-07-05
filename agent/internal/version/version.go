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

func IsNewerThan(other string) bool {
	var oMaj, oMin, oPatch int
	fmt.Sscanf(other, "%d.%d.%d", &oMaj, &oMin, &oPatch)
	var maj, min, patch int
	fmt.Sscanf(String(), "%d.%d.%d", &maj, &min, &patch)

	if maj != oMaj {
		return maj > oMaj
	}
	if min != oMin {
		return min > oMin
	}
	return patch > oPatch
}
