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

func IsNewerThan(other string) bool { return Newer(String(), other) }

// Newer candidate'ın current'tan KESİNLİKLE büyük olup olmadığını döner
// (eşit → false). Güncelleme yardımcısı sürüm düşürmeyi/eşitliği bu şekilde
// reddeder; ayrıştırılamayan sürüm 0.0.0 sayılır (yani asla "yeni" olmaz).
func Newer(candidate, current string) bool {
	parse := func(v string) [3]int {
		var p [3]int
		fmt.Sscanf(v, "%d.%d.%d", &p[0], &p[1], &p[2])
		return p
	}
	c, o := parse(candidate), parse(current)
	for i := range c {
		if c[i] != o[i] {
			return c[i] > o[i]
		}
	}
	return false
}
