package monitor

import (
	"strings"
	"testing"
)

func TestMaskSensitiveArgs(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"mysql bitisik", "mysql -u root -pS3cret db", "mysql -u root -p*** db"},
		{"password=", "app --password=hunter2 --v", "app --password=*** --v"},
		{"password bosluk", "app --password hunter2 run", "app --password *** run"},
		{"passwd", "app --passwd hunter2", "app --passwd ***"},
		{"token", "cli --token abc123 x", "cli --token *** x"},
		{"secret=", "cli --secret=abc123", "cli --secret=***"},
		{"api-key", "cli --api-key abc123", "cli --api-key ***"},
		{"curl -u", "curl -u admin:pw123 https://h/x", "curl -u admin:*** https://h/x"},
		{"curl --user", "curl --user admin:pw123 https://h", "curl --user admin:*** https://h"},
		{"curl -u kullanici adi yalniz", "mysql -u root", "mysql -u root"},
		{"url", "git clone https://bob:pw123@git.example.com/r.git", "git clone https://bob:***@git.example.com/r.git"},
		{"bearer", `curl -H "Authorization: Bearer abc.def" https://h`, `curl -H "Authorization: Bearer ***" https://h`},
		{"basic", `curl -H 'Authorization: Basic dXNlcjpwdw==' https://h`, `curl -H 'Authorization: Basic ***' https://h`},
		{"env PASSWORD", "env PASSWORD=pw123 ./run", "env PASSWORD=*** ./run"},
		{"env _TOKEN", "GITHUB_TOKEN=ghp_x ./run", "GITHUB_TOKEN=*** ./run"},
		{"env _SECRET tirnak", `APP_SECRET="a b c" ./run`, `APP_SECRET=*** ./run`},
		{"sshpass", "sshpass -p pw123 ssh host", "sshpass -p *** ssh host"},
		{"zararsiz", "ls -la /home && mkdir -p /tmp/x", "ls -la /home && mkdir -p /tmp/x"},
	}
	for _, c := range cases {
		got := maskSensitiveArgs(c.in)
		if got != c.want {
			t.Errorf("%s: maskSensitiveArgs(%q) = %q, beklenen %q", c.name, c.in, got, c.want)
		}
		for _, leak := range []string{"S3cret", "hunter2", "abc123", "pw123", "ghp_x", "abc.def", "dXNlcjpwdw", "a b c"} {
			if strings.Contains(got, leak) {
				t.Errorf("%s: sır sızdı: %q", c.name, got)
			}
		}
	}
}
