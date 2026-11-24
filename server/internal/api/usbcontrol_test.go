package api

import "testing"

func TestValidateUSBControl(t *testing.T) {
	cases := []struct {
		in string
		ok bool
	}{
		{`{"mode":"off","allowlist":[]}`, true},
		{`{"mode":"block_unlisted","allowlist":[{"vid_pid":"0781:5581","serial":"X"}],"usb_write":"block","fanotify_fail":"closed"}`, true},
		{`{"mode":"nope"}`, false},
		{`{"mode":"audit","allowlist":[{"vid_pid":"zz:1"}]}`, false},
		{`{"mode":"audit","usb_write":"x"}`, false},
		{`{"mode":"audit","fanotify_timeout_ms":99999}`, false},
		{`not json`, false},
	}
	for _, c := range cases {
		if (validateUSBControl(c.in) == nil) != c.ok {
			t.Errorf("%s: beklenen ok=%v", c.in, c.ok)
		}
	}
}
