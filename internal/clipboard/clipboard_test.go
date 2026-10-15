package clipboard

import (
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
func has(names ...string) func(string) bool {
	return func(n string) bool {
		for _, x := range names {
			if x == n {
				return true
			}
		}
		return false
	}
}

func TestPick(t *testing.T) {
	cases := []struct {
		name string
		goos string
		env  map[string]string
		has  []string
		want string // first word of the copy command, or "" for an error
	}{
		{"mac", "darwin", nil, nil, "pbcopy"},
		{"windows", "windows", nil, nil, "powershell"},
		{"wayland", "linux", map[string]string{"WAYLAND_DISPLAY": "w0", "DISPLAY": ":0"}, []string{"wl-copy", "wl-paste", "xclip"}, "wl-copy"},
		{"wayland without tools falls back to x11", "linux", map[string]string{"WAYLAND_DISPLAY": "w0", "DISPLAY": ":0"}, []string{"xclip"}, "xclip"},
		{"x11 xclip", "linux", map[string]string{"DISPLAY": ":0"}, []string{"xclip", "xsel"}, "xclip"},
		{"x11 xsel", "linux", map[string]string{"DISPLAY": ":0"}, []string{"xsel"}, "xsel"},
		{"headless", "linux", nil, []string{"xclip"}, ""},
		{"no tools", "linux", map[string]string{"DISPLAY": ":0"}, nil, ""},
	}
	for _, c := range cases {
		got, err := pick(c.goos, env(c.env), has(c.has...))
		switch {
		case c.want == "" && err == nil:
			t.Errorf("%s: expected an error", c.name)
		case c.want != "" && (err != nil || got.copyArgs[0] != c.want):
			t.Errorf("%s: got %v, %v; want %s", c.name, got.copyArgs, err, c.want)
		}
	}
	_, err := pick("linux", env(nil), has())
	if err == nil || !strings.Contains(err.Error(), "xclip") {
		t.Errorf("error should hint at tools to install: %v", err)
	}
}

func TestWaylandClearUsesClearFlag(t *testing.T) {
	got, _ := pick("linux", env(map[string]string{"WAYLAND_DISPLAY": "w0"}), has("wl-copy", "wl-paste"))
	if strings.Join(got.clearArgs, " ") != "wl-copy --clear" {
		t.Fatalf("clearArgs = %v", got.clearArgs)
	}
}
