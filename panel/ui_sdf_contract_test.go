package panel

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var uiRequirementRe = regexp.MustCompile(`(?m)^\s*github\.com/kasuganosora/ui\s+(v\d+)\.(\d+)\.(\d+)`)

// uiVersion parses the GoUI requirement from go.mod contents.
func uiVersion(mod string) (major, minor, patch int, raw string, ok bool) {
	m := uiRequirementRe.FindStringSubmatch(mod)
	if m == nil {
		return 0, 0, 0, "", false
	}
	nums := make([]int, 3)
	for i := 0; i < 3; i++ {
		n, err := strconv.Atoi(strings.TrimPrefix(m[i+1], "v"))
		if err != nil {
			return 0, 0, 0, "", false
		}
		nums[i] = n
	}
	return nums[0], nums[1], nums[2], m[1] + "." + m[2] + "." + m[3], true
}

func uiVersionAtLeast(mod string, wantMajor, wantMinor, wantPatch int) bool {
	major, minor, patch, _, ok := uiVersion(mod)
	if !ok {
		return false
	}
	if major != wantMajor {
		return major > wantMajor
	}
	if minor != wantMinor {
		return minor > wantMinor
	}
	return patch >= wantPatch
}

// The GUI renders through GoUI's rounded-rect SDF pipeline. v0.4.11 was the
// first release where Metal and every fallback backend (GL, Vulkan, DX9,
// DX11) share the same SDF body, outside-only AA band, 1px AA pad and
// physical-pixel radii; v0.4.12 brings the Godot embedding host's CPU
// SoftwareBackend to the same contract, including real rounded backdrop blur.
// Pinning the floor here stops a dependency tidy from silently taking the GUI
// back to older shaders; the real-frame tests in this package then still
// exercise the aligned Metal renderer.
func TestGoUIVersionIncludesMetalAlignedSDF(t *testing.T) {
	mod, err := os.ReadFile("../go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	major, minor, patch, raw, ok := uiVersion(string(mod))
	if !ok {
		t.Fatal("go.mod has no parseable github.com/kasuganosora/ui requirement")
	}
	if !uiVersionAtLeast(string(mod), 0, 4, 12) {
		t.Errorf("ui %d.%d.%d predates the Metal-aligned SDF (need >= 0.4.12)", major, minor, patch)
	}

	sum, err := os.ReadFile("../go.sum")
	if err != nil {
		t.Fatalf("read go.sum: %v", err)
	}
	if !strings.Contains(string(sum), "github.com/kasuganosora/ui "+raw+" h1:") {
		t.Errorf("go.sum is missing the module checksum for ui %s", raw)
	}
}

// TestUIVersionFloorRejectsOldShaders proves the floor above is real: the
// versions predating the full backend alignment must be rejected.
func TestUIVersionFloorRejectsOldShaders(t *testing.T) {
	cases := []struct {
		version string
		want    bool
	}{
		{"v0.4.6", false},
		{"v0.4.10", false},
		{"v0.4.11", false},
		{"v0.4.12", true},
		{"v0.5.0", true},
		{"v1.0.0", true},
	}
	for _, c := range cases {
		mod := "module proxyware\n\nrequire (\n\tgithub.com/kasuganosora/ui " + c.version + "\n)\n"
		if got := uiVersionAtLeast(mod, 0, 4, 12); got != c.want {
			t.Errorf("ui %s: atLeast = %v, want %v", c.version, got, c.want)
		}
	}
	if uiVersionAtLeast("module proxyware\n", 0, 4, 12) {
		t.Error("a go.mod without the ui requirement must not pass the floor")
	}
}
