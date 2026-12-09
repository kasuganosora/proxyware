package panel

import (
	"strings"
	"testing"

	"github.com/kasuganosora/ui/widget"
)

// Several AppKit environments in one process used to crash with
// "NSWindow should only be instantiated on the main thread!". This asserts
// the dispatcher keeps every platform/window/render/teardown job on the main
// OS thread, so the full package can be tested with one go test invocation.
func TestMultipleMetalEnvironmentsInOneProcess(t *testing.T) {
	for i := 0; i < 3; i++ {
		env := newTestEnv(t, 640, 400)
		root := widget.NewDiv(env.tree, env.cfg)
		env.tree.AppendChild(env.tree.Root(), root.ElementID())
		env.renderFrames(root, 2)
		img, err := env.screenshot()
		if err != nil {
			env.close()
			t.Fatalf("environment %d screenshot: %v", i, err)
		}
		if img.Bounds().Dx() <= 0 || img.Bounds().Dy() <= 0 {
			env.close()
			t.Fatalf("environment %d captured an empty frame", i)
		}
		env.close()
	}
}

// A panic in a job must become an error instead of killing the dispatcher,
// which owns the main OS thread for the rest of the test binary.
func TestOnMainThreadRecoversAndKeepsServing(t *testing.T) {
	err := onMainThread(func() error { panic("job boom") })
	if err == nil || !strings.Contains(err.Error(), "job boom") {
		t.Fatalf("panic was not reported as an error: %v", err)
	}
	if err := onMainThread(func() error { return nil }); err != nil {
		t.Fatalf("dispatcher stopped serving after a panic: %v", err)
	}
}
