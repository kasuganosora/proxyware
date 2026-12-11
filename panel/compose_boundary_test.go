package panel

import (
	"strings"
	"testing"

	localcapture "proxyware/capture"
)

// The 新建 button is the Proxyman "Compose" entry: it must clear the loaded
// source so the resulting session does not claim a stale ReplayOf, and the
// button must stay inside the replay form's geometry.
func TestNewRequestButtonComposesBlankSpec(t *testing.T) {
	c := newKernelController(t)
	c.store.Add(&localcapture.Record{
		Method: "GET", URL: "http://api.example.com/original",
		Host: "api.example.com", Path: "/original", Scheme: "http", Status: "200",
	})
	c.refresh()
	c.setView("replay")
	c.LoadReplayRecord(c.records[c.selected])
	if c.rpFromID <= 0 || c.rpURL.Value() == "" {
		t.Fatal("fixture did not load a source request")
	}
	drainMessages(c)
	clickButton(t, c, c.rpNew.ElementID())
	if c.rpFromID != 0 || c.rpID.Value() != "" || c.rpURL.Value() != "" ||
		c.rpHeaders.Value() != "" || c.rpBody.Value() != "" {
		t.Fatalf("new request kept old form data: from=%d id=%q url=%q",
			c.rpFromID, c.rpID.Value(), c.rpURL.Value())
	}
	if c.rpMethod.Value() != "GET" || !strings.Contains(c.rpInfo.Text(), "新建请求") {
		t.Errorf("compose hint/method = %q / %q", c.rpMethod.Value(), c.rpInfo.Text())
	}
	if !strings.Contains(lastMessage(c), "已新建空白请求") {
		t.Errorf("message = %q", lastMessage(c))
	}
	c.rpURL.SetValue("http://example.com/from-scratch")
	spec, err := c.ReplaySpecFromEditor()
	if err != nil {
		t.Fatalf("blank editor cannot produce a valid spec: %v", err)
	}
	if spec.FromID != 0 || spec.Method != "GET" || spec.URL != "http://example.com/from-scratch" {
		t.Errorf("composed spec = %+v", spec)
	}
}

func TestNewRequestButtonLayoutInRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	c, root := newController(t, env.tree, env.cfg,
		localcapture.NewStore(), localcapture.NewProxy("127.0.0.1:0", localcapture.NewStore()))
	c.setView("replay")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	btn := env.tree.Get(c.rpNew.ElementID()).Layout().Bounds
	batch := env.tree.Get(c.rpBatch.ElementID()).Layout().Bounds
	if btn.Width <= 0 || btn.Height <= 0 {
		t.Fatalf("new button has empty bounds: %+v", btn)
	}
	if btn.X < batch.X+batch.Width {
		t.Errorf("new button overlaps batch button: %+v vs %+v", btn, batch)
	}
	m := c.frame.metrics(1280, 800)
	if btn.X+btn.Width > m.formX+m.formW {
		t.Errorf("new button overflows the detail column: %+v", btn)
	}
	if env.cfg.TextRenderer != nil {
		// Button.draw uses maxW = bounds.Width - LabelInset()*2.
		nb := c.rpNew
		if want := env.cfg.TextRenderer.MeasureText("新建", nb.FontSize()) +
			nb.LabelInset()*2; want > btn.Width {
			t.Errorf("new button label needs %.0fpt but has %.0fpt", want, btn.Width)
		}
	}
}
