package capture

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOnboardingEndpointsServeCAAndGuide(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	if err := p.EnableMITM(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	p.EnablePAC(SystemProxyConfig{Host: "127.0.0.1", Port: 8888})

	capReq := httptest.NewRequest(http.MethodGet, OnboardingCAPath, nil)
	capRec := httptest.NewRecorder()
	p.handle(capRec, capReq)
	if capRec.Code != http.StatusOK {
		t.Fatalf("CA download = %d: %s", capRec.Code, capRec.Body.String())
	}
	if !strings.Contains(capRec.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatal("CA endpoint did not return a PEM certificate")
	}
	if got := capRec.Header().Get("Content-Disposition"); !strings.Contains(got, "proxyware-ca.pem") {
		t.Errorf("CA download is not an attachment: %q", got)
	}

	guideRec := httptest.NewRecorder()
	p.handle(guideRec, httptest.NewRequest(http.MethodGet, OnboardingPath, nil))
	if guideRec.Code != http.StatusOK || !strings.Contains(guideRec.Body.String(), "Proxyware") {
		t.Fatalf("onboarding page = %d: %s", guideRec.Code, guideRec.Body.String())
	}
	for _, want := range []string{OnboardingCAPath, "/proxy.pac", p.CA().Fingerprint()} {
		if !strings.Contains(guideRec.Body.String(), want) {
			t.Errorf("onboarding page missing %q", want)
		}
	}
}

func TestOnboardingDoesNotShadowForwardProxyRequests(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	if err := p.EnableMITM(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	// Absolute-form is a forward-proxy request to some origin: it must not
	// be answered with our own CA, even when the path looks like ours.
	req := httptest.NewRequest(http.MethodGet, "http://example.com"+OnboardingCAPath, nil)
	req.RequestURI = "http://example.com" + OnboardingCAPath
	if IsOnboardingPath(req) {
		t.Fatal("absolute-form request was treated as a local endpoint")
	}
	for _, path := range []string{OnboardingPath, OnboardingCAPath} {
		local := httptest.NewRequest(http.MethodGet, path, nil)
		if !IsOnboardingPath(local) {
			t.Errorf("local GET %s not recognised", path)
		}
		local.Method = http.MethodPost
		if IsOnboardingPath(local) {
			t.Errorf("POST %s must not be served as a local endpoint", path)
		}
	}
}

func TestOnboardingWithoutMITMHasNoCA(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	rec := httptest.NewRecorder()
	p.handle(rec, httptest.NewRequest(http.MethodGet, OnboardingCAPath, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("no-MITM CA download = %d, want 404", rec.Code)
	}
	info := p.OnboardingInfo()
	if info.MITMEnabled || info.Fingerprint != "" {
		t.Errorf("info claims a CA without MITM: %+v", info)
	}
	page := OnboardingHTML(info)
	if strings.Contains(page, "下载 CA 证书 (PEM)") {
		t.Error("page offers a CA download while MITM is off")
	}
	guide := OnboardingGuide(info)
	if !strings.Contains(guide, "未启用") {
		t.Errorf("guide does not say MITM is off: %s", guide)
	}
}

func TestOnboardingRemoteEndpointsAndEscaping(t *testing.T) {
	info := OnboardingInfo{
		Host: "127.0.0.1", Port: 8888,
		LANAddresses: []string{"192.0.2.7", "198.51.100.9"},
		MITMEnabled:  true, Fingerprint: "<script>", PACEnabled: true,
		PACURL: "http://127.0.0.1:8888/proxy.pac",
	}
	hosts := info.RemoteEndpoints()
	if len(hosts) != 2 || hosts[0] != "192.0.2.7:8888" {
		t.Fatalf("remote endpoints = %v", hosts)
	}
	if strings.Contains(OnboardingHTML(info), "<script>") {
		t.Fatal("fingerprint was injected unescaped into the page")
	}
	guide := OnboardingGuide(info)
	if !strings.Contains(guide, "192.0.2.7:8888") || !strings.Contains(guide, "http://198.51.100.9:8888"+OnboardingCAPath) {
		t.Errorf("guide missing remote CA endpoints:\n%s", guide)
	}
	if got := LANIPv4Addresses(); got == nil {
		t.Log("no LAN address on this host; the empty-list branch is covered by the guide")
	}
}
