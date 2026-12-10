package main

import (
	"strings"
	"testing"

	"proxyware/capture"
)

func TestTimingTableReportsPhasesAndMissingTraces(t *testing.T) {
	records := []capture.Record{
		{ID: 1, Method: "GET", Host: "a.example.com", Status: "200"},
		{ID: 2, Method: "GET", Host: "b.example.com", Status: "200",
			Timing: &capture.Timing{Connect: 3.5, Send: 0.2, Wait: 1.1, Receive: 0.3, Reused: true}},
	}
	got := timingTable(records)
	if !strings.Contains(got, "首字节") || !strings.Contains(got, "TCP") {
		t.Fatalf("timing table has no header: %s", got)
	}
	if !strings.Contains(got, "无分阶段耗时") {
		t.Errorf("session without a trace was not explained: %s", got)
	}
	if !strings.Contains(got, "复用连接") || !strings.Contains(got, "3.5") {
		t.Errorf("phases/reuse were not rendered: %s", got)
	}
}
