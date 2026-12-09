package capture

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strconv"
	"strings"
)

// csvCell neutralises spreadsheet formula injection. Captured URLs, notes and
// tags are attacker-controlled text; a leading =, +, - or @ would be executed
// when the report is opened in Excel/Sheets. Prefixing an apostrophe keeps the
// original characters visible while forcing a text cell.
func csvCell(s string) string {
	if s == "" {
		return s
	}
	if s[0] == '\t' || s[0] == '\r' {
		return "'" + s
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t':
			continue
		case '=', '+', '-', '@':
			return "'" + s
		default:
			return s
		}
	}
	return s
}

// ExportCSV writes a flat session table suitable for spreadsheets. Like the
// other exports it is written atomically, so a failed write cannot truncate a
// report the operator is already reading.
func (s *Store) ExportCSV(path string) (int, error) {
	records := s.Snapshot()
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	header := []string{
		"id", "method", "host", "path", "status", "reason", "proto",
		"duration_ms", "request_bytes", "response_bytes", "source",
		"mitm", "tunnel", "rule_hits", "note", "tags",
	}
	if err := w.Write(header); err != nil {
		return 0, err
	}
	for i := range records {
		r := &records[i]
		row := []string{
			strconv.Itoa(r.ID), csvCell(r.Method), csvCell(r.Host), csvCell(r.Path),
			csvCell(r.Status), csvCell(r.Reason), csvCell(r.ProtocolLabel()),
			strconv.FormatFloat(float64(r.Duration.Microseconds())/1000, 'f', 2, 64),
			strconv.Itoa(r.ReqSize), strconv.Itoa(r.RespSize), csvCell(r.Source),
			strconv.FormatBool(r.MITM), strconv.FormatBool(r.Tunnel),
			csvCell(strings.Join(r.RuleHits, " ")), csvCell(r.Note),
			csvCell(strings.Join(r.Tags, " ")),
		}
		if err := w.Write(row); err != nil {
			return 0, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return 0, fmt.Errorf("写入 CSV 失败: %w", err)
	}
	if err := atomicWriteFile(path, buf.Bytes(), 0644); err != nil {
		return 0, fmt.Errorf("写入 %s 失败: %w", path, err)
	}
	return len(records), nil
}

// ExportMarkdown writes a short traffic report: aggregate stats followed by
// the session table. It is intentionally text-only so it can be pasted into
// an issue or a chat message.
func (s *Store) ExportMarkdown(path string) (int, error) {
	records := s.Snapshot()
	st := s.Stats()
	var b strings.Builder
	b.WriteString("# 抓包会话报告\n\n")
	fmt.Fprintf(&b, "| 指标 | 值 |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| 会话数 | %d |\n| 错误 | %d |\n| CONNECT 隧道 | %d |\n| 回放 | %d |\n",
		st.Total, st.Errors, st.Tunnels, st.Replays)
	fmt.Fprintf(&b, "| 下行字节 | %d |\n| 上行字节 | %d |\n| 平均耗时 | %s |\n\n",
		st.BytesIn, st.BytesOut, st.AvgDuration)
	b.WriteString("| # | 方法 | 主机 | 路径 | 状态 | 协议 | 耗时 | 大小 | 来源 |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for i := range records {
		r := &records[i]
		fmt.Fprintf(&b, "| %d | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			r.ID, mdCell(r.Method), mdCell(r.Host), mdCell(r.Path), mdCell(r.StatusLabel()),
			mdCell(r.ProtocolLabel()), mdCell(r.DurationLabel()), mdCell(r.SizeLabel()),
			mdCell(r.Source))
	}
	if err := atomicWriteFile(path, []byte(b.String()), 0644); err != nil {
		return 0, fmt.Errorf("写入报告失败: %w", err)
	}
	return len(records), nil
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}
