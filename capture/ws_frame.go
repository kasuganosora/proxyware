package capture

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
)

// A WebSocket frame can be paused, edited or replaced. Frames larger than
// this stay on the streaming path: they are forwarded byte-for-byte and never
// offered for editing, just like an oversized response body is never offered
// to a response breakpoint.
const wsBreakMaxBytes = 1 << 20

// WSFrameRule injects one frame into an upgraded connection when its host
// matches. It is declarative so it round-trips through a config set and can be
// enabled from the CLI without a live operator; Once keeps it from turning
// into an endless stream on long-lived sockets.
type WSFrameRule struct {
	Name      string `json:"name,omitempty"`
	Host      string `json:"host,omitempty"`
	Direction string `json:"direction,omitempty"` // client / server / both
	Opcode    int    `json:"opcode,omitempty"`    // 1 text, 2 binary
	Payload   string `json:"payload"`
	Once      bool   `json:"once,omitempty"`
}

const maxWSFrameRules = 16

type wsInjection struct {
	direction string
	opcode    uint8
	payload   []byte
}

// wsFrameOutput serialises whole frames onto one direction of a WebSocket.
// relayWSFrames writes through writeFrame as well, so an injection can never
// be interleaved between a forwarded frame's header and payload.
type wsFrameOutput struct {
	mu     sync.Mutex
	w      io.Writer
	masked bool
	seq    *atomic.Int64
	total  *atomic.Int64
}

func (o *wsFrameOutput) writeFrame(fn func(io.Writer) error) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return fn(o.w)
}

type wsFrameState struct {
	mu      sync.Mutex
	rules   []WSFrameRule
	pending map[int][]wsInjection             // record ID -> queue, drained by the relay
	applied map[string]bool                   // identities of "once" rules already queued
	outputs map[int]map[string]*wsFrameOutput // live relay writers by id/direction
	live    map[int]bool                      // upgraded sessions; rejects stale injections
}

func (r WSFrameRule) normalised() WSFrameRule {
	r.Name = strings.TrimSpace(r.Name)
	r.Host = strings.ToLower(strings.TrimSpace(r.Host))
	r.Direction = strings.ToLower(strings.TrimSpace(r.Direction))
	if r.Direction == "" {
		r.Direction = "both"
	}
	if r.Opcode == 0 {
		r.Opcode = 1
	}
	return r
}

func (r WSFrameRule) Validate() error {
	r = r.normalised()
	switch r.Direction {
	case "client", "server", "both":
	default:
		return fmt.Errorf("WS 注入方向 %q 无效（可用 client/server/both）", r.Direction)
	}
	if r.Opcode < 1 || r.Opcode > 2 {
		return fmt.Errorf("WS 注入 opcode %d 无效（可用 1 文本 / 2 二进制）", r.Opcode)
	}
	if r.Payload == "" {
		return fmt.Errorf("WS 注入内容为空")
	}
	if len(r.Payload) > wsBreakMaxBytes {
		return fmt.Errorf("WS 注入内容过长（%d > %d）", len(r.Payload), wsBreakMaxBytes)
	}
	if r.Host != "" && strings.ContainsAny(r.Host, " \t/;") {
		return fmt.Errorf("WS 注入主机 %q 含非法字符", r.Host)
	}
	return nil
}

func validateWSFrameRules(in []WSFrameRule) error {
	if len(in) > maxWSFrameRules {
		return fmt.Errorf("WS 注入规则过多（%d > %d）", len(in), maxWSFrameRules)
	}
	for i, r := range in {
		if err := r.normalised().Validate(); err != nil {
			return fmt.Errorf("第 %d 条 WS 注入规则无效: %w", i+1, err)
		}
	}
	return nil
}

func (p *Proxy) SetWSFrameRules(in []WSFrameRule) error {
	if err := validateWSFrameRules(in); err != nil {
		return err
	}
	out := make([]WSFrameRule, 0, len(in))
	for _, r := range in {
		out = append(out, r.normalised())
	}
	p.wsFrames.mu.Lock()
	p.wsFrames.rules = out
	p.wsFrames.mu.Unlock()
	return nil
}

func (p *Proxy) WSFrameRules() []WSFrameRule {
	p.wsFrames.mu.Lock()
	defer p.wsFrames.mu.Unlock()
	return append([]WSFrameRule(nil), p.wsFrames.rules...)
}

// queueWSInjections installs the rules that match an upgraded session. Called
// once after the handshake, before either relay starts.
func (p *Proxy) queueWSInjections(id int, host string) {
	p.wsFrames.mu.Lock()
	defer p.wsFrames.mu.Unlock()
	if p.wsFrames.pending == nil {
		p.wsFrames.pending = make(map[int][]wsInjection)
	}
	if p.wsFrames.applied == nil {
		p.wsFrames.applied = make(map[string]bool)
	}
	if p.wsFrames.live == nil {
		p.wsFrames.live = make(map[int]bool)
	}
	p.wsFrames.live[id] = true
	key := strings.ToLower(hostOnly(host))
	p.enqueueWSRules(id, key, true, "")
}

// repeatWSInjections is called before every forwarded frame by one relay.
// Only rules with once=false repeat; a once=true rule was already queued at
// handshake time. direction scopes the queue to this relay: both relays call
// this on the same session, so enqueuing "both" here would leave a second
// copy in the peer's queue and duplicate every injection.
func (p *Proxy) repeatWSInjections(id int, host, direction string) {
	p.wsFrames.mu.Lock()
	defer p.wsFrames.mu.Unlock()
	if p.wsFrames.pending == nil {
		p.wsFrames.pending = make(map[int][]wsInjection)
	}
	p.enqueueWSRules(id, strings.ToLower(hostOnly(host)), false, direction)
}

// enqueueWSRules must be called with wsFrames.mu held. An empty direction
// filter means "every direction" (handshake-time rules); a relay passes its
// own direction so the two relays cannot cross-feed each other's queue.
func (p *Proxy) enqueueWSRules(id int, host string, onceOnly bool, direction string) {
	for _, r := range p.wsFrames.rules {
		if r.Once != onceOnly {
			continue
		}
		if r.Host != "" && !mitmHostMatches(host, r.Host) {
			continue
		}
		mark := ""
		if r.Once {
			// Tracked per session so two sockets on the same host each get
			// exactly one injection.
			mark = fmt.Sprintf("%d|%s|%s|%s", id, r.Name, r.Direction, r.Payload)
			if p.wsFrames.applied[mark] {
				continue
			}
		}
		dirs := []string{r.Direction}
		if r.Direction == "both" {
			dirs = []string{"client", "server"}
		}
		for _, d := range dirs {
			if direction != "" && d != direction {
				continue
			}
			p.wsFrames.pending[id] = append(p.wsFrames.pending[id], wsInjection{
				direction: d, opcode: uint8(r.Opcode), payload: []byte(r.Payload),
			})
		}
		if r.Once {
			p.wsFrames.applied[mark] = true
		}
	}
}

// registerWSOutput publishes the relay's downstream writer for one direction.
// The imperative injection API needs it: a relay blocked in a stream read
// cannot drain a queue until the peer sends another frame, so an operator
// clicking "send" on an idle socket would otherwise see nothing happen.
func (p *Proxy) registerWSOutput(id int, direction string, out *wsFrameOutput) {
	p.wsFrames.mu.Lock()
	defer p.wsFrames.mu.Unlock()
	if p.wsFrames.outputs == nil {
		p.wsFrames.outputs = make(map[int]map[string]*wsFrameOutput)
	}
	if p.wsFrames.live == nil {
		p.wsFrames.live = make(map[int]bool)
	}
	p.wsFrames.live[id] = true
	if p.wsFrames.outputs[id] == nil {
		p.wsFrames.outputs[id] = make(map[string]*wsFrameOutput)
	}
	p.wsFrames.outputs[id][direction] = out
}

func (p *Proxy) unregisterWSOutput(id int, direction string) {
	p.wsFrames.mu.Lock()
	defer p.wsFrames.mu.Unlock()
	if dirs := p.wsFrames.outputs[id]; dirs != nil {
		delete(dirs, direction)
		if len(dirs) == 0 {
			delete(p.wsFrames.outputs, id)
		}
	}
}

// InjectWSFrame sends one text frame on a live WebSocket session. It is the
// imperative counterpart of WSFrameRule, used by the CLI and the GUI send box.
// The frame lock is held for the whole write, so an injected frame can never
// be interleaved with a forwarded frame's header and payload.
func (p *Proxy) InjectWSFrame(sessionID int, direction, payload string) error {
	dir := strings.ToLower(strings.TrimSpace(direction))
	if dir != "client" && dir != "server" {
		return fmt.Errorf("WS 注入方向 %q 无效", direction)
	}
	if payload == "" || len(payload) > wsBreakMaxBytes {
		return fmt.Errorf("WS 注入内容为空或过长")
	}
	if sessionID <= 0 {
		return fmt.Errorf("WS 会话 ID 无效")
	}
	p.wsFrames.mu.Lock()
	var out *wsFrameOutput
	if dirs := p.wsFrames.outputs[sessionID]; dirs != nil {
		out = dirs[dir]
	}
	if out == nil {
		// No relay yet (handshake still in flight): keep the queue semantics
		// so nothing is silently lost. A session that never upgraded (or has
		// already closed) must fail loudly instead of leaking a dead queue.
		if !p.wsFrames.live[sessionID] {
			p.wsFrames.mu.Unlock()
			return fmt.Errorf("WS 会话 #%d 不存在或已结束", sessionID)
		}
		if p.wsFrames.pending == nil {
			p.wsFrames.pending = make(map[int][]wsInjection)
		}
		p.wsFrames.pending[sessionID] = append(p.wsFrames.pending[sessionID],
			wsInjection{direction: dir, opcode: 1, payload: []byte(payload)})
		p.wsFrames.mu.Unlock()
		return nil
	}
	p.wsFrames.mu.Unlock()

	frame, err := encodeWSFrame(1, []byte(payload), out.masked)
	if err != nil {
		return err
	}
	if err := out.writeFrame(func(w io.Writer) error {
		_, err := w.Write(frame)
		return err
	}); err != nil {
		return fmt.Errorf("WS 注入写入失败: %w", err)
	}
	out.total.Add(int64(len(frame)))
	p.publishWSFrame(sessionID, dir, 1, true, wsPreview([]byte(payload)), true,
		len(payload), out.seq, out.total)
	return nil
}

func (p *Proxy) takeWSInjections(id int, direction string) []wsInjection {
	p.wsFrames.mu.Lock()
	defer p.wsFrames.mu.Unlock()
	queue := p.wsFrames.pending[id]
	if len(queue) == 0 {
		return nil
	}
	var out []wsInjection
	rest := queue[:0]
	for _, in := range queue {
		if in.direction == direction {
			out = append(out, in)
		} else {
			rest = append(rest, in)
		}
	}
	if len(rest) == 0 {
		delete(p.wsFrames.pending, id)
	} else {
		p.wsFrames.pending[id] = rest
	}
	return out
}

// forgetWSInjections drops the per-session state when a socket closes, so a
// long-running proxy does not accumulate one entry per WebSocket.
func (p *Proxy) forgetWSInjections(id int) {
	p.wsFrames.mu.Lock()
	defer p.wsFrames.mu.Unlock()
	delete(p.wsFrames.pending, id)
	delete(p.wsFrames.live, id)
	delete(p.wsFrames.outputs, id)
	prefix := fmt.Sprintf("%d|", id)
	for k := range p.wsFrames.applied {
		if strings.HasPrefix(k, prefix) {
			delete(p.wsFrames.applied, k)
		}
	}
}

// encodeWSFrame builds a single unfragmented frame. Client-to-server frames
// must be masked (RFC 6455); server-to-client frames must not be.
func encodeWSFrame(opcode uint8, payload []byte, masked bool) ([]byte, error) {
	if opcode < 1 || opcode > 2 {
		return nil, fmt.Errorf("不支持的 WS opcode %d", opcode)
	}
	n := len(payload)
	head := 2
	switch {
	case n < 126:
	case n <= 0xffff:
		head += 2
	default:
		head += 8
	}
	var mask [4]byte
	if masked {
		head += 4
		if _, err := rand.Read(mask[:]); err != nil {
			return nil, err
		}
	}
	b := make([]byte, head+n)
	b[0] = 0x80 | opcode
	off := 2
	switch {
	case n < 126:
		b[1] = byte(n)
	case n <= 0xffff:
		b[1] = 126
		binary.BigEndian.PutUint16(b[2:4], uint16(n))
		off = 4
	default:
		b[1] = 127
		binary.BigEndian.PutUint64(b[2:10], uint64(n))
		off = 10
	}
	if masked {
		b[1] |= 0x80
		copy(b[off:off+4], mask[:])
		off += 4
	}
	copy(b[off:], payload)
	if masked {
		for i := range payload {
			b[off+i] ^= mask[i%4]
		}
	}
	return b, nil
}
