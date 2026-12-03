package quic

import (
	"bytes"
	"container/heap"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"math"
	mrand "math/rand"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

// ============================================================================
// S12: High-Precision Min-Heap Event-Wheel Link & Bottleneck Simulator
//   - Zero per-packet time.AfterFunc goroutines (1 timer + min-heap per pipe)
//   - Pooled packet byte slices (minimal GC pressure at multi-Gbps rates)
//   - Implements internal udp.Conn (Capabilities{DF: true, ECN: true})
//   - Supports Tail-Drop FIFO, RFC 8289 CoDel + ECN CE marking, Dynamic MTU,
//     NAT source-port rebinding, SkipInitial=0 handshake loss, and N-flow
//     heterogeneous-RTT shared bottlenecks (compatible with testing/synctest).
// ============================================================================

var simBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, protocol.MaxPacketBufferSize)
		return &b
	},
}

type aqmKind uint8

const (
	aqmTailDrop aqmKind = iota
	aqmCoDelECN
)

type scheduledPkt struct {
	deliverAt time.Time
	seq       uint64
	from      *net.UDPAddr
	to        *net.UDPAddr
	bufPtr    *[]byte
	dataLen   int
	ecn       protocol.ECN
}

type pktMinHeap []scheduledPkt

func (h pktMinHeap) Len() int { return len(h) }
func (h pktMinHeap) Less(i, j int) bool {
	if h[i].deliverAt.Equal(h[j].deliverAt) {
		return h[i].seq < h[j].seq
	}
	return h[i].deliverAt.Before(h[j].deliverAt)
}
func (h pktMinHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *pktMinHeap) Push(x any)   { *h = append(*h, x.(scheduledPkt)) }
func (h *pktMinHeap) Pop() any     { old := *h; n := len(old); x := old[n-1]; *h = old[:n-1]; return x }

type simPipeConfig struct {
	rateBps       float64       // bytes/sec; 0 = infinite
	oneWayDelay   time.Duration // base propagation delay
	maxQueueDelay time.Duration // tail-drop FIFO max queuing delay (when aqm == aqmTailDrop)
	mtu           int           // 0 = 1500
	aqm           aqmKind
	codelTarget   time.Duration
	codelInterval time.Duration

	// Random & burst erasure parameters (skipInitial defaults to 0: no handshake exemption!)
	skipInitial int64
	dropProb    float64
	useGE       bool
	pG2B, pB2G  float64
	epsG, epsB  float64
	reorderProb float64
	reorderMax  time.Duration
	dupProb     float64
	blackout    bool
}

// simPipe models a unidirectional link or shared bottleneck queue with a single
// min-heap delivery goroutine instead of per-packet timers.
type simPipe struct {
	mu     sync.Mutex
	cfg    simPipeConfig
	rng    *mrand.Rand
	geBad  bool
	seqGen uint64

	// Serialization + CoDel state
	nextTxTime     time.Time
	firstAboveTime time.Time
	dropNext       time.Time
	codelCount     int
	codelLastCount int
	codelDropping  bool

	// Min-heap delivery schedule
	pq     pktMinHeap
	wakeCh chan struct{}
	closed bool
	wg     sync.WaitGroup

	deliverFn func(p scheduledPkt)

	// Telemetry counters
	sentPkts  atomic.Int64
	sentBytes atomic.Int64
	randDrops atomic.Int64
	qDrops    atomic.Int64
	mtuDrops  atomic.Int64
	ecnMarked atomic.Int64
	reordered atomic.Int64
}

func newSimPipe(cfg simPipeConfig, seed int64, deliverFn func(scheduledPkt)) *simPipe {
	if cfg.mtu <= 0 {
		cfg.mtu = 1500
	}
	if cfg.codelTarget <= 0 {
		cfg.codelTarget = 5 * time.Millisecond
	}
	if cfg.codelInterval <= 0 {
		cfg.codelInterval = 100 * time.Millisecond
	}
	p := &simPipe{
		cfg:       cfg,
		rng:       mrand.New(mrand.NewSource(seed)),
		wakeCh:    make(chan struct{}, 1),
		deliverFn: deliverFn,
	}
	heap.Init(&p.pq)
	p.wg.Add(1)
	go p.runLoop()
	return p
}

func (p *simPipe) updateConfig(fn func(c *simPipeConfig)) {
	p.mu.Lock()
	fn(&p.cfg)
	p.mu.Unlock()
}

func (p *simPipe) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()
	select {
	case p.wakeCh <- struct{}{}:
	default:
	}
	p.wg.Wait()
	p.mu.Lock()
	for len(p.pq) > 0 {
		it := heap.Pop(&p.pq).(scheduledPkt)
		if it.bufPtr != nil {
			simBufPool.Put(it.bufPtr)
		}
	}
	p.mu.Unlock()
}

func (p *simPipe) enqueue(from, to *net.UDPAddr, raw []byte, ecn protocol.ECN, extraDelay time.Duration) {
	pktIdx := p.sentPkts.Add(1)
	p.sentBytes.Add(int64(len(raw)))

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	cfg := p.cfg

	// 1. Strict DF MTU enforcement
	if cfg.mtu > 0 && len(raw) > cfg.mtu {
		p.mu.Unlock()
		p.mtuDrops.Add(1)
		return
	}

	now := time.Now()

	// 2. Bottleneck serialization + Queue / AQM (Tail-Drop FIFO or RFC 8289 CoDel+ECN)
	var serDur time.Duration
	if cfg.rateBps > 0 {
		serDur = time.Duration(float64(len(raw)) / cfg.rateBps * float64(time.Second))
	}
	var sojourn time.Duration
	var txDone time.Time
	if cfg.rateBps <= 0 || p.nextTxTime.Before(now) {
		p.nextTxTime = now.Add(serDur)
		txDone = p.nextTxTime
		sojourn = 0
	} else {
		sojourn = p.nextTxTime.Sub(now)
		if cfg.aqm == aqmTailDrop && cfg.maxQueueDelay > 0 && sojourn+serDur > cfg.maxQueueDelay {
			p.mu.Unlock()
			p.qDrops.Add(1)
			return
		}
		if cfg.aqm == aqmCoDelECN && cfg.maxQueueDelay > 0 && sojourn+serDur > cfg.maxQueueDelay {
			// Hard safety cap on buffer size
			p.mu.Unlock()
			p.qDrops.Add(1)
			return
		}
		p.nextTxTime = p.nextTxTime.Add(serDur)
		txDone = p.nextTxTime
	}

	// RFC 8289 CoDel sojourn evaluation at virtual/scheduled dequeue time
	if cfg.aqm == aqmCoDelECN && cfg.rateBps > 0 {
		deqTime := txDone
		above := sojourn >= cfg.codelTarget && sojourn+serDur > time.Duration(float64(cfg.mtu)/cfg.rateBps*float64(time.Second))
		okToDrop := false
		if !above {
			p.firstAboveTime = time.Time{}
		} else if p.firstAboveTime.IsZero() {
			p.firstAboveTime = deqTime.Add(cfg.codelInterval)
		} else if !deqTime.Before(p.firstAboveTime) {
			okToDrop = true
		}

		applyCongestionAction := func() (dropped bool) {
			if ecn == protocol.ECT0 || ecn == protocol.ECT1 || ecn == protocol.ECNCE {
				ecn = protocol.ECNCE
				p.ecnMarked.Add(1)
				return false
			}
			// Undo serialization time for dropped packet
			p.nextTxTime = p.nextTxTime.Add(-serDur)
			p.qDrops.Add(1)
			return true
		}

		if p.codelDropping {
			if !okToDrop {
				p.codelDropping = false
			} else if !deqTime.Before(p.dropNext) {
				p.codelCount++
				p.dropNext = p.dropNext.Add(time.Duration(float64(cfg.codelInterval) / math.Sqrt(float64(p.codelCount))))
				if applyCongestionAction() {
					p.mu.Unlock()
					return
				}
			}
		} else if okToDrop {
			p.codelDropping = true
			delta := p.codelCount - p.codelLastCount
			p.codelCount = 1
			if delta > 1 && deqTime.Sub(p.dropNext) < 16*cfg.codelInterval {
				p.codelCount = delta
			}
			p.dropNext = deqTime.Add(time.Duration(float64(cfg.codelInterval) / math.Sqrt(float64(p.codelCount))))
			p.codelLastCount = p.codelCount
			if applyCongestionAction() {
				p.mu.Unlock()
				return
			}
		}
	}

	// 3. Wireless / physical channel erasure (after consuming bottleneck wire time)
	if pktIdx > cfg.skipInitial {
		drop := cfg.blackout
		if !drop && cfg.useGE {
			if !p.geBad {
				if p.rng.Float64() < cfg.pG2B {
					p.geBad = true
				}
			} else {
				if p.rng.Float64() < cfg.pB2G {
					p.geBad = false
				}
			}
			ep := cfg.epsG
			if p.geBad {
				ep = cfg.epsB
			}
			if p.rng.Float64() < ep {
				drop = true
			}
		}
		if !drop && cfg.dropProb > 0 && p.rng.Float64() < cfg.dropProb {
			drop = true
		}
		if drop {
			p.mu.Unlock()
			p.randDrops.Add(1)
			return
		}
	}

	copies := 1
	if pktIdx > cfg.skipInitial && cfg.dupProb > 0 && p.rng.Float64() < cfg.dupProb {
		copies = 2
	}

	needWake := false
	for c := 0; c < copies; c++ {
		var jitter time.Duration
		if pktIdx > cfg.skipInitial && cfg.reorderProb > 0 && cfg.reorderMax > 0 && p.rng.Float64() < cfg.reorderProb {
			jitter = time.Duration(p.rng.Int63n(int64(cfg.reorderMax)))
			p.reordered.Add(1)
		}
		deliverAt := txDone.Add(cfg.oneWayDelay + extraDelay + jitter)
		bufPtr := simBufPool.Get().(*[]byte)
		if len(*bufPtr) < len(raw) {
			nb := make([]byte, len(raw))
			bufPtr = &nb
		}
		n := copy(*bufPtr, raw)
		p.seqGen++
		wasEarlier := len(p.pq) == 0 || deliverAt.Before(p.pq[0].deliverAt)
		heap.Push(&p.pq, scheduledPkt{
			deliverAt: deliverAt,
			seq:       p.seqGen,
			from:      from,
			to:        to,
			bufPtr:    bufPtr,
			dataLen:   n,
			ecn:       ecn,
		})
		if wasEarlier {
			needWake = true
		}
	}
	p.mu.Unlock()

	if needWake {
		select {
		case p.wakeCh <- struct{}{}:
		default:
		}
	}
}

func (p *simPipe) runLoop() {
	defer p.wg.Done()
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return
		}
		if len(p.pq) == 0 {
			p.mu.Unlock()
			<-p.wakeCh
			continue
		}
		now := time.Now()
		nextAt := p.pq[0].deliverAt
		if !nextAt.After(now) {
			// Pop batch of all ready packets at once to minimize lock churn!
			var ready [32]scheduledPkt
			nReady := 0
			for len(p.pq) > 0 && nReady < len(ready) && !p.pq[0].deliverAt.After(now) {
				ready[nReady] = heap.Pop(&p.pq).(scheduledPkt)
				nReady++
			}
			moreReady := len(p.pq) > 0 && !p.pq[0].deliverAt.After(now)
			p.mu.Unlock()

			for i := 0; i < nReady; i++ {
				p.deliverFn(ready[i])
			}
			if moreReady {
				continue
			}
			continue
		}
		wait := nextAt.Sub(now)
		p.mu.Unlock()

		if timer == nil {
			timer = time.NewTimer(wait)
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(wait)
		}

		select {
		case <-timer.C:
		case <-p.wakeCh:
		}
	}
}

// simRouter routes packets between simulated endpoints over directional or shared pipes.
type simRouter struct {
	mu          sync.RWMutex
	endpoints   map[string]*simEndpointConn
	uplinkPipes map[string]*simPipe // per-source or shared pipe
	extraDelay  map[string]time.Duration
	defaultPipe *simPipe
	ownedPipes  []*simPipe
}

func newSimRouter() *simRouter {
	return &simRouter{
		endpoints:   make(map[string]*simEndpointConn),
		uplinkPipes: make(map[string]*simPipe),
		extraDelay:  make(map[string]time.Duration),
	}
}

func (r *simRouter) deliver(p scheduledPkt) {
	r.mu.RLock()
	dst := r.endpoints[p.to.String()]
	r.mu.RUnlock()
	if dst == nil {
		if p.bufPtr != nil {
			simBufPool.Put(p.bufPtr)
		}
		return
	}
	dst.deliver(p)
}

func (r *simRouter) newPipe(cfg simPipeConfig, seed int64) *simPipe {
	sp := newSimPipe(cfg, seed, r.deliver)
	r.mu.Lock()
	r.ownedPipes = append(r.ownedPipes, sp)
	r.mu.Unlock()
	return sp
}

func (r *simRouter) registerEndpoint(ep *simEndpointConn, pipe *simPipe, extraOneWay time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := ep.currentAddr().String()
	r.endpoints[key] = ep
	if pipe != nil {
		r.uplinkPipes[key] = pipe
	}
	if extraOneWay > 0 {
		r.extraDelay[key] = extraOneWay
	}
}

// rebindEndpoint atomically moves an endpoint to a new UDPAddr (simulating NAT rebinding!).
func (r *simRouter) rebindEndpoint(ep *simEndpointConn, newAddr *net.UDPAddr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	oldKey := ep.currentAddr().String()
	newKey := newAddr.String()
	pipe := r.uplinkPipes[oldKey]
	ed := r.extraDelay[oldKey]
	delete(r.endpoints, oldKey)
	delete(r.uplinkPipes, oldKey)
	delete(r.extraDelay, oldKey)

	ep.addrVal.Store(newAddr)
	r.endpoints[newKey] = ep
	if pipe != nil {
		r.uplinkPipes[newKey] = pipe
	}
	if ed > 0 {
		r.extraDelay[newKey] = ed
	}
}

func (r *simRouter) route(from, to *net.UDPAddr, raw []byte, ecn protocol.ECN) {
	r.mu.RLock()
	fromKey := from.String()
	pipe := r.uplinkPipes[fromKey]
	if pipe == nil {
		pipe = r.defaultPipe
	}
	ed := r.extraDelay[fromKey]
	// Also add destination's extraDelay if asymmetric per-endpoint RTT is configured
	ed += r.extraDelay[to.String()]
	r.mu.RUnlock()
	if pipe != nil {
		pipe.enqueue(from, to, raw, ecn, ed)
	}
}

func (r *simRouter) Close() {
	r.mu.Lock()
	pipes := r.ownedPipes
	r.ownedPipes = nil
	eps := make([]*simEndpointConn, 0, len(r.endpoints))
	for _, ep := range r.endpoints {
		eps = append(eps, ep)
	}
	r.mu.Unlock()

	for _, ep := range eps {
		_ = ep.Close()
	}
	for _, p := range pipes {
		p.Close()
	}
}

// simEndpointConn implements both net.PacketConn and rawConn with ECN + DF support.
type simEndpointConn struct {
	router   *simRouter
	addrVal  atomic.Pointer[net.UDPAddr]
	cap      connCapabilities
	rxCh     chan scheduledPkt
	closedCh chan struct{}

	mu           sync.Mutex
	closed       bool
	readDeadline time.Time
	deadlineCh   chan struct{}

	sentPkts atomic.Int64
	rcvdPkts atomic.Int64
	rxDrops  atomic.Int64
}

var (
	_ net.PacketConn = &simEndpointConn{}
	_ rawConn        = &simEndpointConn{}
)

func newSimEndpointConn(r *simRouter, addr *net.UDPAddr, rxBufPkts int, enableDF, enableECN bool) *simEndpointConn {
	if rxBufPkts <= 0 {
		rxBufPkts = 4096
	}
	ep := &simEndpointConn{
		router:     r,
		cap:        connCapabilities{DF: enableDF, ECN: enableECN},
		rxCh:       make(chan scheduledPkt, rxBufPkts),
		closedCh:   make(chan struct{}),
		deadlineCh: make(chan struct{}, 1),
	}
	ep.addrVal.Store(addr)
	return ep
}

func (c *simEndpointConn) currentAddr() *net.UDPAddr    { return c.addrVal.Load() }
func (c *simEndpointConn) LocalAddr() net.Addr          { return c.addrVal.Load() }
func (c *simEndpointConn) capabilities() connCapabilities { return c.cap }

func (c *simEndpointConn) deliver(p scheduledPkt) {
	select {
	case <-c.closedCh:
		if p.bufPtr != nil {
			simBufPool.Put(p.bufPtr)
		}
		return
	default:
	}
	select {
	case c.rxCh <- p:
		c.rcvdPkts.Add(1)
	default:
		if p.bufPtr != nil {
			simBufPool.Put(p.bufPtr)
		}
		c.rxDrops.Add(1)
	}
}

func (c *simEndpointConn) dequeuePacket() (scheduledPkt, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return scheduledPkt{}, net.ErrClosed
		}
		dl := c.readDeadline
		c.mu.Unlock()

		var dlCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return scheduledPkt{}, context.DeadlineExceeded
			}
			t := time.NewTimer(rem)
			dlCh = t.C
			defer t.Stop()
		}

		select {
		case p := <-c.rxCh:
			return p, nil
		case <-c.closedCh:
			return scheduledPkt{}, net.ErrClosed
		case <-c.deadlineCh:
			continue
		case <-dlCh:
			return scheduledPkt{}, context.DeadlineExceeded
		}
	}
}

func (c *simEndpointConn) ReadPacket() (receivedPacket, error) {
	sp, err := c.dequeuePacket()
	if err != nil {
		return receivedPacket{}, err
	}
	buf := getPacketBuffer()
	buf.Data = buf.Data[:protocol.MaxPacketBufferSize]
	n := copy(buf.Data, (*sp.bufPtr)[:sp.dataLen])
	simBufPool.Put(sp.bufPtr)
	ecn := sp.ecn
	if !c.cap.ECN {
		ecn = protocol.ECNUnsupported
	}
	return receivedPacket{
		buffer:     buf,
		remoteAddr: sp.from,
		rcvTime:    monotime.Now(),
		data:       buf.Data[:n],
		ecn:        ecn,
	}, nil
}

func (c *simEndpointConn) ReadFrom(b []byte) (int, net.Addr, error) {
	sp, err := c.dequeuePacket()
	if err != nil {
		return 0, nil, err
	}
	n := copy(b, (*sp.bufPtr)[:sp.dataLen])
	simBufPool.Put(sp.bufPtr)
	return n, sp.from, nil
}

func (c *simEndpointConn) WritePacket(b []byte, addr net.Addr, _ []byte, _ uint16, ecn protocol.ECN) (int, error) {
	select {
	case <-c.closedCh:
		return 0, net.ErrClosed
	default:
	}
	uaddr, ok := addr.(*net.UDPAddr)
	if !ok {
		var err error
		uaddr, err = net.ResolveUDPAddr("udp", addr.String())
		if err != nil {
			return 0, err
		}
	}
	c.sentPkts.Add(1)
	c.router.route(c.currentAddr(), uaddr, b, ecn)
	return len(b), nil
}

func (c *simEndpointConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	return c.WritePacket(b, addr, nil, 0, protocol.ECNUnsupported)
}

func (c *simEndpointConn) SetDeadline(t time.Time) error      { return c.SetReadDeadline(t) }
func (c *simEndpointConn) SetWriteDeadline(t time.Time) error { return nil }
func (c *simEndpointConn) SetReadBuffer(int) error            { return nil }
func (c *simEndpointConn) SetWriteBuffer(int) error           { return nil }
func (c *simEndpointConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	select {
	case c.deadlineCh <- struct{}{}:
	default:
	}
	return nil
}

func (c *simEndpointConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.closedCh)
	c.mu.Unlock()
	for {
		select {
		case p := <-c.rxCh:
			if p.bufPtr != nil {
				simBufPool.Put(p.bufPtr)
			}
		default:
			return nil
		}
	}
}

// newBiDiSimPair creates a client-server simulated pair with full DF + ECN capabilities.
func newBiDiSimPair(
	fwdCfg, revCfg simPipeConfig,
	seed int64,
	enableDF, enableECN bool,
) (rtr *simRouter, cliConn, srvConn *simEndpointConn, fwdPipe, revPipe *simPipe) {
	rtr = newSimRouter()
	cliAddr := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 40001}
	srvAddr := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 4433}
	fwdPipe = rtr.newPipe(fwdCfg, seed+1)
	revPipe = rtr.newPipe(revCfg, seed+2)
	cliConn = newSimEndpointConn(rtr, cliAddr, 8192, enableDF, enableECN)
	srvConn = newSimEndpointConn(rtr, srvAddr, 8192, enableDF, enableECN)
	rtr.registerEndpoint(cliConn, fwdPipe, 0)
	rtr.registerEndpoint(srvConn, revPipe, 0)
	return
}

// ============================================================================
// S12A: Multi-Gbps Min-Heap Link Simulator Benchmark & Zero-Timer-Storm Proof
// ============================================================================
func TestS12_MinHeapLinkSim_MultiGbpsAndZeroTimerStorm(t *testing.T) {
	if testing.Short() {
		t.Skip("skipped with -short")
	}
	baseGoroutines := runtime.NumGoroutine()

	const payloadSize = 24 * 1024 * 1024 // 24 MB encrypted transfer over 2 Gbps / 10ms RTT / 5% loss
	payload, wantHash := makeDeterministicData(12, payloadSize)

	fwdCfg := simPipeConfig{
		rateBps:     2000.0 * 1e6 / 8.0, // 2.0 Gbps!
		oneWayDelay: 5 * time.Millisecond,
		dropProb:    0.05,
		mtu:         1450,
	}
	revCfg := simPipeConfig{
		rateBps:     2000.0 * 1e6 / 8.0,
		oneWayDelay: 5 * time.Millisecond,
		mtu:         1450,
	}
	rtr, cliConn, srvConn, fwdPipe, _ := newBiDiSimPair(fwdCfg, revCfg, 12001, true, true)
	defer rtr.Close()

	srvTr := &Transport{Conn: srvConn}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliConn}
	defer cliTr.Close()

	cfg := &Config{
		InitialPacketSize:              1400,
		InitialStreamReceiveWindow:     32 << 20,
		MaxStreamReceiveWindow:         64 << 20,
		InitialConnectionReceiveWindow: 64 << 20,
		MaxConnectionReceiveWindow:     128 << 20,
		EnableBBRv3:                    true,
		EnableFEC:                      true,
	}
	ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var gotHash [32]byte
	var peakGoroutines atomic.Int64
	srvDone := make(chan error, 1)
	go func() {
		sc, err := ln.Accept(ctx)
		if err != nil {
			srvDone <- err
			return
		}
		st, err := sc.AcceptStream(ctx)
		if err != nil {
			srvDone <- err
			return
		}
		h := sha256.New()
		buf := make([]byte, 128*1024)
		for {
			if g := int64(runtime.NumGoroutine()); g > peakGoroutines.Load() {
				peakGoroutines.Store(g)
			}
			n, rerr := st.Read(buf)
			if n > 0 {
				h.Write(buf[:n])
			}
			if rerr == io.EOF {
				copy(gotHash[:], h.Sum(nil))
				srvDone <- nil
				return
			}
			if rerr != nil {
				srvDone <- rerr
				return
			}
		}
	}()

	cc, err := cliTr.Dial(ctx, srvConn.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
	require.NoError(t, err)
	defer cc.CloseWithError(0, "done")

	t0 := time.Now()
	st, err := cc.OpenStreamSync(ctx)
	require.NoError(t, err)
	_, err = st.Write(payload)
	require.NoError(t, err)
	require.NoError(t, st.Close())
	require.NoError(t, <-srvDone)
	dur := time.Since(t0)

	require.Equal(t, wantHash, gotHash)
	goodputMbps := float64(payloadSize*8) / (dur.Seconds() * 1e6)
	extraGoroutines := peakGoroutines.Load() - int64(baseGoroutines)
	cst := cc.ConnectionStats()
	t.Logf("S12A Min-Heap Sim (2 Gbps cap / 10ms RTT / 5%% loss, skipInitial=0): 24 MB in %v (%.1f Mbps) | sentPkts=%d randDrops=%d | extraGoroutines=%d | RepairsSent=%d Saved=%d",
		dur.Round(time.Millisecond), goodputMbps, fwdPipe.sentPkts.Load(), fwdPipe.randDrops.Load(), extraGoroutines, cst.FECRepairsSent, cst.FECRetransmissionsSaved)

	// Old time.AfterFunc simulator spawned thousands of goroutines at high packet rates;
	// min-heap simulator keeps total extra goroutines bounded (< 40).
	require.Less(t, extraGoroutines, int64(50), "min-heap link simulator must not spawn per-packet timer goroutines")
	require.Greater(t, goodputMbps, 150.0)
}

// ============================================================================
// S12B: Real OS Kernel *net.UDPConn (oobConn + IP_TOS/IP_RECVTOS ECN + DF)
//
//	with Braid-QUIC 1-RTT FEC End-to-End Verification
//
// ============================================================================
func TestS12_RealKernelUDPSocket_OOB_ECN_And_BraidFEC(t *testing.T) {
	srvUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer srvUDP.Close()

	cliUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer cliUDP.Close()

	srvTr := &Transport{Conn: srvUDP}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliUDP}
	defer cliTr.Close()

	cfg := &Config{
		InitialStreamReceiveWindow:     16 << 20,
		MaxStreamReceiveWindow:         32 << 20,
		InitialConnectionReceiveWindow: 32 << 20,
		MaxConnectionReceiveWindow:     64 << 20,
		EnableBBRv3:                    true,
		EnableFEC:                      true,
		EnableDatagrams:                true,
		DisablePathMTUDiscovery:        false, // real kernel DF + DPLPMTUD + OOB ECN!
	}

	ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	const transferSize = 8 * 1024 * 1024
	payload := bytes.Repeat([]byte{0x3C, 0xA5, 0x7E, 0x91}, transferSize/4)

	srvDone := make(chan error, 1)
	go func() {
		sc, err := ln.Accept(ctx)
		if err != nil {
			srvDone <- err
			return
		}
		st, err := sc.AcceptStream(ctx)
		if err != nil {
			srvDone <- err
			return
		}
		got, err := io.ReadAll(st)
		if err != nil {
			srvDone <- err
			return
		}
		if !bytes.Equal(got, payload) {
			srvDone <- io.ErrUnexpectedEOF
			return
		}
		srvDone <- nil
	}()

	cc, err := cliTr.Dial(ctx, srvUDP.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
	require.NoError(t, err)
	defer cc.CloseWithError(0, "done")

	// Verify real kernel OOB capabilities (DF + ECN) were activated on net.UDPConn!
	require.True(t, cc.conn.capabilities().ECN, "expected real kernel UDP socket ECN capability")
	require.True(t, cc.conn.capabilities().DF, "expected real kernel UDP socket DF capability")

	t0 := time.Now()
	st, err := cc.OpenStreamSync(ctx)
	require.NoError(t, err)
	_, err = st.Write(payload)
	require.NoError(t, err)
	require.NoError(t, st.Close())
	require.NoError(t, <-srvDone)
	dur := time.Since(t0)

	mbps := float64(transferSize*8) / (dur.Seconds() * 1e6)
	cst := cc.ConnectionStats()
	t.Logf("S12B Real Kernel *net.UDPConn (oobConn ECN=true DF=true + DPLPMTUD + Braid-FEC): 8 MB in %v (%.1f Mbps) | RepairsSent=%d",
		dur.Round(time.Millisecond), mbps, cst.FECRepairsSent)
	require.Greater(t, cst.FECRepairsSent, uint64(50))
}
