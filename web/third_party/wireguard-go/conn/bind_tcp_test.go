package conn

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func Equal[T int](t *testing.T, a T, b T) {
	if a != b {
		t.Errorf("%v != %v", a, b)
	}
}

func TestReqLen(t *testing.T) {
	var l reqLen
	l.FromLen(0)
	Equal(t, l.Len(), 0)
	l.FromLen(123456789)
	Equal(t, l.Len(), 123456789)
	l.FromLen(65535)
	Equal(t, l.Len(), 65535)
	l.FromLen(0xFFFFFFFF)
	Equal(t, l.Len(), 0xFFFFFFFF)
}

// TestTcpBindSetDialer verifies that a custom dialer (e.g. fu-corplink's
// upstream-proxy dialer) is actually used by getConn, and that nil restores
// direct dialing. This guards the coexistence-with-TUN-VPN fix.
func TestTcpBindSetDialer(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(c)
		}
	}()

	var called bool
	var mu sync.Mutex
	customDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		called = true
		mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}

	bind := NewTCPBind().(*TcpBind)
	bind.SetDialer(customDial)
	// handleConn needs recvChan/closeChan which Open normally initializes; set
	// them up so getConn -> handleConn doesn't panic during this dial test.
	bind.recvChan = make(chan *recvData, 8)
	bind.closeChan = make(chan struct{})
	defer close(bind.closeChan)

	ep, err := bind.ParseEndpoint(target.Addr().String())
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	state, err := bind.getConn(ep)
	if err != nil {
		t.Fatalf("getConn: %v", err)
	}
	defer state.conn.Close()
	mu.Lock()
	if !called {
		t.Fatal("custom dialer was not invoked")
	}
	mu.Unlock()

	payload := []byte("wg-via-dialer")
	if _, err := state.conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(payload))
	_ = state.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(state.conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("echo mismatch: %q != %q", buf, payload)
	}

	// nil restores direct dialing without panicking and keeps a non-nil default.
	bind.SetDialer(nil)
	if bind.dial == nil {
		t.Fatal("dial should fall back to directTCPDial after nil, not stay nil")
	}
}

func TestTcpBindStopReconnectPreventsRedialAfterEOF(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var accepts atomic.Int32
	connCh := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			connCh <- c
		}
	}()

	bind := NewTCPBind().(*TcpBind)
	if _, _, err := bind.Open(0); err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer bind.Close()

	ep, err := bind.ParseEndpoint(ln.Addr().String())
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}

	// First send dials connection #1.
	if err := bind.Send([][]byte{[]byte("hello")}, ep); err != nil {
		t.Fatalf("Send #1: %v", err)
	}
	var c1 net.Conn
	select {
	case c1 = <-connCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for accept #1")
	}
	if got := accepts.Load(); got != 1 {
		t.Fatalf("accepts = %d, want 1", got)
	}

	// Disable reconnect, then simulate gateway EOF closing connection #1.
	bind.SetReconnectAllowed(false)
	_ = c1.Close()

	// Wait for handleConn to remove the closed socket from tcpConnMap.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := bind.tcpConnMap.Load(ep.DstToString()); !ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Sending while reconnect is disabled must fail without redialing.
	if err := bind.Send([][]byte{[]byte("should-not-redial")}, ep); err == nil {
		t.Fatalf("expected Send to fail when reconnect is disabled after EOF")
	}
	if got := accepts.Load(); got != 1 {
		t.Fatalf("accepts = %d after disabled reconnect, want 1 (must not redial)", got)
	}

	// Re-enabling reconnect (e.g. if replacement build failed) restores dialing.
	bind.SetReconnectAllowed(true)
	if err := bind.Send([][]byte{[]byte("redial-ok")}, ep); err != nil {
		t.Fatalf("Send after re-enable: %v", err)
	}
	select {
	case c2 := <-connCh:
		_ = c2.Close()
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for accept #2")
	}
	if got := accepts.Load(); got != 2 {
		t.Fatalf("accepts = %d, want 2", got)
	}

	// After Close(), Send must never dial again.
	_ = bind.Close()
	if err := bind.Send([][]byte{[]byte("after-close")}, ep); err == nil {
		t.Fatalf("expected Send to fail after Close")
	}
	if got := accepts.Load(); got != 2 {
		t.Fatalf("accepts = %d after Close, want 2", got)
	}
}

// Regression test matching wireguard-go's Device.BindUpdate(), which calls
// bind.Close() before bind.Open(port) during interface bring-up.
func TestTcpBindCloseThenOpenAllowsSend(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	bind := NewTCPBind().(*TcpBind)
	// Simulate Device.BindUpdate(): Close() before Open().
	if err := bind.Close(); err != nil {
		t.Fatalf("initial Close: %v", err)
	}
	if _, _, err := bind.Open(0); err != nil {
		t.Fatalf("Open after Close: %v", err)
	}
	defer bind.Close()

	ep, err := bind.ParseEndpoint(ln.Addr().String())
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	if err := bind.Send([][]byte{[]byte("handshake-init")}, ep); err != nil {
		t.Fatalf("Send after Close->Open failed: %v", err)
	}
	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for TCP accept after Close->Open")
	}
}

func TestTcpBindTransportDeadOnRetiredEOF(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	bind := NewTCPBind().(*TcpBind)
	if _, _, err := bind.Open(0); err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer bind.Close()

	ep, err := bind.ParseEndpoint(ln.Addr().String())
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	if err := bind.Send([][]byte{[]byte("pkt")}, ep); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var srvConn net.Conn
	select {
	case srvConn = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for accept")
	}

	// Retiring while the TCP socket is still live does NOT mark transport dead yet.
	bind.SetReconnectAllowed(false)
	if bind.TransportDead() {
		t.Fatalf("TransportDead should be false while TCP socket is still live")
	}
	deadCh := bind.TransportDeadCh()

	// Gateway sends EOF on the retired socket -> TransportDeadCh must close immediately.
	_ = srvConn.Close()
	select {
	case <-deadCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("TransportDeadCh did not close after retired socket EOF")
	}
	if !bind.TransportDead() {
		t.Fatalf("TransportDead should be true after retired socket EOF")
	}

	// Restoring reconnect (if replacement build failed) clears dead state.
	bind.SetReconnectAllowed(true)
	if bind.TransportDead() {
		t.Fatalf("TransportDead should reset to false when reconnect is re-enabled")
	}
	select {
	case <-bind.TransportDeadCh():
		t.Fatalf("fresh TransportDeadCh should be open after re-enabling reconnect")
	default:
	}

	// Disabling reconnect when no live socket exists marks transport dead immediately.
	bind.SetReconnectAllowed(false)
	if !bind.TransportDead() {
		t.Fatalf("TransportDead should be true immediately when retiring with no live socket")
	}
	select {
	case <-bind.TransportDeadCh():
	default:
		t.Fatalf("TransportDeadCh should be closed immediately when retiring with no live socket")
	}
}

func TestTcpBindOnActiveDropFiresOnActiveEOFAndNotOnRetiredOrClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	bind := NewTCPBind().(*TcpBind)
	if _, _, err := bind.Open(0); err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer bind.Close()

	type dropEvent struct {
		ep  string
		err error
	}
	drops := make(chan dropEvent, 4)
	bind.SetOnActiveDrop(func(ep string, err error) {
		drops <- dropEvent{ep: ep, err: err}
	})

	ep, err := bind.ParseEndpoint(ln.Addr().String())
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}

	// 1. Active socket EOF fires onActiveDrop with endpoint and io.EOF.
	if bind.HasActiveDrop() {
		t.Fatalf("fresh bind must not report HasActiveDrop")
	}
	if err := bind.Send([][]byte{[]byte("pkt-1")}, ep); err != nil {
		t.Fatalf("Send #1: %v", err)
	}
	c1 := <-accepted
	// Drain the framed packet before closing so the kernel sends a clean FIN
	// (io.EOF) rather than RST (connection reset by peer) for unread data.
	var hdr [4]byte
	if _, err := io.ReadFull(c1, hdr[:]); err != nil {
		t.Fatalf("read frame header: %v", err)
	}
	payload := make([]byte, (&reqLen{hdr[0], hdr[1], hdr[2], hdr[3]}).Len())
	if _, err := io.ReadFull(c1, payload); err != nil {
		t.Fatalf("read frame payload: %v", err)
	}
	_ = c1.Close()

	select {
	case ev := <-drops:
		if ev.ep != ep.DstToString() {
			t.Fatalf("drop endpoint = %q, want %q", ev.ep, ep.DstToString())
		}
		if ev.err != io.EOF {
			t.Fatalf("drop err = %v, want io.EOF", ev.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("onActiveDrop did not fire after active peer EOF")
	}
	if !bind.HasActiveDrop() {
		t.Fatalf("HasActiveDrop must be true after active peer EOF")
	}

	// 2. Late registration after an active drop still surfaces the drop once.
	lateDrops := make(chan dropEvent, 2)
	bind.SetOnActiveDrop(func(ep string, err error) {
		lateDrops <- dropEvent{ep: ep, err: err}
	})
	select {
	case ev := <-lateDrops:
		if ev.ep != ep.DstToString() {
			t.Fatalf("late drop endpoint = %q, want %q", ev.ep, ep.DstToString())
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("late SetOnActiveDrop did not surface prior active drop")
	}

	// 3. Retired socket EOF must NOT fire onActiveDrop.
	if err := bind.Send([][]byte{[]byte("pkt-2")}, ep); err != nil {
		t.Fatalf("Send #2: %v", err)
	}
	c2 := <-accepted
	bind.SetReconnectAllowed(false)
	_ = c2.Close()

	select {
	case <-bind.TransportDeadCh():
	case <-time.After(2 * time.Second):
		t.Fatalf("TransportDeadCh did not close after retired EOF")
	}
	select {
	case ev := <-lateDrops:
		t.Fatalf("retired socket EOF must not fire onActiveDrop, got %+v", ev)
	case <-time.After(80 * time.Millisecond):
	}

	// 4. Orderly Close() on an active bind must NOT fire onActiveDrop.
	bind2 := NewTCPBind().(*TcpBind)
	if _, _, err := bind2.Open(0); err != nil {
		t.Fatalf("Open bind2: %v", err)
	}
	closeDrops := make(chan dropEvent, 2)
	bind2.SetOnActiveDrop(func(ep string, err error) {
		closeDrops <- dropEvent{ep: ep, err: err}
	})
	if err := bind2.Send([][]byte{[]byte("pkt-3")}, ep); err != nil {
		t.Fatalf("Send bind2: %v", err)
	}
	c3 := <-accepted
	defer c3.Close()
	_ = bind2.Close()

	select {
	case ev := <-closeDrops:
		t.Fatalf("Close() must not fire onActiveDrop, got %+v", ev)
	case <-time.After(80 * time.Millisecond):
	}
	if bind2.HasActiveDrop() {
		t.Fatalf("orderly Close() must not set HasActiveDrop")
	}
}
