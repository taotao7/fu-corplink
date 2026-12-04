package netstack

import (
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func TestCreateNetTUNEnablesCubicModerationAndRACK(t *testing.T) {
	tunDev, tnet, err := CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("10.1.1.2")},
		[]netip.Addr{netip.MustParseAddr("223.5.5.5")},
		1420,
	)
	if err != nil {
		t.Fatalf("CreateNetTUN: %v", err)
	}
	defer tunDev.Close()

	var cc tcpip.CongestionControlOption
	if err := tnet.stack.TransportProtocolOption(tcp.ProtocolNumber, &cc); err != nil {
		t.Fatalf("read congestion control: %v", err)
	}
	if string(cc) != "cubic" {
		t.Fatalf("congestion control = %q, want cubic", cc)
	}

	var mod tcpip.TCPModerateReceiveBufferOption
	if err := tnet.stack.TransportProtocolOption(tcp.ProtocolNumber, &mod); err != nil {
		t.Fatalf("read moderate receive buffer: %v", err)
	}
	if !bool(mod) {
		t.Fatalf("TCPModerateReceiveBufferOption = false, want true")
	}

	var rec tcpip.TCPRecovery
	if err := tnet.stack.TransportProtocolOption(tcp.ProtocolNumber, &rec); err != nil {
		t.Fatalf("read recovery option: %v", err)
	}
	if rec != tcpip.TCPRACKLossDetection {
		t.Fatalf("TCPRecovery = %v, want TCPRACKLossDetection", rec)
	}
}
