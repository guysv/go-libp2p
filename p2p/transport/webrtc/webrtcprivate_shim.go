package libp2pwebrtc

import (
	ic "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	tpt "github.com/libp2p/go-libp2p/core/transport"
	"github.com/libp2p/go-msgio"
	ma "github.com/multiformats/go-multiaddr"
	pionLogging "github.com/pion/logging"
	"github.com/pion/webrtc/v4"
	"google.golang.org/protobuf/proto"

	"github.com/libp2p/go-libp2p/p2p/transport/webrtc/pb"
)

// PionLoggerFactory exposes this package's pion logger factory (which downgrades pion's noisy
// ERROR/WARN operational logs to DEBUG) so sibling transports (webrtcprivate) build their pion
// SettingEngine with consistent logging instead of pulling in a second logging stack.
func PionLoggerFactory() pionLogging.LoggerFactory { return pionLoggerFactory }

// This file exposes a small, stable surface of the webrtc-direct connection internals so the
// sibling `webrtcprivate` transport (private-to-private WebRTC, browser <-> NATed desktop) can
// reuse them. Upstream's newer base exported these directly; this fork predates that refactor, so
// we wrap the unexported primitives instead of backporting the whole refactor (which overlaps the
// symmetric-NAT patch on the same files). The queue element type stays unexported: webrtcprivate
// only ever holds it via `:=` and passes it straight back into NewWebRTCConnection, so it never
// needs to name the type.

// SetupDataChannelQueue wires pc.OnDataChannel to detach and enqueue incoming data channels,
// returning a buffered queue of at most queueLen. It mirrors the OnDataChannel half of
// newWebRTCConnection for a peer connection the caller created itself. Unlike webrtc-direct, the
// caller owns SCTP.OnClose wiring (newConnection re-arms it), so this helper does not touch it.
func SetupDataChannelQueue(pc *webrtc.PeerConnection, queueLen int) chan dataChannel {
	incomingDataChannels := make(chan dataChannel, queueLen)
	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		dc.OnOpen(func() {
			rwc, err := dc.Detach()
			if err != nil {
				log.Warn("could not detach datachannel", "id", *dc.ID())
				return
			}
			select {
			case incomingDataChannels <- dataChannel{rwc, dc}:
			default:
				log.Warn("connection busy, rejecting stream")
				b, _ := proto.Marshal(&pb.Message{Flag: pb.Message_RESET.Enum()})
				w := msgio.NewWriter(rwc)
				w.WriteMsg(b)
				rwc.Close()
			}
		})
	})
	return incomingDataChannels
}

// NewWebRTCConnection wraps the unexported newConnection for external transports. The transport
// argument is the interface (not the concrete *WebRTCTransport) so webrtcprivate can pass its own
// transport; connection.ConnState() infers the reported transport name by type.
//
// webrtcprivate only calls this after the peer connection reaches Connected, so a fresh,
// never-closed channel makes newConnection's early-close pre-check a no-op; newConnection re-arms
// SCTP.OnClose for the connection lifetime.
func NewWebRTCConnection(
	direction network.Direction,
	pc *webrtc.PeerConnection,
	transport tpt.Transport,
	scope network.ConnManagementScope,
	localPeer peer.ID,
	localMultiaddr ma.Multiaddr,
	remotePeer peer.ID,
	remoteKey ic.PubKey,
	remoteMultiaddr ma.Multiaddr,
	datachannelQueue chan dataChannel,
) (tpt.CapableConn, error) {
	peerConnectionClosedCh := make(chan struct{})
	conn, err := newConnection(
		direction, pc, transport, scope,
		localPeer, localMultiaddr,
		remotePeer, remoteKey, remoteMultiaddr,
		datachannelQueue, peerConnectionClosedCh,
	)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// ConnMultiaddrs is an exported network.ConnMultiaddrs for callers outside this package that need
// to feed a local/remote multiaddr pair to a connection gater (the fork's own equivalent is
// unexported).
type ConnMultiaddrs struct {
	Local, Remote ma.Multiaddr
}

var _ network.ConnMultiaddrs = &ConnMultiaddrs{}

func (c *ConnMultiaddrs) LocalMultiaddr() ma.Multiaddr  { return c.Local }
func (c *ConnMultiaddrs) RemoteMultiaddr() ma.Multiaddr { return c.Remote }
