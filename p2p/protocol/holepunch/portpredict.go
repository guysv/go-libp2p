package holepunch

// PORT-PREDICTION SPRAY for symmetric-NAT hole punching — a trackerstream patch, NOT in
// upstream go-libp2p (see libp2p/specs#312, discuss.libp2p.io/t/symmetric-nat-holepunching).
//
// Upstream DCUtR dials a peer's SINGLE relay-observed port during simultaneous-open. Against
// an endpoint-dependent-mapping (symmetric / CGNAT) peer that port is wrong for our path, so
// the punch always misses. This expands each candidate address into a window of predicted
// ports so the swarm sprays a range; when BOTH roles spray, a birthday-paradox collision can
// land a packet on the symmetric peer's actual per-destination mapping.
//
// Strategy: sequential prediction (observed+1..observed+width). Symmetric NATs that allocate
// ports incrementally are the tractable case; the observed port is the NAT's most-recent
// allocation, so the port it assigns next (for our flow) is likely just above it. Hard-random
// CGNAT may still defeat this — it's a probabilistic improvement, not a guarantee.
//
// Controlled by TS_HP_PORTSPRAY=<width>. width 0 (default/unset) → expandPortCandidates is an
// identity function, so behavior is byte-identical to upstream. Opt-in experiment only.

import (
	"os"
	"strconv"

	ma "github.com/multiformats/go-multiaddr"
)

// portSprayMax caps the spray so a single punch can't fan out into a dial storm that trips
// the swarm's dial throttling / resource manager.
const portSprayMax = 512

// portSprayWidth reads the per-attempt spray width from TS_HP_PORTSPRAY (clamped to
// [0, portSprayMax]). 0 disables the feature.
func portSprayWidth() int {
	v, err := strconv.Atoi(os.Getenv("TS_HP_PORTSPRAY"))
	if err != nil || v < 0 {
		return 0
	}
	if v > portSprayMax {
		return portSprayMax
	}
	return v
}

// expandPortCandidates returns addrs with, for each TCP/UDP address, `width` extra addresses
// whose port is the observed port + k (k=1..width). The original observed-port address is kept
// first so the no-spray path (a correct cone peer, or a lucky observation) still wins cheaply.
// width <= 0 returns addrs unchanged.
func expandPortCandidates(addrs []ma.Multiaddr, width int) []ma.Multiaddr {
	if width <= 0 {
		return addrs
	}
	out := make([]ma.Multiaddr, 0, len(addrs)*(width+1))
	for _, a := range addrs {
		out = append(out, a) // observed port first
		base, ok := portOf(a)
		if !ok {
			continue
		}
		for k := 1; k <= width; k++ {
			p := base + k
			if p > 65535 {
				break
			}
			if na, ok := withPort(a, p); ok {
				out = append(out, na)
			}
		}
	}
	return out
}

// portOf returns the UDP or TCP port of a multiaddr.
func portOf(a ma.Multiaddr) (int, bool) {
	for _, code := range []int{ma.P_UDP, ma.P_TCP} {
		if v, err := a.ValueForProtocol(code); err == nil {
			if p, err := strconv.Atoi(v); err == nil {
				return p, true
			}
		}
	}
	return 0, false
}

// withPort rebuilds a multiaddr with its TCP/UDP port component replaced by newPort.
func withPort(a ma.Multiaddr, newPort int) (ma.Multiaddr, bool) {
	found := false
	comps := make([]ma.Multiaddrer, 0, 4)
	ma.ForEach(a, func(c ma.Component) bool {
		if code := c.Protocol().Code; code == ma.P_TCP || code == ma.P_UDP {
			if nc, err := ma.NewComponent(c.Protocol().Name, strconv.Itoa(newPort)); err == nil {
				comps = append(comps, nc)
				found = true
				return true
			}
		}
		cc := c
		comps = append(comps, &cc)
		return true
	})
	if !found {
		return nil, false
	}
	return ma.Join(comps...), true
}
