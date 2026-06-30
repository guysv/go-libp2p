package holepunch

import (
	"testing"

	ma "github.com/multiformats/go-multiaddr"
)

func mustAddr(t *testing.T, s string) ma.Multiaddr {
	t.Helper()
	a, err := ma.NewMultiaddr(s)
	if err != nil {
		t.Fatalf("bad addr %q: %v", s, err)
	}
	return a
}

func TestWithPortPreservesTransport(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"/ip4/1.2.3.4/udp/42491/quic-v1", "/ip4/1.2.3.4/udp/42500/quic-v1"},
		{"/ip4/1.2.3.4/tcp/63092", "/ip4/1.2.3.4/tcp/42500"},
		{"/ip6/2a0d:6fc7:626:9e67::1/udp/60544/quic-v1", "/ip6/2a0d:6fc7:626:9e67::1/udp/42500/quic-v1"},
	} {
		got, ok := withPort(mustAddr(t, tc.in), 42500)
		if !ok {
			t.Fatalf("withPort(%q) not ok", tc.in)
		}
		if got.String() != tc.want {
			t.Errorf("withPort(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
	// No transport port → no rewrite.
	if _, ok := withPort(mustAddr(t, "/ip4/1.2.3.4"), 1); ok {
		t.Error("withPort on portless addr should not be ok")
	}
}

func TestExpandPortCandidates(t *testing.T) {
	in := []ma.Multiaddr{mustAddr(t, "/ip4/1.2.3.4/udp/100/quic-v1")}

	// width 0 → identity (upstream behavior).
	if got := expandPortCandidates(in, 0); len(got) != 1 || got[0].String() != in[0].String() {
		t.Fatalf("width 0 must be identity, got %v", got)
	}

	// width 3 → observed first, then +1..+3.
	got := expandPortCandidates(in, 3)
	want := []string{
		"/ip4/1.2.3.4/udp/100/quic-v1",
		"/ip4/1.2.3.4/udp/101/quic-v1",
		"/ip4/1.2.3.4/udp/102/quic-v1",
		"/ip4/1.2.3.4/udp/103/quic-v1",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d addrs, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("addr[%d]=%q want %q", i, got[i], want[i])
		}
	}
}

func TestExpandPortClampsAt65535(t *testing.T) {
	in := []ma.Multiaddr{mustAddr(t, "/ip4/1.2.3.4/udp/65534/quic-v1")}
	got := expandPortCandidates(in, 10) // would overflow past 65535
	// observed (65534) + 65535 only → 2 addrs, no wraparound.
	if len(got) != 2 {
		t.Fatalf("expected clamp to 2 addrs, got %d: %v", len(got), got)
	}
}
