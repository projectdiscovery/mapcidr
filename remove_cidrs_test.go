package mapcidr

import (
	"encoding/binary"
	"net"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRemoveCIDRsIPv4Mapped(t *testing.T) {
	_, allow8, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	_, allow16, err := net.ParseCIDR("10.0.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	_, rem24, err := net.ParseCIDR("10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	rem16Mapped := &net.IPNet{
		IP:   allow16.IP.To16(),
		Mask: net.CIDRMask(112, 128),
	}
	rem24Mapped := &net.IPNet{
		IP:   rem24.IP.To16(),
		Mask: net.CIDRMask(120, 128),
	}
	expectedBlocks := []string{
		"10.0.1.0/24",
		"10.0.128.0/17",
		"10.0.16.0/20",
		"10.0.2.0/23",
		"10.0.32.0/19",
		"10.0.4.0/22",
		"10.0.64.0/18",
		"10.0.8.0/21",
	}

	t.Run("does not drop mapped superset exclusion", func(t *testing.T) {
		got, err := RemoveCIDRs([]*net.IPNet{allow8}, []*net.IPNet{rem16Mapped, rem24})
		if err != nil {
			t.Fatalf("RemoveCIDRs returned error: %v", err)
		}
		excluded := net.ParseIP("10.0.1.5")
		for _, n := range got {
			if n.Contains(excluded) {
				t.Fatalf("expected %s to be excluded by /16, still allowed by %s", excluded, n)
			}
		}
		remaining := net.ParseIP("10.1.0.1")
		stillAllowed := false
		for _, n := range got {
			if n.Contains(remaining) {
				stillAllowed = true
			}
		}
		if !stillAllowed {
			t.Fatalf("expected %s to remain allowed after removing the /16, got %v", remaining, got)
		}
	})

	t.Run("does not panic on mapped subset exclusion", func(t *testing.T) {
		got, err := RemoveCIDRs([]*net.IPNet{allow16}, []*net.IPNet{rem24Mapped})
		if err != nil {
			t.Fatalf("RemoveCIDRs returned error: %v", err)
		}
		if len(got) != 8 {
			t.Fatalf("expected 8 remaining subnets, got %d (%v)", len(got), got)
		}
		excluded := net.ParseIP("10.0.0.42")
		actual := make([]string, 0, len(got))
		for _, n := range got {
			if n.Contains(excluded) {
				t.Fatalf("expected %s to be excluded by /24, still allowed by %s", excluded, n)
			}
			if len(n.IP) != net.IPv4len {
				t.Fatalf("expected 4-byte IPv4 representation for %s, got %d bytes", n, len(n.IP))
			}
			actual = append(actual, n.String())
		}
		sort.Strings(actual)
		if !reflect.DeepEqual(actual, expectedBlocks) {
			t.Fatalf("unexpected residual subnets: got %v, want %v", actual, expectedBlocks)
		}
	})

	t.Run("normalizes mapped allow cidr", func(t *testing.T) {
		_, allowMapped, err := net.ParseCIDR("::ffff:10.0.0.0/112")
		if err != nil {
			t.Fatal(err)
		}
		got, err := RemoveCIDRs([]*net.IPNet{allowMapped}, []*net.IPNet{rem24})
		if err != nil {
			t.Fatalf("RemoveCIDRs returned error: %v", err)
		}
		if len(got) != len(expectedBlocks) {
			t.Fatalf("expected %d remaining subnets, got %d (%v)", len(expectedBlocks), len(got), got)
		}
		actual := make([]string, 0, len(got))
		for _, n := range got {
			if len(n.IP) != net.IPv4len {
				t.Fatalf("expected 4-byte IPv4 representation for %s, got %d bytes", n, len(n.IP))
			}
			actual = append(actual, n.String())
		}
		sort.Strings(actual)
		if !reflect.DeepEqual(actual, expectedBlocks) {
			t.Fatalf("unexpected residual subnets: got %v, want %v", actual, expectedBlocks)
		}
	})

	t.Run("normalizes mapped prefix boundaries", func(t *testing.T) {
		_, rem96, err := net.ParseCIDR("::ffff:0.0.0.0/96")
		if err != nil {
			t.Fatal(err)
		}
		got, err := RemoveCIDRs([]*net.IPNet{allow8}, []*net.IPNet{rem96})
		if err != nil {
			t.Fatalf("RemoveCIDRs returned error: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("expected mapped /96 to cover all of %s, got %v", allow8, got)
		}

		_, rem95, err := net.ParseCIDR("::ffff:0.0.0.0/95")
		if err != nil {
			t.Fatal(err)
		}
		got, err = RemoveCIDRs([]*net.IPNet{allow8}, []*net.IPNet{rem95})
		if err == nil {
			t.Fatalf("expected mapped /95 to stay IPv6 and fail mixing with IPv4, got %v", got)
		}
	})
}

func TestRemoveCIDRsRemainingNetworks(t *testing.T) {
	cases := []struct {
		name          string
		allow, remove []string
		want          []string
		wantErr       bool
	}{
		{
			name:   "address order",
			allow:  []string{"10.0.0.0/29"},
			remove: []string{"10.0.0.6", "10.0.0.1"},
			want:   []string{"10.0.0.0/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.7/32"},
		},
		{
			name:   "nested, repeated and outside networks",
			allow:  []string{"10.0.0.0/24", "10.0.2.0/24"},
			remove: []string{"10.0.0.3", "10.0.0.0/25", "10.0.0.0/25", "10.0.1.0/24", "10.0.2.128/25"},
			want:   []string{"10.0.0.128/25", "10.0.2.0/25"},
		},
		{
			name:   "IPv6",
			allow:  []string{"2001:db8::/125"},
			remove: []string{"2001:db8::6/127", "2001:db8::1"},
			want:   []string{"2001:db8::/128", "2001:db8::2/127", "2001:db8::4/127"},
		},
		{
			name:   "other IP version after everything is removed",
			allow:  []string{"10.0.0.0/24"},
			remove: []string{"2001:db8::/32", "10.0.0.0/8"},
		},
		{
			name:    "other IP version with networks left",
			allow:   []string{"10.0.0.0/24"},
			remove:  []string{"2001:db8::/32", "10.0.0.0/25"},
			wantErr: true,
		},
	}
	parse := func(t *testing.T, cidrs []string) (networks []*net.IPNet) {
		t.Helper()
		for _, cidr := range cidrs {
			if ip := net.ParseIP(cidr); ip != nil {
				networks = append(networks, IPToPrefix(ip))
				continue
			}
			_, network, err := net.ParseCIDR(cidr)
			require.NoError(t, err)
			networks = append(networks, network)
		}
		return networks
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			left, err := RemoveCIDRs(parse(t, tc.allow), parse(t, tc.remove))
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			var got []string
			for _, network := range left {
				got = append(got, network.String())
			}
			require.Equal(t, tc.want, got)
		})
	}
}

// A CIDR to remove must not be compared with all the others and with every
// network left so far: the time then grows with the square of their number.
func TestRemoveCIDRsManyNetworks(t *testing.T) {
	_, allow, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)

	// the .7 address of the first 20000 /24 networks
	const count = 20000
	first := binary.BigEndian.Uint32(allow.IP)
	remove := make([]*net.IPNet, count)
	for i := range remove {
		ip := make(net.IP, net.IPv4len)
		binary.BigEndian.PutUint32(ip, first+uint32(i)<<8+7)
		remove[i] = &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}
	}

	type result struct {
		left []*net.IPNet
		err  error
	}
	done := make(chan result, 1)
	go func() {
		left, err := RemoveCIDRs([]*net.IPNet{allow}, remove)
		done <- result{left, err}
	}()
	select {
	case res := <-done:
		require.NoError(t, res.err)
		var total uint64
		for _, network := range res.left {
			total += AddressCountIpnet(network)
		}
		require.Equal(t, uint64(1<<24-count), total)
	case <-time.After(20 * time.Second):
		t.Fatal("RemoveCIDRs is not done after 20 s")
	}
}
