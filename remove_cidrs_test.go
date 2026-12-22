package mapcidr

import (
	"net"
	"reflect"
	"sort"
	"testing"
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
