package mapcidr

import (
	"net"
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
		for _, n := range got {
			if n.Contains(excluded) {
				t.Fatalf("expected %s to be excluded by /24, still allowed by %s", excluded, n)
			}
		}
	})
}
