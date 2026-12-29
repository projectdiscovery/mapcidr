package mapcidr

import (
	"math"
	"net"
	"testing"
)

// A range of 2^64 addresses or more used to wrap to zero, so a /64 reported no
// addresses at all: a caller sizing work by that number saw an empty range where
// there was an unfathomable one. It now saturates at the largest representable
// count, which a caller can only under-run.
func TestAddressCountIpnetSaturatesRatherThanWrapping(t *testing.T) {
	cases := []struct {
		cidr string
		want uint64
	}{
		{"2001:db8::/64", math.MaxUint64},
		{"2001:db8::/63", math.MaxUint64},
		{"2001:db8::/48", math.MaxUint64},
		{"::/0", math.MaxUint64},
		{"2001:db8::/65", 1 << 63},
		{"2001:db8::/126", 4},
		{"0.0.0.0/0", 1 << 32},
		{"10.0.0.0/8", 1 << 24},
		{"10.0.0.0/32", 1},
	}
	for _, tc := range cases {
		_, network, err := net.ParseCIDR(tc.cidr)
		if err != nil {
			t.Fatalf("%s: %v", tc.cidr, err)
		}
		if got := AddressCountIpnet(network); got != tc.want {
			t.Errorf("AddressCountIpnet(%s) = %d, want %d", tc.cidr, got, tc.want)
		}
		if got, err := AddressCount(tc.cidr); err != nil || got != tc.want {
			t.Errorf("AddressCount(%s) = %d, %v, want %d", tc.cidr, got, err, tc.want)
		}
	}
}

// TotalIPSInCidrs sums AddressCountIpnet, so it inherits the saturation instead
// of reporting zero for a wide IPv6 range.
func TestTotalIPSInCidrsInheritsTheSaturation(t *testing.T) {
	_, wide, err := net.ParseCIDR("2001:db8::/64")
	if err != nil {
		t.Fatal(err)
	}
	if got := TotalIPSInCidrs([]*net.IPNet{wide}); got != math.MaxUint64 {
		t.Errorf("TotalIPSInCidrs(/64) = %d, want %d", got, uint64(math.MaxUint64))
	}

	_, a, err := net.ParseCIDR("10.0.0.0/30")
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := net.ParseCIDR("10.0.0.4/30")
	if err != nil {
		t.Fatal(err)
	}
	if got := TotalIPSInCidrs([]*net.IPNet{a, b}); got != 8 {
		t.Errorf("TotalIPSInCidrs(two /30s) = %d, want 8", got)
	}
}

// Two wide ranges must not wrap the total back to nothing: each count saturates,
// and so does their sum.
func TestTotalIPSInCidrsSaturatesAcrossRanges(t *testing.T) {
	_, wide, err := net.ParseCIDR("2001:db8::/64")
	if err != nil {
		t.Fatal(err)
	}
	_, single, err := net.ParseCIDR("2001:db9::/128")
	if err != nil {
		t.Fatal(err)
	}
	if got := TotalIPSInCidrs([]*net.IPNet{wide, single}); got != math.MaxUint64 {
		t.Errorf("TotalIPSInCidrs(/64 + /128) = %d, want %d", got, uint64(math.MaxUint64))
	}
	_, alsoWide, err := net.ParseCIDR("2001:dba::/64")
	if err != nil {
		t.Fatal(err)
	}
	if got := TotalIPSInCidrs([]*net.IPNet{wide, alsoWide}); got != math.MaxUint64 {
		t.Errorf("TotalIPSInCidrs(two /64s) = %d, want %d", got, uint64(math.MaxUint64))
	}
	_, a4, err := net.ParseCIDR("10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if got := TotalIPSInCidrs([]*net.IPNet{a4, wide}); got != math.MaxUint64 {
		t.Errorf("TotalIPSInCidrs(/24 + /64) = %d, want %d", got, uint64(math.MaxUint64))
	}
}
