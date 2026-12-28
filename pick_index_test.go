package mapcidr

import (
	"math"
	"math/big"
	"net"
	"testing"
)

// An index outside the range must not hand back an address from somewhere else.
// PickSubnetIP added the index to the network address with no bound, so asking a
// /24 for its 257th address answered 10.0.1.0: the first address of the next
// network, which the caller never asked for and, in a scanner, never authorised.
func TestPickSubnetIPRejectsIndexOutsideTheSubnet(t *testing.T) {
	_, network, err := net.ParseCIDR("10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int64{-1, -256, 256, 1000} {
		if got := PickSubnetIP(network, index); got != "" {
			t.Errorf("PickSubnetIP(10.0.0.0/24, %d) = %q, want empty", index, got)
		}
	}
	if got := PickSubnetIP(network, 0); got != "10.0.0.0" {
		t.Errorf("the first address is still the network: got %q", got)
	}
	if got := PickSubnetIP(network, 255); got != "10.0.0.255" {
		t.Errorf("the last address is still inside: got %q", got)
	}

	_, v6, err := net.ParseCIDR("2001:db8::/126")
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int64{-1, 4, 1 << 40} {
		if got := PickSubnetIP(v6, index); got != "" {
			t.Errorf("PickSubnetIP(2001:db8::/126, %d) = %q, want empty", index, got)
		}
	}
	if got := PickSubnetIP(v6, 3); got != "2001:db8::3" {
		t.Errorf("the last v6 address is still inside: got %q", got)
	}
}

// PickIP walks the list subtracting each subnet's size; a negative index picked
// the first subnet and then walked backwards out of it.
func TestPickIPRejectsIndexOutsideTheList(t *testing.T) {
	var cidrs []*net.IPNet
	for _, c := range []string{"10.0.0.0/30", "10.0.0.4/30"} {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		cidrs = append(cidrs, n)
	}
	for _, index := range []int64{-1, 8, 100} {
		if got := PickIP(cidrs, index); got != "" {
			t.Errorf("PickIP(%d) = %q, want empty", index, got)
		}
	}
	if got := PickIP(cidrs, 7); got != "10.0.0.7" {
		t.Errorf("the last address of the list is still reachable: got %q", got)
	}
}

// PickPort indexed the slice directly, so a bad index panicked inside a scan.
func TestPickPortRejectsIndexOutsideTheList(t *testing.T) {
	ports := []int{80, 443}
	for _, index := range []int{-1, 2, 100} {
		if got := PickPort(ports, index); got != -1 {
			t.Errorf("PickPort(%d) = %d, want -1", index, got)
		}
	}
	if got := PickPort(ports, 1); got != 443 {
		t.Errorf("a valid index still reads its port: got %d", got)
	}
}

// shuffleCount capped a wide subnet at MaxInt64, so an index at or past the cap
// matched nothing, the loop subtracted the cap and the index walked on into the
// next subnet: a /64 with the index MaxInt64 answered the first address of the
// /24 that followed it, and answered "" when it was the only subnet.
func TestPickIPIndexBeyondTheInt64CapStaysInItsSubnet(t *testing.T) {
	_, wide, err := net.ParseCIDR("2001:db8::/64")
	if err != nil {
		t.Fatal(err)
	}
	_, small, err := net.ParseCIDR("10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int64{math.MaxInt64, math.MaxInt64 - 1, math.MaxInt64 / 2} {
		got := PickIP([]*net.IPNet{wide}, index)
		if got == "" {
			t.Fatalf("PickIP(/64 alone, %d) = empty, want an address inside the /64", index)
		}
		// Computed from the network base, not from PickSubnetIP: an offset bug
		// in the code under test would move its own answer and take the oracle
		// with it.
		base := new(big.Int).SetBytes(wide.IP.To16())
		want := net.IP(new(big.Int).Add(base, big.NewInt(index)).FillBytes(make([]byte, net.IPv6len))).String()
		if got != want {
			t.Errorf("PickIP(/64 alone, %d) = %q, want %q", index, got, want)
		}
		if !wide.Contains(net.ParseIP(got)) {
			t.Errorf("PickIP(/64, %d) = %q, outside the subnet it was given", index, got)
		}

		got = PickIP([]*net.IPNet{wide, small}, index)
		if !wide.Contains(net.ParseIP(got)) {
			t.Errorf("PickIP([/64, /24], %d) = %q, want an address in the /64", index, got)
		}
	}
}

// PickSubnetIP added the index to the IP in the IPNet without masking it, so a
// caller that kept its own address in the struct got an address outside the
// network it named: 10.0.0.3/30 with index 3 answered 10.0.0.6, past the /30.
func TestPickSubnetIPAddsToTheNetworkBase(t *testing.T) {
	unmasked4 := &net.IPNet{IP: net.ParseIP("10.0.0.3").To4(), Mask: net.CIDRMask(30, 32)}
	if got := PickSubnetIP(unmasked4, 3); got != "10.0.0.3" {
		t.Errorf("PickSubnetIP(10.0.0.3/30, 3) = %q, want 10.0.0.3", got)
	}
	if got := PickSubnetIP(unmasked4, 0); got != "10.0.0.0" {
		t.Errorf("PickSubnetIP(10.0.0.3/30, 0) = %q, want 10.0.0.0", got)
	}

	unmasked6 := &net.IPNet{IP: net.ParseIP("2001:db8::5"), Mask: net.CIDRMask(126, 128)}
	if got := PickSubnetIP(unmasked6, 0); got != "2001:db8::4" {
		t.Errorf("PickSubnetIP(2001:db8::5/126, 0) = %q, want the network base 2001:db8::4", got)
	}
	if got := PickSubnetIP(unmasked6, 3); got != "2001:db8::7" {
		t.Errorf("PickSubnetIP(2001:db8::5/126, 3) = %q, want 2001:db8::7", got)
	}

	// A missing mask has no base to fall back on, so the address the caller gave
	// is the only thing left to count from.
	noMask := &net.IPNet{IP: net.ParseIP("10.0.0.3").To4()}
	if got := PickSubnetIP(noMask, 0); got != "10.0.0.3" {
		t.Errorf("PickSubnetIP(10.0.0.3, nil mask) = %q, want 10.0.0.3", got)
	}
}
