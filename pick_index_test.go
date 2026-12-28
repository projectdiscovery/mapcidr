package mapcidr

import (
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
