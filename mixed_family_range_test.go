package mapcidr

import (
	"net"
	"testing"
)

// A range that starts in one address family and ends in another has no CIDR
// list, and the range math cannot produce one: it partitions on a prefix of the
// start's family and the end falls outside every partition, which used to index
// an empty slice and panic. It is a bad input, so it is an error.
func TestGetCIDRFromIPRangeRejectsMixedFamilies(t *testing.T) {
	cases := []struct {
		name  string
		first string
		last  string
	}{
		{"ipv4 to ipv6", "1.1.1.1", "2001:db8::1"},
		{"ipv6 to ipv4", "2001:db8::1", "1.1.1.1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("GetCIDRFromIPRange(%s, %s) panicked: %v", c.first, c.last, r)
				}
			}()
			cidrs, err := GetCIDRFromIPRange(net.ParseIP(c.first), net.ParseIP(c.last))
			if err == nil {
				t.Fatalf("GetCIDRFromIPRange(%s, %s) = %v, want an error", c.first, c.last, cidrs)
			}
		})
	}

	// an address written in its ipv4-mapped form is an ipv4 address, so a range
	// from one to the other is inside one family
	cidrs, err := GetCIDRFromIPRange(net.ParseIP("1.1.1.1"), net.ParseIP("::ffff:1.1.1.6"))
	if err != nil || len(cidrs) == 0 {
		t.Fatalf("a range to an ipv4-mapped address was refused: %v %v", cidrs, err)
	}

	// a range inside one family still converts
	cidrs, err = GetCIDRFromIPRange(net.ParseIP("1.1.1.1"), net.ParseIP("1.1.1.6"))
	if err != nil {
		t.Fatalf("a same-family range was refused: %v", err)
	}
	if len(cidrs) == 0 {
		t.Fatal("a same-family range produced no CIDR")
	}
	cidrs, err = GetCIDRFromIPRange(net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::4"))
	if err != nil || len(cidrs) == 0 {
		t.Fatalf("an ipv6 range was refused: %v %v", cidrs, err)
	}
}
