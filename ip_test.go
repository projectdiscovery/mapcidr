package mapcidr

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"
	"math/bits"
	"math/rand"
	"net"
	"strings"
	"testing"

	sliceutil "github.com/projectdiscovery/utils/slice"
	"github.com/stretchr/testify/require"
)

func TestCountIPsInCIDRs(t *testing.T) {
	errorMsg := "unexpected result"
	_, net1, _ := net.ParseCIDR("15.181.232.0/21")
	_, net2, _ := net.ParseCIDR("15.181.232.0/21")
	require.Equal(t, CountIPsInCIDRs(true, true, net1, net2), big.NewInt(4096), errorMsg)
	require.Equal(t, CountIPsInCIDRs(false, false, net1, net2), big.NewInt(4092), errorMsg)
	require.Equal(t, CountIPsInCIDRs(true, false, net1, net2), big.NewInt(4094), errorMsg)
	require.Equal(t, CountIPsInCIDRs(false, true, net1, net2), big.NewInt(4094), errorMsg)
}

func TestIpEncodings(t *testing.T) {
	ip := "127.0.0.1"
	res := AlterIP(ip, []string{"1"}, 0, false)
	require.Equal(t, []string{"127.0.0.1"}, res)
	res = AlterIP(ip, []string{"2"}, 0, false)
	require.Equal(t, []string{"127.1"}, res)
	for _, tc := range []struct{ input, want string }{
		{"10.0.0.1", "10.1"},
		{"192.168.0.10", "192.168.10"},
		{"192.168.10.1", "192.168.10.1"},
		{"1.2.3.0", "1.2.3.0"},
		{"127.0.1.0", "127.0.1.0"},
	} {
		res = AlterIP(tc.input, []string{"2"}, 0, false)
		require.Equal(t, []string{tc.want}, res, tc.input)
	}
	res = AlterIP(ip, []string{"3"}, 0, false)
	require.Equal(t, []string{"0177.0.0.01"}, res)
	res = AlterIP(ip, []string{"4"}, 0, false)
	require.True(t, sliceutil.ContainsItems(res, []string{"0x7f.0x0.0x0.0x1", "0x7f000001"}))
	res = AlterIP(ip, []string{"5"}, 0, false)
	require.Equal(t, []string{"2130706433"}, res)
	res = AlterIP(ip, []string{"6"}, 0, false)
	require.Equal(t, []string{"1111111000000000000000000000001"}, res)
	res = AlterIP(ip, []string{"7"}, 0, false)
	require.Equal(t, []string{"0x7f.0.0.0x1"}, res)
	res = AlterIP("2001:0db8:85a3:0000:0000:8a2e:0370:7334", []string{"8"}, 0, false)
	require.Equal(t, []string{"2001:db8:85a3::8a2e:370:7334"}, res)
	res = AlterIP(ip, []string{"9"}, 0, false)
	require.Equal(t, []string{"%31%32%37%2E%30%2E%30%2E%31"}, res)
	res = AlterIP(ip, []string{"10"}, 5, true)
	require.Equal(t, []string{"127.0.0.1", "127.0.0.01", "127.0.0.001", "127.0.0.0001", "127.0.0.00001", "127.0.00.1", "127.0.00.01", "127.0.00.001", "127.0.00.0001", "127.0.00.00001", "127.0.000.1", "127.0.000.01", "127.0.000.001", "127.0.000.0001", "127.0.000.00001", "127.0.0000.1", "127.0.0000.01", "127.0.0000.001", "127.0.0000.0001", "127.0.0000.00001", "127.0.00000.1", "127.0.00000.01", "127.0.00000.001", "127.0.00000.0001", "127.0.00000.00001", "127.00.0.1", "127.00.0.01", "127.00.0.001", "127.00.0.0001", "127.00.0.00001", "127.00.00.1", "127.00.00.01", "127.00.00.001", "127.00.00.0001", "127.00.00.00001", "127.00.000.1", "127.00.000.01", "127.00.000.001", "127.00.000.0001", "127.00.000.00001", "127.00.0000.1", "127.00.0000.01", "127.00.0000.001", "127.00.0000.0001", "127.00.0000.00001", "127.00.00000.1", "127.00.00000.01", "127.00.00000.001", "127.00.00000.0001", "127.00.00000.00001", "127.000.0.1", "127.000.0.01", "127.000.0.001", "127.000.0.0001", "127.000.0.00001", "127.000.00.1", "127.000.00.01", "127.000.00.001", "127.000.00.0001", "127.000.00.00001", "127.000.000.1", "127.000.000.01", "127.000.000.001", "127.000.000.0001", "127.000.000.00001", "127.000.0000.1", "127.000.0000.01", "127.000.0000.001", "127.000.0000.0001", "127.000.0000.00001", "127.000.00000.1", "127.000.00000.01", "127.000.00000.001", "127.000.00000.0001", "127.000.00000.00001", "127.0000.0.1", "127.0000.0.01", "127.0000.0.001", "127.0000.0.0001", "127.0000.0.00001", "127.0000.00.1", "127.0000.00.01", "127.0000.00.001", "127.0000.00.0001", "127.0000.00.00001", "127.0000.000.1", "127.0000.000.01", "127.0000.000.001", "127.0000.000.0001", "127.0000.000.00001", "127.0000.0000.1", "127.0000.0000.01", "127.0000.0000.001", "127.0000.0000.0001", "127.0000.0000.00001", "127.0000.00000.1", "127.0000.00000.01", "127.0000.00000.001", "127.0000.00000.0001", "127.0000.00000.00001", "127.00000.0.1", "127.00000.0.01", "127.00000.0.001", "127.00000.0.0001", "127.00000.0.00001", "127.00000.00.1", "127.00000.00.01", "127.00000.00.001", "127.00000.00.0001", "127.00000.00.00001", "127.00000.000.1", "127.00000.000.01", "127.00000.000.001", "127.00000.000.0001", "127.00000.000.00001", "127.00000.0000.1", "127.00000.0000.01", "127.00000.0000.001", "127.00000.0000.0001", "127.00000.0000.00001", "127.00000.00000.1", "127.00000.00000.01", "127.00000.00000.001", "127.00000.00000.0001", "127.00000.00000.00001", "0127.0.0.1", "0127.0.0.01", "0127.0.0.001", "0127.0.0.0001", "0127.0.0.00001", "0127.0.00.1", "0127.0.00.01", "0127.0.00.001", "0127.0.00.0001", "0127.0.00.00001", "0127.0.000.1", "0127.0.000.01", "0127.0.000.001", "0127.0.000.0001", "0127.0.000.00001", "0127.0.0000.1", "0127.0.0000.01", "0127.0.0000.001", "0127.0.0000.0001", "0127.0.0000.00001", "0127.0.00000.1", "0127.0.00000.01", "0127.0.00000.001", "0127.0.00000.0001", "0127.0.00000.00001", "0127.00.0.1", "0127.00.0.01", "0127.00.0.001", "0127.00.0.0001", "0127.00.0.00001", "0127.00.00.1", "0127.00.00.01", "0127.00.00.001", "0127.00.00.0001", "0127.00.00.00001", "0127.00.000.1", "0127.00.000.01", "0127.00.000.001", "0127.00.000.0001", "0127.00.000.00001", "0127.00.0000.1", "0127.00.0000.01", "0127.00.0000.001", "0127.00.0000.0001", "0127.00.0000.00001", "0127.00.00000.1", "0127.00.00000.01", "0127.00.00000.001", "0127.00.00000.0001", "0127.00.00000.00001", "0127.000.0.1", "0127.000.0.01", "0127.000.0.001", "0127.000.0.0001", "0127.000.0.00001", "0127.000.00.1", "0127.000.00.01", "0127.000.00.001", "0127.000.00.0001", "0127.000.00.00001", "0127.000.000.1", "0127.000.000.01", "0127.000.000.001", "0127.000.000.0001", "0127.000.000.00001", "0127.000.0000.1", "0127.000.0000.01", "0127.000.0000.001", "0127.000.0000.0001", "0127.000.0000.00001", "0127.000.00000.1", "0127.000.00000.01", "0127.000.00000.001", "0127.000.00000.0001", "0127.000.00000.00001", "0127.0000.0.1", "0127.0000.0.01", "0127.0000.0.001", "0127.0000.0.0001", "0127.0000.0.00001", "0127.0000.00.1", "0127.0000.00.01", "0127.0000.00.001", "0127.0000.00.0001", "0127.0000.00.00001", "0127.0000.000.1", "0127.0000.000.01", "0127.0000.000.001", "0127.0000.000.0001", "0127.0000.000.00001", "0127.0000.0000.1", "0127.0000.0000.01", "0127.0000.0000.001", "0127.0000.0000.0001", "0127.0000.0000.00001", "0127.0000.00000.1", "0127.0000.00000.01", "0127.0000.00000.001", "0127.0000.00000.0001", "0127.0000.00000.00001", "0127.00000.0.1", "0127.00000.0.01", "0127.00000.0.001", "0127.00000.0.0001", "0127.00000.0.00001", "0127.00000.00.1", "0127.00000.00.01", "0127.00000.00.001", "0127.00000.00.0001", "0127.00000.00.00001", "0127.00000.000.1", "0127.00000.000.01", "0127.00000.000.001", "0127.00000.000.0001", "0127.00000.000.00001", "0127.00000.0000.1", "0127.00000.0000.01", "0127.00000.0000.001", "0127.00000.0000.0001", "0127.00000.0000.00001", "0127.00000.00000.1", "0127.00000.00000.01", "0127.00000.00000.001", "0127.00000.00000.0001", "0127.00000.00000.00001", "00127.0.0.1", "00127.0.0.01", "00127.0.0.001", "00127.0.0.0001", "00127.0.0.00001", "00127.0.00.1", "00127.0.00.01", "00127.0.00.001", "00127.0.00.0001", "00127.0.00.00001", "00127.0.000.1", "00127.0.000.01", "00127.0.000.001", "00127.0.000.0001", "00127.0.000.00001", "00127.0.0000.1", "00127.0.0000.01", "00127.0.0000.001", "00127.0.0000.0001", "00127.0.0000.00001", "00127.0.00000.1", "00127.0.00000.01", "00127.0.00000.001", "00127.0.00000.0001", "00127.0.00000.00001", "00127.00.0.1", "00127.00.0.01", "00127.00.0.001", "00127.00.0.0001", "00127.00.0.00001", "00127.00.00.1", "00127.00.00.01", "00127.00.00.001", "00127.00.00.0001", "00127.00.00.00001", "00127.00.000.1", "00127.00.000.01", "00127.00.000.001", "00127.00.000.0001", "00127.00.000.00001", "00127.00.0000.1", "00127.00.0000.01", "00127.00.0000.001", "00127.00.0000.0001", "00127.00.0000.00001", "00127.00.00000.1", "00127.00.00000.01", "00127.00.00000.001", "00127.00.00000.0001", "00127.00.00000.00001", "00127.000.0.1", "00127.000.0.01", "00127.000.0.001", "00127.000.0.0001", "00127.000.0.00001", "00127.000.00.1", "00127.000.00.01", "00127.000.00.001", "00127.000.00.0001", "00127.000.00.00001", "00127.000.000.1", "00127.000.000.01", "00127.000.000.001", "00127.000.000.0001", "00127.000.000.00001", "00127.000.0000.1", "00127.000.0000.01", "00127.000.0000.001", "00127.000.0000.0001", "00127.000.0000.00001", "00127.000.00000.1", "00127.000.00000.01", "00127.000.00000.001", "00127.000.00000.0001", "00127.000.00000.00001", "00127.0000.0.1", "00127.0000.0.01", "00127.0000.0.001", "00127.0000.0.0001", "00127.0000.0.00001", "00127.0000.00.1", "00127.0000.00.01", "00127.0000.00.001", "00127.0000.00.0001", "00127.0000.00.00001", "00127.0000.000.1", "00127.0000.000.01", "00127.0000.000.001", "00127.0000.000.0001", "00127.0000.000.00001", "00127.0000.0000.1", "00127.0000.0000.01", "00127.0000.0000.001", "00127.0000.0000.0001", "00127.0000.0000.00001", "00127.0000.00000.1", "00127.0000.00000.01", "00127.0000.00000.001", "00127.0000.00000.0001", "00127.0000.00000.00001", "00127.00000.0.1", "00127.00000.0.01", "00127.00000.0.001", "00127.00000.0.0001", "00127.00000.0.00001", "00127.00000.00.1", "00127.00000.00.01", "00127.00000.00.001", "00127.00000.00.0001", "00127.00000.00.00001", "00127.00000.000.1", "00127.00000.000.01", "00127.00000.000.001", "00127.00000.000.0001", "00127.00000.000.00001", "00127.00000.0000.1", "00127.00000.0000.01", "00127.00000.0000.001", "00127.00000.0000.0001", "00127.00000.0000.00001", "00127.00000.00000.1", "00127.00000.00000.01", "00127.00000.00000.001", "00127.00000.00000.0001", "00127.00000.00000.00001"}, res)
	res = AlterIP("127.0.1.0", []string{"11"}, 0, false)
	require.Equal(t, []string{"127.0.256"}, res)
}

// resolveOverflowIP resolves an inet_aton style three-part address, where the
// last part covers the last two octets of the address.
func resolveOverflowIP(t *testing.T, addr string) string {
	t.Helper()
	var a, b, last int
	if _, err := fmt.Sscanf(addr, "%d.%d.%d", &a, &b, &last); err != nil {
		t.Fatalf("%q is not a three-part address: %s", addr, err)
	}
	return fmt.Sprintf("%d.%d.%d.%d", a, b, last>>8, last&0xff)
}

func TestOverflowIPFormat(t *testing.T) {
	for _, tc := range []struct{ ip, want string }{
		{"127.0.0.0", "127.0.0"},
		{"127.0.1.0", "127.0.256"},
		{"127.0.2.0", "127.0.512"},
		{"10.5.7.0", "10.5.1792"},
		{"172.16.9.0", "172.16.2304"},
	} {
		got := AlterIP(tc.ip, []string{"11"}, 0, false)
		require.Equal(t, []string{tc.want}, got, tc.ip)
	}
	// The overflow form has to name the same host for every third octet.
	for c := 0; c < 256; c++ {
		ip := fmt.Sprintf("127.0.%d.0", c)
		got := AlterIP(ip, []string{"11"}, 0, false)
		require.Len(t, got, 1, ip)
		require.Equal(t, ip, resolveOverflowIP(t, got[0]), ip)
	}
	// An address whose last octet is not zero has no overflow form.
	require.Empty(t, AlterIP("127.0.1.5", []string{"11"}, 0, false))
}

func TestRangeToCIDRs(t *testing.T) {
	tests := []struct {
		name          string
		firstIP       net.IP
		lastIP        net.IP
		want          []string
		expectedError string
	}{
		{
			name:          "IP4SingleCIDR",
			firstIP:       net.ParseIP("192.168.0.0"),
			lastIP:        net.ParseIP("192.168.0.255"),
			want:          []string{"192.168.0.0/24"},
			expectedError: "",
		},
		{
			name:    "IP4MultipleCIDR",
			firstIP: net.ParseIP("192.168.0.1"),
			lastIP:  net.ParseIP("192.168.0.255"),
			want: []string{"192.168.0.1/32", "192.168.0.2/31",
				"192.168.0.4/30", "192.168.0.8/29",
				"192.168.0.16/28", "192.168.0.32/27",
				"192.168.0.64/26", "192.168.0.128/25"},
			expectedError: "",
		},
		{
			name:          "IP6RangeCIDR",
			firstIP:       net.ParseIP("2c0f:fec9::"),
			lastIP:        net.ParseIP("2c0f:fed7:ffff:ffff:ffff:ffff:ffff:ffff"),
			want:          []string{"2c0f:fec9::/32", "2c0f:feca::/31", "2c0f:fecc::/30", "2c0f:fed0::/29"},
			expectedError: "",
		},
		{
			name:          "wrongIPRange",
			firstIP:       net.ParseIP("192.168.0.255"),
			lastIP:        net.ParseIP("192.168.0.0"),
			want:          []string{},
			expectedError: "start IP:192.168.0.255 must be less than End IP:192.168.0.0",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cidrStringList []string
			got, err := GetCIDRFromIPRange(tt.firstIP, tt.lastIP)
			if err != nil {
				require.Equal(t, tt.expectedError, err.Error())
			} else {
				for _, item := range got {
					cidrStringList = append(cidrStringList, item.String())
				}
				require.Equal(t, tt.want, cidrStringList)
			}
		})
	}
}

// cidrStrings runs GetCIDRFromIPRange and returns the CIDR list as strings.
func cidrStrings(t *testing.T, first, last net.IP) []string {
	t.Helper()
	got, err := GetCIDRFromIPRange(first, last)
	require.NoError(t, err)
	var out []string
	for _, n := range got {
		out = append(out, n.String())
	}
	return out
}

// GetCIDRFromIPRange must accept any legitimate net.IP byte-length. Previously a
// 4-byte (To4) or mixed-length pair panicked, and a mixed-length valid range was
// wrongly rejected by the initial start>end check.
func TestGetCIDRFromIPRangeByteLength(t *testing.T) {
	first16 := net.ParseIP("10.0.0.1")
	last16 := net.ParseIP("10.0.0.9")
	want := []string{"10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/30", "10.0.0.8/31"}
	require.Equal(t, want, cidrStrings(t, first16, last16))

	cases := []struct {
		name        string
		first, last net.IP
	}{
		{"both4byte", first16.To4(), last16.To4()},
		{"first16last4", first16, last16.To4()},
		{"first4last16", first16.To4(), last16},
		{"integerToIPOutput", intToIPHelper(t, "10.0.0.1"), intToIPHelper(t, "10.0.0.9")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				require.Equal(t, want, cidrStrings(t, tc.first, tc.last))
			})
		})
	}
}

func TestGetCIDRFromIPRangeInvalidIP(t *testing.T) {
	// To16() is nil for a 3-byte IP, so the range is rejected instead of panicking.
	_, err := GetCIDRFromIPRange(net.IP{1, 2, 3}, net.ParseIP("10.0.0.9"))
	require.Error(t, err)
}

func intToIPHelper(t *testing.T, s string) net.IP {
	t.Helper()
	i, bits, err := IPToInteger(net.ParseIP(s))
	require.NoError(t, err)
	return IntegerToIP(i, bits) // 4-byte form
}

// tiling parity: 4-byte, 16-byte and mixed inputs must yield identical, correct
// CIDR sets (aligned, contiguous, non-overlapping, exact cover of [start,end]).
func TestGetCIDRFromIPRangeTilingParity(t *testing.T) {
	base := new(big.Int).SetBytes(net.ParseIP("172.16.0.0").To4())
	for k := 0; k < 4000; k++ {
		a := int64((k * 2654435761) % (1 << 20))
		b := a + int64((k*40503)%(1<<12))
		s4 := IntegerToIP(new(big.Int).Add(base, big.NewInt(a)), 32)
		e4 := IntegerToIP(new(big.Int).Add(base, big.NewInt(b)), 32)
		got16 := cidrStrings(t, s4.To16(), e4.To16())
		require.Equal(t, got16, cidrStrings(t, s4, e4), "4-byte parity")
		require.Equal(t, got16, cidrStrings(t, s4.To16(), e4), "mixed parity")
		assertTiling(t, s4, e4, got16)
	}
}

func assertTiling(t *testing.T, start, end net.IP, cidrs []string) {
	t.Helper()
	lo := new(big.Int).SetBytes(start.To4())
	end4 := new(big.Int).SetBytes(end.To4())
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		require.NoError(t, err)
		ones, size := n.Mask.Size()
		netLo := new(big.Int).SetBytes(n.IP.To4())
		require.Equal(t, 0, lo.Cmp(netLo), "gap/overlap or misalignment at %s", c)
		blk := new(big.Int).Lsh(big.NewInt(1), uint(size-ones))
		lo = new(big.Int).Add(netLo, blk)
	}
	require.Equal(t, 0, lo.Cmp(new(big.Int).Add(end4, big.NewInt(1))), "range not covered exactly")
}

func TestFindSmallestIPRange(t *testing.T) {
	// Input IP addresses
	ips := []string{
		"192.168.1.1",
		"192.168.1.111",
		"192.168.2.2",
	}

	// Expected smallest range
	expectedRange := "192.168.0.0/22"

	var ipNets []*net.IPNet
	for _, ip := range ips {
		_, ipNet, _ := net.ParseCIDR(ip + "/32")
		ipNets = append(ipNets, ipNet)
	}

	// Find the smallest IP range
	smallestRange, err := FindMinCIDR(ipNets)
	if err != nil {
		t.Fatalf("Error finding smallest IP range: %v", err)
	}

	// Convert the result to CIDR notation
	cidr := smallestRange.String()

	// Check if the result matches the expected range
	if cidr != expectedRange {
		t.Errorf("Expected smallest range %s, but got %s", expectedRange, cidr)
	}
}

func TestRemoveCIDRsReservedIPv4(t *testing.T) {
	_, allowCIDR, err := net.ParseCIDR("0.0.0.0/0")
	require.NoError(t, err)

	removeCIDRs := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.88.99.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
	}

	var removeNetworks []*net.IPNet
	for _, cidr := range removeCIDRs {
		_, network, parseErr := net.ParseCIDR(cidr)
		require.NoError(t, parseErr)
		removeNetworks = append(removeNetworks, network)
	}

	newAllows, removeErr := RemoveCIDRs([]*net.IPNet{allowCIDR}, removeNetworks)
	require.NoError(t, removeErr)
	require.NotEmpty(t, newAllows)
}

func TestRemoveCIDRsLargerThanAllowed(t *testing.T) {
	cases := []struct {
		name          string
		allow, remove []string
		want          []string
	}{
		{"same first address", []string{"10.0.0.0/25"}, []string{"10.0.0.0/24"}, nil},
		{"single IP", []string{"10.0.0.0/32"}, []string{"10.0.0.0/24"}, nil},
		{"IPv6", []string{"2001:db8::/64"}, []string{"2001:db8::/32"}, nil},
		{"other networks are kept", []string{"10.0.0.0/25", "10.0.1.0/24"}, []string{"10.0.0.0/24"}, []string{"10.0.1.0/24"}},
	}
	parse := func(t *testing.T, cidrs []string) (networks []*net.IPNet) {
		t.Helper()
		for _, cidr := range cidrs {
			_, network, err := net.ParseCIDR(cidr)
			require.NoError(t, err)
			networks = append(networks, network)
		}
		return networks
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			left, err := RemoveCIDRs(parse(t, tc.allow), parse(t, tc.remove))
			require.NoError(t, err)
			var got []string
			for _, network := range left {
				got = append(got, network.String())
			}
			require.Equal(t, tc.want, got)
		})
	}
}

func TestFindMinCIDRIPv4(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	for _, n := range []int{1, 2, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 4096} {
		for _, prefix := range []int{0, 1, 8, 16, 24, 31, 32} {
			t.Run(fmt.Sprintf("n=%d/prefix=%d", n, prefix), func(t *testing.T) {
				mask := ^uint32(0) << (32 - prefix)
				base := rng.Uint32() & mask
				networks := make([]*net.IPNet, n)
				before := make([][]byte, n)
				var differingBits uint32
				var first uint32
				for i := range networks {
					value := base | rng.Uint32() & ^mask
					if i == 0 {
						first = value
					}
					differingBits |= first ^ value
					ip := make(net.IP, net.IPv4len)
					binary.BigEndian.PutUint32(ip, value)
					// FindMinCIDR uses addresses, independently of input masks.
					networks[i] = &net.IPNet{IP: ip, Mask: net.CIDRMask(i%33, 32)}
					before[i] = bytes.Clone(ip)
				}
				wantMask := net.CIDRMask(bits.LeadingZeros32(differingBits), 32)
				wantIP := networks[0].IP.Mask(wantMask)
				got, err := FindMinCIDR(networks)
				if err != nil {
					t.Fatal(err)
				}
				if len(got.IP) != len(wantIP) || !got.IP.Equal(wantIP) || !bytes.Equal(got.Mask, wantMask) {
					t.Fatalf("got %v, want %v", got, &net.IPNet{IP: wantIP, Mask: wantMask})
				}
				for i := range networks {
					if !bytes.Equal(networks[i].IP, before[i]) {
						t.Fatalf("input address %d changed", i)
					}
				}
			})
		}
	}
}

// Addresses that differ in the first 64 bits need a prefix shorter than /64.
func TestFindMinCIDRIPv6ShortPrefix(t *testing.T) {
	for _, tc := range []struct {
		first, last, want string
	}{
		{"2001:db8::", "2001:db8:0:1::", "2001:db8::/63"},
		{"2001:db8::", "2001:db9::", "2001:db8::/31"},
		{"::", "ffff::", "::/0"},
		{"2001:db8::", "2001:db8::8000:0:0:0", "2001:db8::/64"},
	} {
		networks := []*net.IPNet{
			{IP: net.ParseIP(tc.first), Mask: net.CIDRMask(128, 128)},
			{IP: net.ParseIP(tc.last), Mask: net.CIDRMask(128, 128)},
		}
		got, err := FindMinCIDR(networks)
		require.NoError(t, err)
		require.Equal(t, tc.want, got.String(), "%s - %s", tc.first, tc.last)
	}
}

func TestFindMinCIDRRepresentations(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ips     []net.IP
		want    string
		wantErr bool
	}{
		{"IPv6", []net.IP{net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::ff")}, "2001:db8::/120", false},
		{"mapped", []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.255")}, "192.0.2.0/24", false},
		{"nil", []net.IP{nil}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			networks := make([]*net.IPNet, 129)
			for i := range networks {
				networks[i] = &net.IPNet{IP: tc.ips[i%len(tc.ips)]}
			}
			got, err := FindMinCIDR(networks)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("got %v, want an error", got)
				}
				return
			}
			if err != nil || got.String() != tc.want {
				t.Fatalf("got %v, %v; want %s", got, err, tc.want)
			}
		})
	}
	if got, err := FindMinCIDR(nil); got != nil || err == nil || err.Error() != "empty IP list" {
		t.Fatalf("empty input: got %v, %v", got, err)
	}
}

func TestFindMinCIDRMixedRepresentations(t *testing.T) {
	for _, position := range []int{0, 31, 128} {
		for _, tc := range []struct {
			name    string
			middle  net.IP
			minimum net.IP
			maximum net.IP
			other   net.IP
			want    string
			wantErr bool
		}{
			// A list mixing IPv4 and IPv6 has no single CIDR containing
			// both. It used to return a network containing neither, and
			// panic when the IPv6 address sorted first.
			{"IPv6", net.IP{10, 128, 0, 1}, net.IP{10, 0, 0, 0}, net.IP{10, 255, 255, 255}, net.ParseIP("a80::1"), "", true},
			{"mapped", net.IP{0, 0, 0, 128}, net.IP{0, 0, 0, 0}, net.IP{0, 0, 0, 255}, net.ParseIP("192.0.2.1"), "0.0.0.0/0", false},
			{"nil", net.IP{10, 128, 0, 1}, net.IP{10, 0, 0, 0}, net.IP{10, 255, 255, 255}, nil, "", true},
		} {
			t.Run(fmt.Sprintf("%s/position=%d", tc.name, position), func(t *testing.T) {
				networks := make([]*net.IPNet, 129)
				for i := range networks {
					networks[i] = &net.IPNet{IP: bytes.Clone(tc.middle)}
				}
				networks[1].IP = tc.minimum
				networks[2].IP = tc.maximum
				networks[position].IP = tc.other
				got, err := FindMinCIDR(networks)
				if tc.wantErr {
					if err == nil {
						t.Fatalf("got %v, want an error", got)
					}
					return
				}
				if err != nil || got.String() != tc.want {
					t.Fatalf("got %v, %v; want %s", got, err, tc.want)
				}
			})
		}
	}
}

func TestFindMinCIDRInvalidLists(t *testing.T) {
	for _, tc := range []struct {
		name     string
		networks []*net.IPNet
		wantErr  string
	}{
		{"IPv6 sorts first", []*net.IPNet{{IP: net.IP{10, 0, 0, 0}}, {IP: net.ParseIP("::1")}}, "mixes ipv4 and ipv6"},
		{"IPv6 first", []*net.IPNet{{IP: net.ParseIP("::1")}, {IP: net.IP{10, 0, 0, 0}}}, "mixes ipv4 and ipv6"},
		{"IPv6 sorts last", []*net.IPNet{{IP: net.IP{10, 0, 0, 0}}, {IP: net.ParseIP("2001:db8::")}}, "mixes ipv4 and ipv6"},
		{"nil network", []*net.IPNet{{IP: net.IP{10, 0, 0, 1}}, nil}, "empty IP in list"},
		{"nil IP", []*net.IPNet{{IP: net.IP{10, 0, 0, 1}}, {}}, "empty IP in list"},
		{"invalid length", []*net.IPNet{{IP: net.IP{10, 0, 0, 1, 2}}}, "invalid IP address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FindMinCIDR(tc.networks)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, %v; want an error containing %q", got, err, tc.wantErr)
			}
		})
	}
}

func TestFindMinCIDRAllocations(t *testing.T) {
	networks := make([]*net.IPNet, 4096)
	for i := range networks {
		networks[i] = &net.IPNet{IP: net.IP{10, 0, byte(i >> 8), byte(i)}}
	}
	// The diff, the mask and the masked address; nothing per input.
	allocs := testing.AllocsPerRun(10, func() {
		if _, err := FindMinCIDR(networks); err != nil {
			t.Fatal(err)
		}
	})
	if allocs > 3 {
		t.Fatalf("FindMinCIDR made %v allocations, want at most 3", allocs)
	}
}

func TestFindMinCIDRResultOwnership(t *testing.T) {
	networks := []*net.IPNet{
		{IP: net.IP{192, 0, 2, 1}, Mask: net.CIDRMask(32, 32)},
		{IP: net.IP{192, 0, 2, 255}, Mask: net.CIDRMask(32, 32)},
	}
	result, err := FindMinCIDR(networks)
	if err != nil {
		t.Fatal(err)
	}
	result.IP[0] = 0
	result.Mask[0] = 0
	if got := networks[0].String(); got != "192.0.2.1/32" {
		t.Fatalf("first input changed through result: %s", got)
	}
	if got := networks[1].String(); got != "192.0.2.255/32" {
		t.Fatalf("second input changed through result: %s", got)
	}
}

func TestAggregateApproxIPv4To24(t *testing.T) {
	parse := func(values ...string) []*net.IPNet {
		var networks []*net.IPNet
		for _, value := range values {
			_, network, err := net.ParseCIDR(value)
			require.NoError(t, err)
			networks = append(networks, network)
		}
		return networks
	}
	tests := []struct {
		name     string
		input    []*net.IPNet
		expected []string
		err      string
	}{
		{
			name:     "sparse ips",
			input:    parse("1.1.1.1/32", "1.1.1.16/32", "1.1.1.31/32"),
			expected: []string{"1.1.1.0/27"},
		},
		{
			name:     "ip inside a /24 input",
			input:    parse("192.168.1.0/24", "192.168.1.7/32"),
			expected: []string{"192.168.1.0/24"},
		},
		{
			name:     "ip inside a /25 input",
			input:    parse("10.0.0.0/25", "10.0.0.5/32"),
			expected: []string{"10.0.0.0/25"},
		},
		{
			name:     "one block per /24",
			input:    parse("10.0.0.1/32", "10.0.0.2/32", "10.0.1.200/32"),
			expected: []string{"10.0.0.0/30", "10.0.1.200/32"},
		},
		{
			name: "16-byte ips",
			input: []*net.IPNet{
				{IP: net.ParseIP("10.0.0.1"), Mask: net.CIDRMask(32, 32)},
				{IP: net.ParseIP("10.0.0.2"), Mask: net.CIDRMask(32, 32)},
			},
			expected: []string{"10.0.0.0/30"},
		},
		{
			name: "16-byte ipv4 masks",
			input: []*net.IPNet{
				{IP: net.ParseIP("10.0.0.0"), Mask: net.IPMask(net.ParseIP("255.255.255.0"))},
				{IP: net.ParseIP("10.0.1.0"), Mask: net.IPMask(net.ParseIP("255.255.255.0"))},
				{IP: net.ParseIP("10.0.1.5"), Mask: net.CIDRMask(128, 128)},
			},
			expected: []string{"10.0.0.0/24", "10.0.1.0/24"},
		},
		{
			name:  "ipv6 between ipv4 networks",
			input: parse("1.1.1.1/32", "2001:db8::1/128", "200.0.0.1/32"),
			err:   "only ipv4 is supported",
		},
		{
			name:  "ipv6 first",
			input: parse("2001:db8::1/128", "10.0.0.1/32"),
			err:   "only ipv4 is supported",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var before []string
			for _, network := range tt.input {
				before = append(before, network.String())
			}
			result, err := AggregateApproxIPv4To24(tt.input)
			if tt.err != "" {
				require.EqualError(t, err, tt.err)
				require.Nil(t, result)
				return
			}
			require.NoError(t, err)
			var got []string
			for _, network := range result {
				got = append(got, network.String())
			}
			require.Equal(t, tt.expected, got)
			for _, network := range tt.input {
				ones := ipv4PrefixLen(network.Mask)
				covered := false
				for _, block := range result {
					blockOnes, _ := block.Mask.Size()
					if blockOnes <= ones && block.Contains(network.IP) {
						covered = true
					}
				}
				require.True(t, covered, "%s is outside %v", network, got)
			}
			var after []string
			for _, network := range tt.input {
				after = append(after, network.String())
			}
			require.ElementsMatch(t, before, after, "input networks changed")
		})
	}
}

func TestGetCIDRFromIPRangeLeadingZeroIPv6(t *testing.T) {
	cases := []struct {
		first, last string
		want        []string
	}{
		{"64:ff9b::", "64:ff9b::ffff:ffff", []string{"64:ff9b::/96"}},
		{"64:ff9b::1", "64:ff9b::6", []string{"64:ff9b::1/128", "64:ff9b::2/127", "64:ff9b::4/127", "64:ff9b::6/128"}},
		{"1::", "1::ff", []string{"1::/120"}},
		{"::1:0", "::1:ff", []string{"::1:0/120"}},
	}
	for _, tc := range cases {
		t.Run(tc.first+"-"+tc.last, func(t *testing.T) {
			require.Equal(t, tc.want, cidrStrings(t, net.ParseIP(tc.first), net.ParseIP(tc.last)))
		})
	}
}

func TestCoalesceCIDRsLeadingZeroIPv6(t *testing.T) {
	var networks []*net.IPNet
	for _, cidr := range []string{"64:ff9b::/97", "64:ff9b::8000:0/97"} {
		_, network, err := net.ParseCIDR(cidr)
		require.NoError(t, err)
		networks = append(networks, network)
	}
	v4, v6 := CoalesceCIDRs(networks)
	require.Empty(t, v4)
	require.Len(t, v6, 1)
	require.Equal(t, "64:ff9b::/96", v6[0].String())
}

func TestIpRangeToCIDR(t *testing.T) {
	tests := []struct {
		name       string
		start, end string
		want       []string
	}{
		{"single address", "10.0.0.7", "10.0.0.7", []string{"10.0.0.7/32"}},
		{"aligned /24", "10.0.0.0", "10.0.0.255", []string{"10.0.0.0/24"}},
		{"unaligned start", "192.168.0.1", "192.168.0.255", []string{"192.168.0.1/32", "192.168.0.2/31",
			"192.168.0.4/30", "192.168.0.8/29", "192.168.0.16/28", "192.168.0.32/27",
			"192.168.0.64/26", "192.168.0.128/25"}},
		{"whole IPv4 space", "0.0.0.0", "255.255.255.255", []string{"0.0.0.0/0"}},
		{"upper half of IPv4", "128.0.0.0", "255.255.255.255", []string{"128.0.0.0/1"}},
		{"IPv4 space minus the last address", "0.0.0.0", "255.255.255.254", []string{"0.0.0.0/1",
			"128.0.0.0/2", "192.0.0.0/3", "224.0.0.0/4", "240.0.0.0/5", "248.0.0.0/6",
			"252.0.0.0/7", "254.0.0.0/8", "255.0.0.0/9", "255.128.0.0/10", "255.192.0.0/11",
			"255.224.0.0/12", "255.240.0.0/13", "255.248.0.0/14", "255.252.0.0/15",
			"255.254.0.0/16", "255.255.0.0/17", "255.255.128.0/18", "255.255.192.0/19",
			"255.255.224.0/20", "255.255.240.0/21", "255.255.248.0/22", "255.255.252.0/23",
			"255.255.254.0/24", "255.255.255.0/25", "255.255.255.128/26", "255.255.255.192/27",
			"255.255.255.224/28", "255.255.255.240/29", "255.255.255.248/30",
			"255.255.255.252/31", "255.255.255.254/32"}},
		{"whole IPv6 space", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"::/0"}},
		{"upper half of IPv6", "8000::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"8000::/1"}},
		{"IPv6 /32 blocks", "2c0f:fec9::", "2c0f:fed7:ffff:ffff:ffff:ffff:ffff:ffff",
			[]string{"2c0f:fec9::/32", "2c0f:feca::/31", "2c0f:fecc::/30", "2c0f:fed0::/29"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := IpRangeToCIDR(tt.start, tt.end)
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

// IpRangeToCIDR and GetCIDRFromIPRange must agree, including for ranges whose
// first block is half of the IPv4 space or more.
func TestIpRangeToCIDRMatchesGetCIDRFromIPRange(t *testing.T) {
	top := new(big.Int).SetUint64(1<<32 - 1)
	for _, first := range []uint64{0, 1 << 31, 3 << 30} {
		for k := int64(0); k < 1000; k++ {
			start := new(big.Int).SetUint64(first)
			end := new(big.Int).Sub(top, big.NewInt((k*2654435761)%(1<<29)))
			s, e := IntegerToIP(start, 32), IntegerToIP(end, 32)
			got, err := IpRangeToCIDR(s.String(), e.String())
			require.NoError(t, err)
			require.Equal(t, cidrStrings(t, s, e), got, "range %s-%s", s, e)
		}
	}
}

func TestToIP4(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "10.0.0.1", want: "10.0.0.1"},
		{in: "::ffff:10.0.0.1", want: "10.0.0.1"},
		{in: "2001:db8::1", wantErr: true},
		{in: "not-an-ip", wantErr: true},
		{in: "", wantErr: true},
	}
	for _, tt := range tests {
		got, err := ToIP4(tt.in)
		if tt.wantErr {
			require.Error(t, err, tt.in)
			require.Empty(t, got, tt.in)
			continue
		}
		require.NoError(t, err, tt.in)
		require.Equal(t, tt.want, got, tt.in)
	}
}

func TestCountIPsInCIDRInvalid(t *testing.T) {
	require.Equal(t, int64(0), CountIPsInCIDR(true, true, nil).Int64())
	require.Equal(t, int64(0), CountIPsInCIDR(true, true, &net.IPNet{}).Int64())
	nonCanonical := &net.IPNet{IP: net.IPv4(10, 0, 0, 0), Mask: net.IPMask{255, 0, 255, 0}}
	require.Equal(t, int64(0), CountIPsInCIDR(true, true, nonCanonical).Int64())
	_, v4, _ := net.ParseCIDR("192.0.2.1/32")
	require.Equal(t, int64(1), CountIPsInCIDR(true, true, v4).Int64())
	_, v6, _ := net.ParseCIDR("2001:db8::/126")
	require.Equal(t, int64(4), CountIPsInCIDR(true, true, v6).Int64())
	require.Equal(t, int64(2), CountIPsInCIDR(false, false, v6).Int64())
	require.Equal(t, int64(1), CountIPsInCIDRs(true, true, nil, nonCanonical, v4).Int64())
}

func TestInetAtonSafety(t *testing.T) {
	require.Equal(t, int64(0x0a000001), Inet_aton(net.ParseIP("10.0.0.1")))
	require.Equal(t, int64(0x0a000001), Inet_aton(net.ParseIP("::ffff:10.0.0.1")))
	require.Equal(t, int64(0), Inet_aton(nil))
	require.Equal(t, int64(0), Inet_aton(net.ParseIP("2001:db8::1")))
}
