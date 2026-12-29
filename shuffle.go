package mapcidr

import (
	"fmt"
	"math/big"
	"net"

	"github.com/projectdiscovery/blackrock"
)

// maxShuffleSize is the largest number of combinations the shuffler accepts.
// It keeps the blackrock constructor away from int64 overflow, where it never
// finishes.
const maxShuffleSize = int64(1) << 62

// ShuffleCidrsWithSeed uses blackrock to visit all ips in random order.
// It returns a closed channel when the cidrs hold more addresses than
// ValidateShuffleSize allows, so check the size first to report the error.
func ShuffleCidrsWithSeed(cidrs []*net.IPNet, seed int64) chan Item {
	// Shrink and compact
	cidrs = coalesceAllCIDRs(cidrs)
	out := make(chan Item)
	size, err := shuffleSize(cidrs, 0)
	if err != nil {
		close(out)
		return out
	}
	go func(out chan Item, cidrs []*net.IPNet) {
		defer close(out)
		Range := size
		br := blackrock.New(Range, seed)
		for index := int64(0); index < Range; index++ {
			ipIndex := shuffleIndex(br, index)
			ip := PickIP(cidrs, ipIndex)
			if ip == "" {
				continue
			}
			out <- Item{IP: ip}
		}
	}(out, cidrs)
	return out
}

// ShuffleCidrsWithPortsAndSeed uses blackrock to visit all ips and ports combinations in random order.
// It returns a closed channel when the ip and port combinations exceed what
// ValidateShuffleSize allows, so check the size first to report the error.
func ShuffleCidrsWithPortsAndSeed(cidrs []*net.IPNet, ports []int, seed int64) chan Item {
	// Shrink and compact
	cidrs = coalesceAllCIDRs(cidrs)
	out := make(chan Item)
	size, err := shuffleSize(cidrs, len(ports))
	if err != nil || len(ports) == 0 {
		close(out)
		return out
	}
	go func(out chan Item, cidrs []*net.IPNet) {
		defer close(out)
		portsCount := int64(len(ports))
		Range := size
		br := blackrock.New(Range, seed)
		for index := int64(0); index < Range; index++ {
			xxx := shuffleIndex(br, index)
			ipIndex := xxx / portsCount
			portIndex := int(xxx % portsCount)
			ip := PickIP(cidrs, ipIndex)
			port := PickPort(ports, portIndex)

			if ip == "" || port <= 0 {
				continue
			}
			out <- Item{IP: ip, Port: port}
		}
	}(out, cidrs)
	return out
}

// PickIP takes an ip from a list of subnets. An index outside the list returns
// "", so a caller that miscalculates cannot be handed an address from a network
// it never passed in.
func PickIP(cidrs []*net.IPNet, index int64) string {
	if index < 0 {
		return ""
	}
	remaining := big.NewInt(index)
	for _, target := range cidrs {
		count := shuffleBigCount(target)
		if remaining.Cmp(count) < 0 {
			return PickSubnetIP(target, remaining.Int64())
		}
		remaining.Sub(remaining, count)
	}

	return ""
}

// PickSubnetIP takes an ip from a subnet. An index outside the subnet returns
// "", so a caller that miscalculates cannot be handed an address from the
// neighbouring network.
func PickSubnetIP(network *net.IPNet, index int64) string {
	if network == nil || index < 0 || new(big.Int).SetInt64(index).Cmp(shuffleBigCount(network)) >= 0 {
		return ""
	}
	// Add to the network base, not to the address the caller happened to put in
	// the IPNet: 10.0.0.3/30 with index 3 is 10.0.0.3, not 10.0.0.6.
	base := network.IP
	if masked := network.IP.Mask(network.Mask); masked != nil {
		base = masked
	}
	if base.To4() == nil {
		ip := new(big.Int).SetBytes(base.To16())
		ip.Add(ip, big.NewInt(index))
		return net.IP(ip.FillBytes(make([]byte, net.IPv6len))).String()
	}
	return Inet_ntoa(Inet_aton(base) + index).String()
}

// coalesceAllCIDRs merges the cidrs of both IP families into one list.
func coalesceAllCIDRs(cidrs []*net.IPNet) []*net.IPNet {
	v4, v6 := CoalesceCIDRs(cidrs)
	return append(v4, v6...)
}

// shuffleBigCount returns the number of addresses in a subnet.
func shuffleBigCount(network *net.IPNet) *big.Int {
	prefixLen, bits := network.Mask.Size()
	return new(big.Int).Lsh(big.NewInt(1), uint(bits-prefixLen))
}

// shuffleSize counts the addresses of the coalesced cidrs, times portsCount
// when it is above 1, and returns it as the int64 blackrock.New takes. It fails
// when the count is above maxShuffleSize.
func shuffleSize(coalesced []*net.IPNet, portsCount int) (int64, error) {
	total := new(big.Int)
	for _, cidr := range coalesced {
		total.Add(total, shuffleBigCount(cidr))
	}
	if portsCount > 1 {
		total.Mul(total, big.NewInt(int64(portsCount)))
	}
	if total.Cmp(big.NewInt(maxShuffleSize)) > 0 {
		return 0, fmt.Errorf("cannot shuffle %s targets (addresses x ports), the limit is %d; use a smaller range or fewer ports", total.String(), maxShuffleSize)
	}
	return total.Int64(), nil
}

// ValidateShuffleSize returns an error when the cidrs, combined with the given
// number of ports, hold more combinations than the shuffler supports (2^62).
func ValidateShuffleSize(cidrs []*net.IPNet, portsCount int) error {
	_, err := shuffleSize(coalesceAllCIDRs(cidrs), portsCount)
	return err
}

// PickPort takes a port from a list. An index outside the list returns -1: no
// caller can use that as a port, and it beats a panic in the middle of a scan.
func PickPort(ports []int, index int) int {
	if index < 0 || index >= len(ports) {
		return -1
	}
	return ports[index]
}

// CIDRsAsIPNET converts a list of cidrs to ipnet
func CIDRsAsIPNET(cidrs []string) (ipnets []*net.IPNet) {
	for _, cidr := range cidrs {
		ipnets = append(ipnets, AsIPV4CIDR(cidr))
	}
	return
}

// shuffleIndex returns the blackrock permutation of m, always in [0, br.Range).
// blackrock.Shuffle adds the round function (up to 2^63-1) to an int64, which
// overflows for large ranges and can return a negative index. The same Feistel
// rounds are done here with unsigned sums, which cannot overflow, and the walk
// repeats until the value is in range. Where the library did not overflow, the
// result is identical.
func shuffleIndex(br *blackrock.BlackRock, m int64) int64 {
	c := feistel(br, m)
	for c >= br.Range {
		c = feistel(br, c)
	}
	return c
}

func feistel(br *blackrock.BlackRock, m int64) int64 {
	a, b := uint64(br.A), uint64(br.B)
	l := uint64(m) % a
	r := uint64(m) / a
	for j := int64(1); j <= br.Rounds; j++ {
		f := uint64(br.F(j, int64(r), br.Seed))
		var tmp uint64
		if j&1 == 1 {
			tmp = (l + f) % a
		} else {
			tmp = (l + f) % b
		}
		l = r
		r = tmp
	}
	if br.Rounds&1 == 1 {
		return int64(a*l + r)
	}
	return int64(a*r + l)
}
