package mapcidr

import (
	"fmt"
	"math"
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
			ipIndex := br.Shuffle(index)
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
			xxx := br.Shuffle(index)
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

// PickIP takes an ip from a list of subnets
func PickIP(cidrs []*net.IPNet, index int64) string {
	for _, target := range cidrs {
		subnetIpsCount := shuffleCount(target)
		if index < subnetIpsCount {
			return PickSubnetIP(target, index)
		}
		index -= subnetIpsCount
	}

	return ""
}

// PickSubnetIP takes an ip from a subnet
func PickSubnetIP(network *net.IPNet, index int64) string {
	if network.IP.To4() == nil {
		ip := new(big.Int).SetBytes(network.IP.To16())
		ip.Add(ip, big.NewInt(index))
		return net.IP(ip.FillBytes(make([]byte, net.IPv6len))).String()
	}
	return Inet_ntoa(Inet_aton(network.IP) + index).String()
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

// shuffleCount returns the number of addresses in a subnet, capped at math.MaxInt64.
func shuffleCount(network *net.IPNet) int64 {
	count := shuffleBigCount(network)
	if !count.IsInt64() {
		return math.MaxInt64
	}
	return count.Int64()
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

// PickPort takes a port from a list
func PickPort(ports []int, index int) int {
	return ports[index]
}

// CIDRsAsIPNET converts a list of cidrs to ipnet
func CIDRsAsIPNET(cidrs []string) (ipnets []*net.IPNet) {
	for _, cidr := range cidrs {
		ipnets = append(ipnets, AsIPV4CIDR(cidr))
	}
	return
}
