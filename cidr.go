// Package mapcidr implements methods to allow working with CIDRs.
package mapcidr

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
)

// AddressRange returns the first and last addresses in the given CIDR range.
func AddressRange(network *net.IPNet) (firstIP, lastIP net.IP, err error) {
	if network == nil {
		return nil, nil, errors.New("nil network")
	}
	prefixLen, maskBits := network.Mask.Size()
	if maskBits == 0 {
		return nil, nil, fmt.Errorf("invalid network mask: %s", network.Mask)
	}

	var firstIPBytes []byte
	switch maskBits {
	case 32:
		ip4 := network.IP.To4()
		if ip4 == nil {
			return nil, nil, fmt.Errorf("invalid IPv4 address for /%d mask: %s", prefixLen, network.IP)
		}
		firstIP = ip4.Mask(network.Mask)
		firstIPBytes = firstIP
	case 128:
		ip16 := network.IP.To16()
		if ip16 == nil {
			return nil, nil, fmt.Errorf("invalid IPv6 address for /%d mask: %s", prefixLen, network.IP)
		}
		firstIP = ip16.Mask(network.Mask)
		firstIPBytes = firstIP
	default:
		return nil, nil, fmt.Errorf("unsupported mask bit length: %d", maskBits)
	}

	if prefixLen == maskBits {
		lastIP = make([]byte, len(firstIP))
		copy(lastIP, firstIP)
		return firstIP, lastIP, nil
	}

	firstIPInt := new(big.Int).SetBytes(firstIPBytes)
	hostLen := uint(maskBits - prefixLen)
	lastIPInt := big.NewInt(1)
	lastIPInt.Lsh(lastIPInt, hostLen)
	lastIPInt.Sub(lastIPInt, big.NewInt(1))
	lastIPInt.Or(lastIPInt, firstIPInt)
	lastIP = IntegerToIP(lastIPInt, maskBits)
	return firstIP, lastIP, nil
}

// AddressCount returns the number of IP addresses in a range
func AddressCount(cidr string) (uint64, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return 0, err
	}
	return AddressCountIpnet(ipnet), nil
}

// AddressCountIpnet returns the number of IP addresses in an IPNet structure
//
// NOTE(dwisiswant0): This function uses uint64 and will overflow for IPv6 CIDRs
// larger than /64 (e.g., /63, /48). Functions like SplitIPNetIntoN were
// modified to work based on available prefix bits rather than the total address
// count to avoid this overflow issue w/o requiring big.Int calcs for splitting.
// But, direct usage of this function or functions relying on it (like
// AddressCount and TotalIPSInCidrs) will still produce incorrect results for
// large IPv6 ranges: a range of 2^64 or more addresses counts as zero.
func AddressCountIpnet(network *net.IPNet) uint64 {
	if network == nil {
		return 0
	}
	prefixLen, bits := network.Mask.Size()
	if bits == 0 {
		return 0
	}
	return 1 << (uint64(bits) - uint64(prefixLen))
}

// errTooManySubnets reports a split into more than maxSplitSubnets subnets,
// the most splitIPNet can represent.
var errTooManySubnets = errors.New("too many subnets")

// maxSplitSubnets bounds the subnets one split may allocate. It fits a /8
// split into single-host subnets (2^24) and stops larger requests before they
// allocate.
const maxSplitSubnets = 1 << 24

// SplitByNumber splits the given cidr into subnets with the closest
// number of hosts per subnet.
func SplitByNumber(iprange string, number int) ([]*net.IPNet, error) {
	_, ipnet, err := net.ParseCIDR(iprange)
	if err != nil {
		return nil, err
	}
	return SplitIPNetByNumber(ipnet, number)
}

// SplitIPNetByNumber splits an IPNet into subnets with the closest n
// umber of hosts per subnet.
func SplitIPNetByNumber(ipnet *net.IPNet, number int) ([]*net.IPNet, error) {
	if ipnet == nil {
		return nil, errors.New("nil network")
	}
	if number <= 0 {
		return nil, fmt.Errorf("hosts per subnet must be positive, got %d", number)
	}

	// AddressCountIpnet wraps to zero from 2^64 addresses up, so count with
	// big.Int.
	prefixLen, bits := ipnet.Mask.Size()
	if bits == 0 {
		return nil, fmt.Errorf("invalid network mask: %s", ipnet.Mask)
	}
	optimalSplit := new(big.Int).Lsh(big.NewInt(1), uint(bits-prefixLen))
	// round the result down
	optimalSplit.Quo(optimalSplit, big.NewInt(int64(number)))

	if optimalSplit.Cmp(big.NewInt(maxSplitSubnets)) > 0 {
		return nil, fmt.Errorf("%w: splitting %s into subnets of %d hosts gives %s subnets, more than %d; "+
			"use a larger host count", errTooManySubnets, ipnet, number, optimalSplit, maxSplitSubnets)
	}

	return SplitIPNetIntoN(ipnet, int(optimalSplit.Int64()))
}

// SplitN attempts to split a cidr in the exact number of subnets
func SplitN(iprange string, n int) ([]*net.IPNet, error) {
	_, ipnet, err := net.ParseCIDR(iprange)
	if err != nil {
		return nil, err
	}
	return SplitIPNetIntoN(ipnet, n)
}

// SplitIPNetIntoN attempts to split a ipnet in the exact number of subnets
func SplitIPNetIntoN(iprange *net.IPNet, n int) ([]*net.IPNet, error) {
	var err error
	if iprange == nil {
		return nil, errors.New("nil network")
	}
	if n <= 1 {
		return []*net.IPNet{iprange}, nil
	}
	if n > maxSplitSubnets {
		return nil, fmt.Errorf("%w: splitting %s into %d subnets exceeds maximum %d", errTooManySubnets, iprange, n, maxSplitSubnets)
	}

	prefixLen, bits := iprange.Mask.Size()
	if bits == 0 {
		return nil, fmt.Errorf("invalid network mask: %s", iprange.Mask)
	}
	subnets := make([]*net.IPNet, 0, n)
	availableBits := bits - prefixLen
	requiredBits := 0
	if n > 1 {
		requiredBits = int(math.Ceil(math.Log2(float64(n))))
	}

	// invalid value or impossible split
	if n <= 1 || availableBits < requiredBits {
		subnets = append(subnets, iprange)
		return subnets, nil
	}
	// power of two
	if isPowerOfTwo(n) { // isPowerOfTwoPlusOne(n)
		return splitIPNet(iprange, n)
	}

	var closestMinorPowerOfTwo int
	// find the closest power of two less than or equal to n
	for i := n; i > 0; i-- {
		if isPowerOfTwo(i) {
			closestMinorPowerOfTwo = i
			break
		}
	}

	subnets, err = splitIPNet(iprange, closestMinorPowerOfTwo)
	if err != nil {
		return nil, err
	}
	// splitIPNet returned closestMinorPowerOfTwo equal subnets. The extra
	// subnets come from the last one, halved repeatedly (/27 -> /28 /29 /29),
	// which is the layout this function has always produced. A subnet that is
	// too small to give as many pieces passes the remainder to the one before
	// it, so no subnet is ever divided below a single address.
	pieces := make([]int, len(subnets))
	for i := range pieces {
		pieces[i] = 1
	}
	extra := n - len(subnets)
	for i := len(subnets) - 1; i >= 0 && extra > 0; i-- {
		pieces[i] = min(extra+1, ipNetCapacity(subnets[i]))
		extra -= pieces[i] - 1
	}
	if extra > 0 {
		return nil, fmt.Errorf("cannot split %s into %d subnets: the address space cannot be divided any further", iprange, n)
	}

	result := make([]*net.IPNet, 0, n)
	for i, subnet := range subnets {
		result, err = appendSplitLast(result, subnet, pieces[i])
		if err != nil {
			return nil, fmt.Errorf("cannot divide subnet %s further to reach %d splits: %w", subnet, n, err)
		}
	}
	return result, nil
}

// ipNetCapacity returns how many single addresses ipnet holds, capped to what
// an int can count.
func ipNetCapacity(ipnet *net.IPNet) int {
	ones, bits := ipnet.Mask.Size()
	if hostBits := bits - ones; hostBits < 62 {
		return 1 << hostBits
	}
	return math.MaxInt
}

// appendSplitLast appends ipnet divided into k subnets: the first half stays
// whole and the second half is divided further, so the last subnet is the one
// that keeps getting halved. A second half too small for its share leaves the
// remainder to the first half.
func appendSplitLast(out []*net.IPNet, ipnet *net.IPNet, k int) ([]*net.IPNet, error) {
	if k <= 1 {
		return append(out, ipnet), nil
	}
	halves, err := divideIPNet(ipnet)
	if err != nil {
		return nil, err
	}
	second := min(k-1, ipNetCapacity(halves[1]))
	if out, err = appendSplitLast(out, halves[0], k-second); err != nil {
		return nil, err
	}
	return appendSplitLast(out, halves[1], second)
}

// divideIPNet divides an IPNet into two IPNet structures.
func divideIPNet(ipnet *net.IPNet) ([]*net.IPNet, error) {
	subnets := make([]*net.IPNet, 0, 2) //nolint

	maskBits, bits := ipnet.Mask.Size()
	if maskBits >= bits {
		return nil, fmt.Errorf("%s holds a single address and cannot be divided", ipnet)
	}
	wantedMaskBits := maskBits + 1

	currentSubnet, err := currentSubnet(ipnet, wantedMaskBits)
	if err != nil {
		return nil, err
	}
	subnets = append(subnets, currentSubnet)
	nextSubnet, err := nextSubnet(currentSubnet, wantedMaskBits)
	if err != nil {
		return nil, err
	}
	subnets = append(subnets, nextSubnet)

	return subnets, nil
}

// splitIPNet into approximate N counts
func splitIPNet(ipnet *net.IPNet, n int) ([]*net.IPNet, error) {
	var err error
	subnets := make([]*net.IPNet, 0, n)

	maskBits, _ := ipnet.Mask.Size()
	closestPow2 := int(closestPowerOfTwo(uint32(n)))
	pow2 := int(math.Log2(float64(closestPow2)))

	wantedMaskBits := maskBits + pow2

	currentSubnet, err := currentSubnet(ipnet, wantedMaskBits)
	if err != nil {
		return nil, err
	}
	subnets = append(subnets, currentSubnet)
	nxtSubnet := currentSubnet
	for i := 0; i < closestPow2-1; i++ {
		nxtSubnet, err = nextSubnet(nxtSubnet, wantedMaskBits)
		if err != nil {
			return nil, err
		}
		subnets = append(subnets, nxtSubnet)
	}

	if len(subnets) < n {
		lastSubnet := subnets[len(subnets)-1]
		subnets = subnets[:len(subnets)-1]
		ipnets, err := divideIPNet(lastSubnet)
		if err != nil {
			return nil, err
		}
		subnets = append(subnets, ipnets...)
	}
	return subnets, nil
}

// func split(iprange string, n int) ([]*net.IPNet, error) {
// 	_, ipnet, _ := net.ParseCIDR(iprange)
// 	return splitIPNet(ipnet, n)
// }

func nextPowerOfTwo(v uint32) uint32 {
	v--
	v |= v >> 1
	v |= v >> 2
	v |= v >> 4
	v |= v >> 8
	v |= v >> 16
	v++
	return v
}

func closestPowerOfTwo(v uint32) uint32 {
	next := nextPowerOfTwo(v)
	if prev := next / 2; (v - prev) < (next - v) {
		next = prev
	}
	return next
}

func currentSubnet(network *net.IPNet, prefixLen int) (*net.IPNet, error) {
	currentFirst, _, err := AddressRange(network)
	if err != nil {
		return nil, err
	}
	mask := net.CIDRMask(prefixLen, 8*len(currentFirst)) //nolint
	return &net.IPNet{IP: currentFirst.Mask(mask), Mask: mask}, nil
}

// nextSubnet returns the next subnet for an ipnet
func nextSubnet(network *net.IPNet, prefixLen int) (*net.IPNet, error) {
	_, currentLast, err := AddressRange(network)
	if err != nil {
		return nil, err
	}
	mask := net.CIDRMask(prefixLen, 8*len(currentLast)) //nolint
	currentSubnet := &net.IPNet{IP: currentLast.Mask(mask), Mask: mask}
	_, last, err := AddressRange(currentSubnet)
	if err != nil {
		return nil, err
	}
	last = inc(last)
	next := &net.IPNet{IP: last.Mask(mask), Mask: mask}
	if last.Equal(net.IPv4zero) || last.Equal(net.IPv6zero) {
		return next, nil
	}
	return next, nil
}

// isPowerOfTwoPlusOne returns if a number is a power of 2 plus 1
//
// NOTE(dwisiswant0): This function is no longer used. The logic in
// SplitIPNetIntoN was refactored to correctly handle non-power-of-two splits by
// first splitting into the largest power-of-two less than or equal to n, and
// then iteratively dividing the last subnet. This removed the need for this
// specific check.
//
// nolint:all
// func isPowerOfTwoPlusOne(x int) bool {
// 	return isPowerOfTwo(x - 1)
// }

// isPowerOfTwo returns if a number is a power of 2
func isPowerOfTwo(x int) bool {
	return x != 0 && (x&(x-1)) == 0
}

// reverseIPNet reverses an ipnet slice
//
// nolint:all
// func reverseIPNet(ipnets []*net.IPNet) {
// 	for i, j := 0, len(ipnets)-1; i < j; i, j = i+1, j-1 {
// 		ipnets[i], ipnets[j] = ipnets[j], ipnets[i]
// 	}
// }

// IPAddresses returns all the IP addresses in a CIDR
func IPAddresses(cidr string) ([]string, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return []string{}, err
	}
	return IPAddressesIPnet(ipnet), nil
}

func IPAddressesAsStream(cidr string) (chan string, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	return IpAddresses(ipnet), nil
}

// IPAddressesIPnet returns all IP addresses in an IPNet.
func IPAddressesIPnet(ipnet *net.IPNet) (ips []string) {
	for ip := range IpAddresses(ipnet) {
		ips = append(ips, ip)
	}
	return ips
}

// IpAddresses as stream
func IpAddresses(ipnet *net.IPNet) (ips chan string) {
	ips = make(chan string)
	go func() {
		defer close(ips)

		netWithRange := ipNetToRange(*ipnet)
		for ip := *netWithRange.First; !ip.Equal(*netWithRange.Last); ip = GetNextIP(ip) {
			ips <- ip.String()
		}

		// Add the last IP
		ips <- netWithRange.Last.String()
	}()
	return ips
}

// IPToInteger converts an IP address to its integer representation.
// It supports both IPv4 as well as IPv6 addresses.
func IPToInteger(ip net.IP) (*big.Int, int, error) {
	val := new(big.Int)

	// check if the ip is v4 => convert to 4 bytes representation
	if ipv4 := ip.To4(); ipv4 != nil {
		val.SetBytes(ipv4)
		return val, 32, nil
	}

	// check if the ip is v6 => convert to 16 bytes representation
	if ipv6 := ip.To16(); ipv6 != nil {
		val.SetBytes(ipv6)
		return val, 128, nil
	}

	return nil, 0, fmt.Errorf("unsupported IP address format")
}

// IntegerToIP converts an Integer IP address to net.IP format.
func IntegerToIP(ipInt *big.Int, bits int) net.IP {
	ipBytes := ipInt.Bytes()
	ret := make([]byte, bits/8) //nolint
	// copy the low-order bytes; ipInt >= 2^bits wraps (mod 2^bits) instead of panicking
	n := len(ipBytes)
	if n > len(ret) {
		n = len(ret)
	}
	for i := 1; i <= n; i++ {
		ret[len(ret)-i] = ipBytes[len(ipBytes)-i]
	}
	return net.IP(ret)
}
