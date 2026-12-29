package asn

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	asnmap "github.com/projectdiscovery/asnmap/libs"
	"github.com/projectdiscovery/mapcidr"
)

var DefaultClient *asnmap.Client

func init() {
	var err error
	DefaultClient, err = asnmap.NewClient()
	// DefaultClient must exist
	if err != nil {
		panic(err)
	}
}

// GetCIDRsForASNNum returns the slice of cidrs for given ASN number
// accept the ASN number like 'AS15133' and returns the CIDRs for that ASN
func GetCIDRsForASNNum(value string) ([]*net.IPNet, error) {
	if !IsASN(value) {
		return nil, fmt.Errorf("invalid asn number %s", value)
	}
	data, err := DefaultClient.GetData(value[2:])
	if err != nil {
		return nil, err
	}
	return cidrsFromData(value, data)
}

// cidrsFromData turns an ASN answer into CIDRs. This path has always listed the
// IPv4 ranges only, and an answer with no IPv4 range used to become an empty
// list and no error: the caller then printed nothing at all, which looks like an
// ASN that announces nothing rather than one that announces IPv6 only.
func cidrsFromData(value string, data []*asnmap.Response) ([]*net.IPNet, error) {
	cidrs, err := asnmap.GetCIDR(data)
	if err != nil {
		return nil, err
	}

	var filteredCIDRs []*net.IPNet
	for _, cidr := range cidrs {
		if mapcidr.IsIPv4(cidr.IP) {
			filteredCIDRs = append(filteredCIDRs, cidr)
		}
	}
	if len(filteredCIDRs) == 0 && len(cidrs) > 0 {
		return nil, fmt.Errorf("%s answers with %d IPv6 range(s) and no IPv4 range", value, len(cidrs))
	}
	return filteredCIDRs, nil
}

// GetIPAddressesAsStream returns the chan of IP address for given ASN number
// returning the string chan for optimizing the memory
func GetIPAddressesAsStream(value string) (chan string, error) {
	cidrs, err := GetCIDRsForASNNum(value)
	if err != nil {
		return nil, err
	}
	ret := make(chan string)
	go func() {
		defer close(ret)
		for _, cidr := range cidrs {
			ips, err := mapcidr.IPAddressesAsStream(cidr.String())
			if err != nil {
				continue
			}
			for ip := range ips {
				ret <- ip
			}
		}
	}()
	return ret, nil
}

// IsASN checks if the given input is ASN or not,
// its possible to have an domain name starting with AS/as prefix.
func IsASN(value string) bool {
	if len(value) > 2 && strings.HasPrefix(strings.ToUpper(value), "AS") {
		for _, r := range value[2:] {
			if r < '0' || r > '9' {
				return false
			}
		}
		// The digit scan accepts values beyond the 32-bit ASN space; a
		// checked parse rejects them on overflow.
		_, err := strconv.ParseUint(value[2:], 10, 32)
		return err == nil
	}
	return false
}
