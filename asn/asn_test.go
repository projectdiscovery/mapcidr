package asn

import (
	"os"
	"testing"

	asnmap "github.com/projectdiscovery/asnmap/libs"
	sliceutil "github.com/projectdiscovery/utils/slice"
	stringsutil "github.com/projectdiscovery/utils/strings"
	"github.com/stretchr/testify/require"
)

func Test_asnClient_GetCIDRsForASNNum(t *testing.T) {
	tests := []struct {
		name                string
		asnNumber           string
		potentiallyExpected [][]string
	}{
		{
			name:                "ASN Number 1",
			asnNumber:           "AS14421",
			potentiallyExpected: [][]string{{"216.101.17.0/24"}},
		},
		{
			name:                "ASN Number 2",
			asnNumber:           "AS7712",
			potentiallyExpected: [][]string{{"118.67.200.0/22"}},
		},
		{
			name:                "Wrong ASN number",
			asnNumber:           "AS",
			potentiallyExpected: [][]string{{}},
		},
	}

	for _, tt := range tests {
		var result []string
		got, err := GetCIDRsForASNNum(tt.asnNumber)
		// ignore
		if err != nil {
			if isUnauthorizedError(err) {
				t.Skipf("skipping test %s because it's unauthorized", tt.name)
			}
			require.ErrorContains(t, err, "invalid asn number")
		}
		for _, cidr := range got {
			result = append(result, cidr.String())
		}
		var found bool
		for _, expected := range tt.potentiallyExpected {
			found = found || sliceutil.ElementsMatch(expected, result)
		}
		if !found {
			t.Errorf("could not get correct cidrs: %v %v", tt.potentiallyExpected, result)
		}
	}
}

func TestASNClient_GetIPAddressesAsStream(t *testing.T) {
	tests := []struct {
		name               string
		asnNumber          string
		expectedOutputFile string
	}{
		{
			name:               "ASN Number 1",
			asnNumber:          "AS14421",
			expectedOutputFile: "tests/AS14421.txt",
		},
		{
			name:               "ASN Number 2",
			asnNumber:          "AS134029",
			expectedOutputFile: "tests/AS134029.txt",
		},
	}
	for _, tt := range tests {
		var result []string
		got, err := GetIPAddressesAsStream(tt.asnNumber)
		if err != nil {
			if isUnauthorizedError(err) {
				t.Skipf("skipping test %s because it's unauthorized", tt.name)
			}
			require.ErrorContains(t, err, "invalid asn number")
		}
		for ip := range got {
			result = append(result, ip)
		}
		// read the expectedOutputFile
		fileContent, err := os.ReadFile(tt.expectedOutputFile)
		require.Nil(t, err, "could not read the expectedOutputFile file")
		items := stringsutil.SplitAny(string(fileContent), "\n", "\r")

		require.ElementsMatch(t, items, result, "could not get correct cidrs")
	}
}

func isUnauthorizedError(err error) bool {
	if err == nil {
		return false
	}
	return stringsutil.ContainsAnyI(err.Error(), "unauthorized", "401", "get free api key to configure")
}

func TestGetCIDRsForASNNum_InvalidInputsRejected(t *testing.T) {
	for _, input := range []string{"", "AS", "15133", "XX15133", "AS12a3", "AS4294967296"} {
		t.Run(input, func(t *testing.T) {
			_, err := GetCIDRsForASNNum(input)
			require.ErrorContains(t, err, "invalid asn number")
		})
	}
}

// An ASN answer with no IPv4 range used to become an empty list and no error,
// so the caller printed nothing and exited 0: an ASN announcing only IPv6 looked
// like an ASN announcing nothing.
func TestCIDRsFromDataIPv6Only(t *testing.T) {
	ipv6Only := []*asnmap.Response{{FirstIp: "2001:db8::", LastIp: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", ASN: 64500}}

	got, err := cidrsFromData("AS64500", ipv6Only)
	require.Error(t, err)
	require.Nil(t, got)
	require.ErrorContains(t, err, "AS64500")
	require.ErrorContains(t, err, "IPv6 range(s) and no IPv4 range")
}

// An answer with both families keeps its IPv4 ranges, as this path always did.
func TestCIDRsFromDataMixedFamilies(t *testing.T) {
	mixed := []*asnmap.Response{
		{FirstIp: "192.0.2.0", LastIp: "192.0.2.255", ASN: 64501},
		{FirstIp: "2001:db8::", LastIp: "2001:db8::ffff", ASN: 64501},
	}

	got, err := cidrsFromData("AS64501", mixed)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "192.0.2.0/24", got[0].String())
}
