package main

import (
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// runProcessSkipFlags returns everything process prints for opts.
func runProcessSkipFlags(t *testing.T, opts Options) []string {
	t.Helper()

	old := options

	t.Cleanup(func() { options = old })

	options = &opts

	chancidr := make(chan string)
	outputchan := make(chan string)
	var wg sync.WaitGroup

	wg.Add(1)
	go process(&wg, chancidr, outputchan)

	var got []string
	wg.Add(1)
	go func() {
		defer wg.Done()
		for output := range outputchan {
			got = append(got, output)
		}
	}()

	for _, item := range opts.FileCidr {
		chancidr <- item
	}
	close(chancidr)
	wg.Wait()

	return got
}

// -skip-base and -skip-broadcast drop the base and the broadcast address of the
// network an address was expanded from. Neither is recognised by the shape of
// the address: 10.0.0.64 is the base of 10.0.0.64/30 and 10.0.0.67 its
// broadcast, while 10.0.1.0 is a host inside 10.0.0.0/22.
//
//nolint:paralleltest // process reads the package-level options.
func TestProcessSkipsNetworkEdgeAddresses(t *testing.T) {
	tests := []struct {
		name          string
		cidrs         []string
		skipBase      bool
		skipBroadcast bool
		want          []string
	}{
		{
			name:          "IPv4 edges away from the last octet",
			cidrs:         []string{"10.0.0.64/30"},
			skipBase:      true,
			skipBroadcast: true,
			want:          []string{"10.0.0.65", "10.0.0.66"},
		},
		{
			name:     "IPv4 base only",
			cidrs:    []string{"10.0.0.64/30"},
			skipBase: true,
			want:     []string{"10.0.0.65", "10.0.0.66", "10.0.0.67"},
		},
		{
			name:          "IPv4 broadcast only",
			cidrs:         []string{"10.0.0.64/30"},
			skipBroadcast: true,
			want:          []string{"10.0.0.64", "10.0.0.65", "10.0.0.66"},
		},
		{
			name:          "IPv6 edges",
			cidrs:         []string{"2001:db8::/126"},
			skipBase:      true,
			skipBroadcast: true,
			want:          []string{"2001:db8::1", "2001:db8::2"},
		},
		{
			name:          "each network keeps its own edges",
			cidrs:         []string{"10.0.0.0/30", "10.0.0.4/30"},
			skipBase:      true,
			skipBroadcast: true,
			want:          []string{"10.0.0.1", "10.0.0.2", "10.0.0.5", "10.0.0.6"},
		},
		{
			name:          "single address network has no edges",
			cidrs:         []string{"10.1.2.3/32"},
			skipBase:      true,
			skipBroadcast: true,
			want:          []string{"10.1.2.3"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := runProcessSkipFlags(t, Options{
				FileCidr:        tt.cidrs,
				SkipBaseIP:      tt.skipBase,
				SkipBroadcastIP: tt.skipBroadcast,
			})
			require.Equal(t, tt.want, got)
		})
	}
}

// A host whose last octet is 0 or 255 inside a larger network is not an edge of
// that network, so only the endpoints of 10.0.0.0/22 go away.
//
//nolint:paralleltest // process reads the package-level options.
func TestProcessKeepsHostsEndingInZeroOr255(t *testing.T) {
	got := runProcessSkipFlags(t, Options{
		FileCidr:   []string{"10.0.0.0/22"},
		SkipBaseIP: true,
	})

	require.Len(t, got, 1023)
	require.NotContains(t, got, "10.0.0.0")
	for _, host := range []string{"10.0.1.0", "10.0.2.0", "10.0.3.0"} {
		require.Contains(t, got, host)
	}
}

// The sorted and the shuffled output drop the same addresses as the expansion.
//
//nolint:paralleltest // process reads the package-level options.
func TestProcessSkipsNetworkEdgeAddressesWhenSortedOrShuffled(t *testing.T) {
	cidrs := []string{"10.0.0.0/30", "10.0.0.4/30"}
	want := []string{"10.0.0.1", "10.0.0.2", "10.0.0.5", "10.0.0.6"}

	sorted := runProcessSkipFlags(t, Options{
		FileCidr:        cidrs,
		SortAscending:   true,
		SkipBaseIP:      true,
		SkipBroadcastIP: true,
	})
	require.Equal(t, want, sorted)

	shuffled := runProcessSkipFlags(t, Options{
		FileCidr:        cidrs,
		Shuffle:         true,
		SkipBaseIP:      true,
		SkipBroadcastIP: true,
	})
	require.ElementsMatch(t, want, shuffled)
}

// -count drops the same addresses the expansion prints, for every combination
// of the two flags.
//
//nolint:paralleltest // process reads the package-level options.
func TestSkipFlagsAgreeWithCount(t *testing.T) {
	for _, cidr := range []string{"10.0.0.0/24", "10.0.0.64/26", "10.0.0.0/22", "2001:db8::/126"} {
		networks, err := cidrsToNetworks([]string{cidr})
		require.NoError(t, err)

		for _, skipBase := range []bool{false, true} {
			for _, skipBroadcast := range []bool{false, true} {
				printed := runProcessSkipFlags(t, Options{
					FileCidr:        []string{cidr},
					SkipBaseIP:      skipBase,
					SkipBroadcastIP: skipBroadcast,
				})
				counted := countUniqueIPs(!skipBase, !skipBroadcast, networks)

				require.Equal(t, counted.String(), strconv.Itoa(len(printed)),
					"%s skip-base=%t skip-broadcast=%t", cidr, skipBase, skipBroadcast)
			}
		}
	}
}
