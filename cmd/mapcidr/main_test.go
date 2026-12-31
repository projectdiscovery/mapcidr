package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/ipranger"

	"github.com/stretchr/testify/require"
)

func TestOutputItemsWritesToFile(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "out-*")
	require.NoError(t, err)
	t.Cleanup(func() {
		if cerr := f.Close(); cerr != nil {
			t.Errorf("failed to close output file: %v", cerr)
		}
	})

	require.NoError(t, outputItems(f, "1.1.1.1", "1.1.1.2"))

	data, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	require.Equal(t, "1.1.1.1\n1.1.1.2\n", string(data))
}

func TestOutputItemsWritesToStdoutAndFile(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "out-*")
	require.NoError(t, err)
	t.Cleanup(func() {
		if cerr := f.Close(); cerr != nil {
			t.Errorf("failed to close output file: %v", cerr)
		}
	})

	r, w, err := os.Pipe()
	require.NoError(t, err)
	orig := os.Stdout
	os.Stdout = w
	t.Cleanup(func() { os.Stdout = orig })

	require.NoError(t, outputItems(f, "1.1.1.1"))
	require.NoError(t, w.Close())

	stdout, err := io.ReadAll(r)
	require.NoError(t, err)
	require.Contains(t, string(stdout), "1.1.1.1")

	data, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	require.Equal(t, "1.1.1.1\n", string(data))
}

func TestOutputItemsPropagatesWriteError(t *testing.T) {
	// opening a directory yields a file whose writes always fail, which lets us
	// exercise the error path without a full/failing filesystem
	f, err := os.Open(t.TempDir())
	if err != nil {
		t.Skipf("cannot open directory as file: %v", err)
	}
	t.Cleanup(func() {
		if cerr := f.Close(); cerr != nil {
			t.Errorf("failed to close directory handle: %v", cerr)
		}
	})

	err = outputItems(f, "1.1.1.1")
	require.Error(t, err)
}

func TestOutputDrainsChannelAfterWriteError(t *testing.T) {
	// opening a directory yields a file whose writes always fail, so the first
	// item fails to write while the channel must still be drained afterwards
	f, err := os.Open(t.TempDir())
	if err != nil {
		t.Skipf("cannot open directory as file: %v", err)
	}
	t.Cleanup(func() {
		if cerr := f.Close(); cerr != nil {
			t.Errorf("failed to close directory handle: %v", cerr)
		}
	})

	options = &Options{}

	outputchan := make(chan string)
	done := make(chan error, 1)
	go func() { done <- writeOutput(f, outputchan) }()

	// sending many items after the first write failure must never block:
	// writeOutput keeps draining outputchan until it is closed
	for i := 0; i < 100; i++ {
		select {
		case outputchan <- fmt.Sprintf("10.0.0.%d", i):
		case <-time.After(5 * time.Second):
			t.Fatal("output blocked while sending after a write failure - channel not drained")
		}
	}
	close(outputchan)

	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("output did not return after channel was closed")
	}
}

// -if formats IPs only. Every other kind of output must not turn into "<nil>".
//
//nolint:paralleltest // writeOutput reads the package-level options.
func TestWriteOutputIPFormats(t *testing.T) {
	allFormats := []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10"}
	tests := []struct {
		name    string
		item    string
		formats []string
		want    string
	}{
		{"IPv4", "10.0.0.1", []string{"1", "5"}, "10.0.0.1\n167772161\n"},
		{"IPv6", "2001:db8::1", []string{"1"}, "2001:db8::1\n"},
		{"IPv4Port", "10.0.0.1:80", []string{"1", "5", "9"}, "10.0.0.1:80\n167772161:80\n%31%30%2E%30%2E%30%2E%31:80\n"},
		{"IPv6Port", "[2001:db8::1]:80", []string{"1"}, "[2001:db8::1]:80\n"},
		{"IPv4PortToIPv6", "10.0.0.1:80", []string{"8"}, "[::ffff:0a00:0001]:80\n"},
		{"IPv6PortURLEncoded", "[::1]:80", []string{"9"}, "[%3A%3A%31]:80\n"},
		{"IPv6PortDecimal", "[::1]:80", []string{"5"}, "[1]:80\n"},
		{"IPv6PortSeveralFormats", "[2001:db8::1]:80", []string{"2", "8"}, "[2001:db8::1]:80\n[2001:db8::1]:80\n"},
		{"IPv4CIDR", "10.0.0.0/30", []string{"1", "5"}, "10.0.0.0/30\n"},
		{"IPv6CIDR", "2001:db8::/126", []string{"5"}, "2001:db8::/126\n"},
		{"IPv4OnlyFormatOnCIDR", "10.0.0.0/30", []string{"3"}, "10.0.0.0/30\n"},
		{"Range", "10.0.0.0-10.0.0.3", []string{"1"}, "10.0.0.0-10.0.0.3\n"},
		{"Count", "4", []string{"1"}, "4\n"},
		{"URLEncodedCIDR", "1.0.0.0/8", []string{"9"}, "%31%2E%30%2E%30%2E%30%2F%38\n"},
		{"AllFormatsOnCIDR", "1.0.0.0/8", allFormats, "1.0.0.0/8\n%31%2E%30%2E%30%2E%30%2F%38\n"},
	}
	old := options
	t.Cleanup(func() { options = old })
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options = &Options{IPFormats: tt.formats, ZeroPadNumberOfZeroes: 3}
			f, err := os.Create(filepath.Join(t.TempDir(), "out.txt"))
			require.NoError(t, err)

			outputchan := make(chan string, 1)
			outputchan <- tt.item
			close(outputchan)
			require.NoError(t, writeOutput(f, outputchan))
			require.NoError(t, f.Close())

			data, err := os.ReadFile(f.Name())
			require.NoError(t, err)
			require.Equal(t, tt.want, string(data))
		})
	}
}

func TestProcess(t *testing.T) {
	tests := []struct {
		name           string
		chancidr       chan string
		outputchan     chan string
		options        Options
		expectedOutput []string
	}{
		{
			name:       "CIDRExpansionIPv4",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"10.40.0.0/30"},
			},
			expectedOutput: []string{"10.40.0.0", "10.40.0.1", "10.40.0.2", "10.40.0.3"},
		},
		{
			name:       "CIDRExpansionIPv6",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"2c0f:fec9::/126"},
			},
			expectedOutput: []string{"2c0f:fec9::", "2c0f:fec9::1", "2c0f:fec9::2", "2c0f:fec9::3"},
		},
		{
			name:       "CIDRAggregationIPv4ToIPv6",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:  []string{"10.40.0.0/30"},
				Aggregate: true,
				ToIP6:     true,
			},
			expectedOutput: []string{"00:00:00:00:00:ffff:0a28:0000/126"},
		},
		{
			name:       "CIDRAggregationIPv6ToIPv4DropsUnmappable",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:  []string{"2001:db8::/126"},
				Aggregate: true,
				ToIP4:     true,
			},
		},
		{
			name:       "CIDRAggregationApproxIPv4ToIPv6",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:        []string{"10.40.0.0/31", "10.40.0.2/31"},
				AggregateApprox: true,
				ToIP6:           true,
			},
			expectedOutput: []string{"00:00:00:00:00:ffff:0a28:0000/126"},
		},
		{
			name:       "CIDRAggregationIPv4",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{

				FileCidr:  []string{"10.40.0.0/30", "10.40.0.4/30", "10.40.0.8/30", "10.40.0.12/30"},
				Aggregate: true,
			},
			expectedOutput: []string{"10.40.0.0/28"},
		},
		{
			name:       "CIDRSliceByCountIPv4",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{

				FileCidr: []string{"10.40.0.0/24"},
				Slices:   2,
			},
			expectedOutput: []string{"10.40.0.0/25", "10.40.0.128/25"},
		},
		{
			name:       "CIDRSliceByHostIPv4",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{

				FileCidr:  []string{"10.40.0.0/24"},
				HostCount: 128,
			},
			expectedOutput: []string{"10.40.0.0/25", "10.40.0.128/25"},
		},
		{
			// -mi is checked per address when the output is streamed, and a
			// slice has no address to check: the part of the network the match
			// list covers is split, as -fi already did.
			name:       "CIDRSliceByCountKeepsOnlyTheMatchedPart",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"10.40.0.0/24"},
				Slices:   4,
				MatchIP:  []string{"10.40.0.128/25"},
			},
			expectedOutput: []string{"10.40.0.128/27", "10.40.0.160/27", "10.40.0.192/27", "10.40.0.224/27"},
		},
		{
			name:       "CIDRSliceByHostKeepsOnlyTheMatchedPart",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:  []string{"10.40.0.0/24"},
				HostCount: 64,
				MatchIP:   []string{"10.40.0.128/25"},
			},
			expectedOutput: []string{"10.40.0.128/26", "10.40.0.192/26"},
		},
		{
			name:       "CIDRRangeKeepsOnlyTheMatchedPart",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"10.40.0.0/24"},
				Range:    true,
				MatchIP:  []string{"10.40.0.128/25"},
			},
			expectedOutput: []string{"10.40.0.128-10.40.0.255"},
		},
		{
			// An IPv4 match can lie inside a wider IPv6 input, and the two have
			// different mask widths: the mapped form is what makes them comparable.
			name:       "CIDRSliceByCountKeepsAMappedMatchInsideAWiderIPv6Network",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"::fffe:0:0/95"},
				Slices:   2,
				MatchIP:  []string{"::ffff:10.0.0.0/120"},
			},
			expectedOutput: []string{"10.0.0.0/25", "10.0.0.128/25"},
		},
		{
			name:       "CIDRSliceByHostKeepsAMappedMatchInsideAWiderIPv6Network",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:  []string{"::fffe:0:0/95"},
				HostCount: 128,
				MatchIP:   []string{"::ffff:10.0.0.0/120"},
			},
			expectedOutput: []string{"10.0.0.0/25", "10.0.0.128/25"},
		},
		{
			name:       "CIDRRangeKeepsAMappedMatchInsideAWiderIPv6Network",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"::fffe:0:0/95"},
				Range:    true,
				MatchIP:  []string{"::ffff:10.0.0.0/120"},
			},
			expectedOutput: []string{"10.0.0.0-10.0.0.255"},
		},
		{
			// a match inside a wider match is printed once, not once per match
			// entry that covers it
			name:       "CIDRSliceByCountDropsAMatchCoveredByAnotherMatch",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"::fffe:0:0/95"},
				Slices:   2,
				MatchIP:  []string{"::fffe:0:0/95", "::ffff:10.0.0.0/120"},
			},
			expectedOutput: []string{"::fffe:0:0/96", "0.0.0.0/0"},
		},
		{
			// the wider match covers the input, so the input is what it covers
			name:       "CIDRSliceByCountKeepsAnInputACoveringMatchHolds",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"::ffff:10.0.0.0/120"},
				Slices:   2,
				MatchIP:  []string{"::fffe:0:0/95"},
			},
			expectedOutput: []string{"10.0.0.0/25", "10.0.0.128/25"},
		},
		{
			name:       "CIDRRangeKeepsAnInputACoveringMatchHolds",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"::ffff:10.0.0.0/120"},
				Range:    true,
				MatchIP:  []string{"::fffe:0:0/95"},
			},
			expectedOutput: []string{"10.0.0.0-10.0.0.255"},
		},
		{
			// the collected modes count and coalesce IPv4 and IPv6 apart, so the
			// covered piece is dropped before they see it
			name:       "CIDRCountCountsACoveredMatchOnce",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"::fffe:0:0/95"},
				Count:    true,
				MatchIP:  []string{"::fffe:0:0/95", "::ffff:10.0.0.0/120"},
			},
			expectedOutput: []string{"8589934592"},
		},
		{
			name:       "CIDRAggregateKeepsACoveredMatchOnce",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:  []string{"::fffe:0:0/95"},
				Aggregate: true,
				MatchIP:   []string{"::fffe:0:0/95", "::ffff:10.0.0.0/120"},
			},
			expectedOutput: []string{"::fffe:0:0/95"},
		},
		{
			// the input is a range rather than a CIDR, and -mi still narrows it
			name:       "IPRangeWithMatchKeepsTheCoveredPart",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"10.0.0.0-10.0.0.255"},
				Range:    true,
				MatchIP:  []string{"10.0.0.128/25"},
			},
			expectedOutput: []string{"10.0.0.128-10.0.0.255"},
		},
		{
			// and the input can be a multi-octet pattern
			name:       "IPPatternWithMatchKeepsTheCoveredPart",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"10.0.0.1-3"},
				Range:    true,
				MatchIP:  []string{"10.0.0.2/32"},
			},
			expectedOutput: []string{"10.0.0.2-10.0.0.2"},
		},
		{
			// two match entries cover the same part of one input, which is kept once
			name:       "CIDRSliceByCountKeepsOneResultPerCoveringMatch",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"10.0.0.0/24"},
				Slices:   2,
				MatchIP:  []string{"10.0.0.128/25", "10.0.0.128/26"},
			},
			expectedOutput: []string{"10.0.0.128/26", "10.0.0.192/26"},
		},
		{
			name:       "CIDRSliceByCountWithoutMatchIsUnchanged",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"10.40.0.0/24"},
				Slices:   2,
			},
			expectedOutput: []string{"10.40.0.0/25", "10.40.0.128/25"},
		},
		{
			name:       "IPRangeExpansionIPv4",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{

				FileCidr: []string{"10.40.0.0-10.40.0.5"},
			},
			expectedOutput: []string{"10.40.0.0", "10.40.0.1", "10.40.0.2", "10.40.0.3", "10.40.0.4", "10.40.0.5"},
		},
		{
			name:       "IPRangeExpansionIPv6",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{

				FileCidr: []string{"2c0f:fec9::-2c0f:fec9::3"},
			},
			expectedOutput: []string{"2c0f:fec9::", "2c0f:fec9::1", "2c0f:fec9::2", "2c0f:fec9::3"},
		},
		{
			name:       "IPRangeAggregationIPv4",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{

				FileCidr:  []string{"10.40.0.1-10.40.0.255"},
				Aggregate: true,
			},
			expectedOutput: []string{"10.40.0.64/26", "10.40.0.32/27", "10.40.0.16/28", "10.40.0.8/29", "10.40.0.4/30", "10.40.0.2/31", "10.40.0.1/32", "10.40.0.128/25"},
		},
		{
			name:       "IPRangeAggregationIPv6",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{

				FileCidr:  []string{"2c0f:fec9::-2c0f:fed7:ffff:ffff:ffff:ffff:ffff:ffff"},
				Aggregate: true,
			},
			expectedOutput: []string{"2c0f:fecc::/30", "2c0f:feca::/31", "2c0f:fec9::/32", "2c0f:fed0::/29"},
		},
		{
			name:       "IPRangeliceByCountIPv4",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{

				FileCidr: []string{"10.40.0.0-10.40.0.255"},
				Slices:   2,
			},
			expectedOutput: []string{"10.40.0.0/25", "10.40.0.128/25"},
		},
		{
			name:       "IPRangeSliceByHostIPv4",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{

				FileCidr:  []string{"10.40.0.0-10.40.0.255"},
				HostCount: 128,
			},
			expectedOutput: []string{"10.40.0.0/25", "10.40.0.128/25"},
		}, {
			name:       "CombinationOneIPRangeAggregate",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:  []string{"166.8.0.0/16", "166.11.0.0/16", "166.9.0.0-166.10.255.255"},
				Aggregate: true,
			},
			expectedOutput: []string{"166.8.0.0/14"},
		}, {
			name:       "CombinationMultipleIPRangeAggregate",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:  []string{"173.0.0.0/18", "173.0.64.0-173.0.127.255", "173.0.128.0/18", "173.0.192.0-173.0.255.255"},
				Aggregate: true,
			},
			expectedOutput: []string{"173.0.0.0/16"},
		},
		{
			name:       "CombinationOneIPRangeCount",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"166.8.0.0/16", "166.11.0.0/16", "166.9.0.0-166.10.255.255"},
				Count:    true,
			},
			expectedOutput: []string{"262144"},
		}, {
			name:       "MultipleIPRangeAggregate",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:  []string{"166.8.0.0-166.8.0.5", "166.8.0.5-166.8.0.255"},
				Aggregate: true,
			},
			expectedOutput: []string{"166.8.0.0/24"},
		}, {
			name:       "IPsSortAscending",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:      []string{"1.1.1.1", "8.8.8.8", "255.255.255.255", "2.2.2.2", "2.4.4.4", "2.4.3.2", "9.9.9.9"},
				SortAscending: true,
			},
			expectedOutput: []string{"1.1.1.1", "2.2.2.2", "2.4.3.2", "2.4.4.4", "8.8.8.8", "9.9.9.9", "255.255.255.255"},
		}, {
			name:       "IPsSortDescending",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:       []string{"1.1.1.1", "255.255.255.255", "2.4.3.2", "2.2.2.2", "8.8.8.8", "2.4.4.4", "9.9.9.9"},
				SortDescending: true,
			},
			expectedOutput: []string{"255.255.255.255", "9.9.9.9", "8.8.8.8", "2.4.4.4", "2.4.3.2", "2.2.2.2", "1.1.1.1"},
		}, {
			name:       "CIDRsIPSortAscending",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:      []string{"10.40.0.0/30"},
				SortAscending: true,
			},
			expectedOutput: []string{"10.40.0.0", "10.40.0.1", "10.40.0.2", "10.40.0.3"},
		}, {
			name:       "CIDRsIPSortDescending",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:       []string{"10.40.1.0/30"},
				SortDescending: true,
			},
			expectedOutput: []string{"10.40.1.3", "10.40.1.2", "10.40.1.1", "10.40.1.0"},
		}, {
			name:       "IPRangeIPSortAscending",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:      []string{"192.168.0.0-192.168.0.3"},
				SortAscending: true,
			},
			expectedOutput: []string{"192.168.0.0", "192.168.0.1", "192.168.0.2", "192.168.0.3"},
		}, {
			name:       "IPRangeIIPSortDescending",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:       []string{"192.168.1.0-192.168.1.3"},
				SortDescending: true,
			},
			expectedOutput: []string{"192.168.1.3", "192.168.1.2", "192.168.1.1", "192.168.1.0"},
		}, {
			name:       "FilterIPWithAggregation",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:  []string{"10.0.0.0/30"},
				FilterIP:  []string{"10.0.0.1"},
				Aggregate: true,
			},
			expectedOutput: []string{"10.0.0.0/32", "10.0.0.2/31"},
		}, {
			name:       "MultiOctetRangeExpansion",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"192.168.0-1.1-2"},
			},
			expectedOutput: []string{
				"192.168.0.1", "192.168.0.2",
				"192.168.1.1", "192.168.1.2",
			},
		},
		{
			name:       "MultiOctetRangeWithFilter",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr: []string{"192.168.0-1.1-2"},
				FilterIP: []string{"192.168.1.1"},
			},
			expectedOutput: []string{
				"192.168.0.1", "192.168.0.2",
				"192.168.1.2",
			},
		},
		{
			name:       "MultiOctetRangeAggregate",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:  []string{"10.0-1.0-1.0-1"},
				Aggregate: true,
			},
			expectedOutput: []string{
				"10.0.0.0/31", "10.0.1.0/31",
				"10.1.0.0/31", "10.1.1.0/31",
			},
		},
		{
			name:       "MultiOctetRangeSortAscending",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:      []string{"10.0.0-0.2-3"},
				SortAscending: true,
			},
			expectedOutput: []string{
				"10.0.0.2", "10.0.0.3",
			},
		},
		{
			name:       "MultiOctetRangeSortDescending",
			chancidr:   make(chan string),
			outputchan: make(chan string),
			options: Options{
				FileCidr:       []string{"10.0.1-2.1"},
				SortDescending: true,
			},
			expectedOutput: []string{
				"10.0.2.1", "10.0.1.1",
			},
		},
	}
	var wg sync.WaitGroup

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options = &tt.options

			wg.Add(1)
			go process(&wg, tt.chancidr, tt.outputchan)

			var outputlist []string
			// get output list
			wg.Add(1)
			go func() {
				defer wg.Done()
				for output := range tt.outputchan {
					outputlist = append(outputlist, output)
				}
			}()

			for _, item := range tt.options.FileCidr {
				tt.chancidr <- item
			}
			close(tt.chancidr)
			wg.Wait()

			// compare output
			require.Equal(t, tt.expectedOutput, outputlist)
		})

	}
}

func TestProcessRemovesIPRangerTempDir(t *testing.T) {
	foreign, err := os.MkdirTemp("", "mapcidr-foreign-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(foreign) })

	before := globTempDirs(t)

	options = &Options{FileCidr: []string{"192.0.2.0/30"}, Aggregate: true}
	chancidr := make(chan string)
	outputchan := make(chan string)
	var wg sync.WaitGroup
	wg.Add(1)
	go process(&wg, chancidr, outputchan)
	go func() {
		for range outputchan {
		}
	}()
	chancidr <- "192.0.2.0/30"
	close(chancidr)
	wg.Wait()

	after := globTempDirs(t)
	for dir := range after {
		if _, ok := before[dir]; !ok {
			t.Fatalf("ipranger temp dir left behind: %s", dir)
		}
	}
	_, err = os.Stat(foreign)
	require.NoError(t, err, "unrelated mapcidr* temp dir must not be removed")
}

func TestIPRangerCloseRemovesDiskStore(t *testing.T) {
	foreign, err := os.MkdirTemp("", "mapcidr-foreign-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(foreign) })

	before := globTempDirs(t)
	ranger, err := ipranger.New()
	require.NoError(t, err)
	created := map[string]struct{}{}
	for dir := range globTempDirs(t) {
		if _, ok := before[dir]; !ok {
			created[dir] = struct{}{}
		}
	}
	require.NotEmpty(t, created, "ipranger.New should create a temp disk store")
	require.NoError(t, ranger.Close())
	for dir := range created {
		_, err := os.Stat(dir)
		require.True(t, os.IsNotExist(err), "closed ranger must remove %s", dir)
	}
	_, err = os.Stat(foreign)
	require.NoError(t, err, "unrelated mapcidr* temp dir must not be removed")
}

func globTempDirs(t *testing.T) map[string]struct{} {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(os.TempDir(), "mapcidr*"))
	require.NoError(t, err)
	out := make(map[string]struct{}, len(matches))
	for _, m := range matches {
		out[m] = struct{}{}
	}
	return out
}

func TestReadInputLinesReportsOverlongLine(t *testing.T) {
	input := "10.0.0.1\n" + strings.Repeat("1", maxInputLineSize+1) + "\n10.0.0.2\n"

	var lines []string
	err := readInputLines(strings.NewReader(input), func(line string) {
		lines = append(lines, line)
	})

	require.Error(t, err)
	require.Equal(t, []string{"10.0.0.1"}, lines)
}

func TestReadInputLinesAcceptsLinesPast64KB(t *testing.T) {
	long := strings.Repeat("a", 100*1024)

	var lines []string
	err := readInputLines(strings.NewReader("10.0.0.1\n"+long+"\n10.0.0.2\n"), func(line string) {
		lines = append(lines, line)
	})

	require.NoError(t, err)
	require.Equal(t, []string{"10.0.0.1", long, "10.0.0.2"}, lines)
}

func TestReadInputLinesAcceptsLineAtLimit(t *testing.T) {
	for _, ending := range []string{"\n", "\r\n", ""} {
		line := strings.Repeat("a", maxInputLineSize)

		var lines []string
		err := readInputLines(strings.NewReader(line+ending), func(l string) {
			lines = append(lines, l)
		})

		require.NoError(t, err)
		require.Equal(t, []string{line}, lines)
	}
}

func TestValidateOptionsRejectsBadSliceAndFormatValues(t *testing.T) {
	stdinOptions := func(mutate func(*Options)) *Options {
		o := &Options{FileCidr: []string{"10.0.0.0/30"}}
		mutate(o)
		return o
	}

	tests := []struct {
		name    string
		options *Options
		wantErr string
	}{
		{"negative sbc", stdinOptions(func(o *Options) { o.Slices = -2 }), "sbc must not be negative"},
		{"negative sbh", stdinOptions(func(o *Options) { o.HostCount = -5 }), "sbh must not be negative"},
		{"unknown format", stdinOptions(func(o *Options) { o.IPFormats = []string{"99"} }), "unknown ip format"},
		{"non numeric format", stdinOptions(func(o *Options) { o.IPFormats = []string{"abc"} }), "unknown ip format"},
		{"zero padded format", stdinOptions(func(o *Options) { o.IPFormats = []string{"01"} }), "unknown ip format"},
		{"valid values", stdinOptions(func(o *Options) {
			o.Slices = 2
			o.IPFormats = []string{"0", "1", "11"}
		}), ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.options.validateOptions()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestParseOptionsValidatesIPFormatsBeforeExpansion(t *testing.T) {
	if args := os.Getenv("MAPCIDR_TEST_MAIN_ARGS"); args != "" {
		os.Args = append([]string{"mapcidr"}, strings.Fields(args)...)
		main()
		return
	}

	run := func(ipFormats string) error {
		cmd := exec.Command(os.Args[0], "-test.run=^TestParseOptionsValidatesIPFormatsBeforeExpansion$")
		cmd.Env = append(os.Environ(), "MAPCIDR_TEST_MAIN_ARGS=-cl 10.0.0.1 -if "+ipFormats+" -duc -silent")
		return cmd.Run()
	}

	require.NoError(t, run("0"))
	require.Error(t, run("0,99"))
}

func baseValidOptions() *Options {
	return &Options{FileCidr: goflags.StringSlice{"10.0.0.1"}}
}

// -mi and -fi entries must be valid IPs or CIDRs. A typo like a bad file
// name must fail loudly instead of silently matching nothing.
func TestValidateMatchAndFilterIPEntries(t *testing.T) {
	o := baseValidOptions()
	o.MatchIP = goflags.StringSlice{"10.0.0.1", "192.168.0.0/24", "::1"}
	require.NoError(t, o.validateOptions())

	o = baseValidOptions()
	o.MatchIP = goflags.StringSlice{"bogus"}
	require.Error(t, o.validateOptions(), "invalid -mi entry must be rejected")

	o = baseValidOptions()
	o.FilterIP = goflags.StringSlice{"bogus"}
	require.Error(t, o.validateOptions(), "invalid -fi entry must be rejected")
}

// -sp ports must be real TCP/UDP ports. 0 silently drops the input and
// values above 65535 produce invalid ip:port output.
func TestValidateShufflePorts(t *testing.T) {
	o := baseValidOptions()
	o.Shuffle = true
	o.ShufflePorts = "80,443"
	require.NoError(t, o.validateOptions())

	for _, bad := range []string{"0", "70000", "-1", "abc", "80,,443"} {
		o = baseValidOptions()
		o.Shuffle = true
		o.ShufflePorts = bad
		require.Error(t, o.validateOptions(), "port list %q must be rejected", bad)
	}
}

// -t4 converts to IPv4. A pure IPv6 address has no IPv4 form; it must be
// dropped with a warning (like -t6 does), not echoed into IPv4 output.
func TestToIPv4DropsUnconvertibleIPv6(t *testing.T) {
	old := options
	t.Cleanup(func() { options = old })
	options = &Options{ToIP4: true}

	ch := make(chan string, 2)
	sendToOutputChannel("2001:db8::1", ch)
	sendToOutputChannel("::ffff:10.0.0.1", ch)
	close(ch)
	var got []string
	for ip := range ch {
		got = append(got, ip)
	}
	require.Equal(t, []string{"10.0.0.1"}, got)
}

func TestSendCIDRToOutputChannel(t *testing.T) {
	parse := func(cidr string) *net.IPNet {
		t.Helper()
		_, network, err := net.ParseCIDR(cidr)
		require.NoError(t, err)
		return network
	}

	tests := []struct {
		name    string
		options Options
		cidr    string
		want    string
	}{
		{name: "IPv4ToIPv6", options: Options{ToIP6: true}, cidr: "10.40.0.0/30", want: "00:00:00:00:00:ffff:0a28:0000/126"},
		{name: "IPv4MappedToIPv4", options: Options{ToIP4: true}, cidr: "::ffff:10.40.0.0/126", want: "10.40.0.0/30"},
		{name: "IPv6ToIPv4Dropped", options: Options{ToIP4: true}, cidr: "2001:db8::/126"},
		{name: "IPv6ToIPv6", options: Options{ToIP6: true}, cidr: "2001:db8::/126", want: "2001:db8::/126"},
		{name: "Unchanged", cidr: "10.40.0.0/30", want: "10.40.0.0/30"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			old := options
			t.Cleanup(func() { options = old })
			options = &tt.options

			ch := make(chan string, 1)
			sendCIDRToOutputChannel(parse(tt.cidr), ch)
			close(ch)
			var got string
			for item := range ch {
				got = item
			}
			require.Equal(t, tt.want, got)
		})
	}
}

// A stdin line is a CIDR, IP or range, never the path of a file to read.
// -cl keeps its documented file support.
func TestStdinLineIsNotReadAsFile(t *testing.T) {
	if args := os.Getenv("MAPCIDR_TEST_MAIN_ARGS"); args != "" {
		os.Args = append([]string{"mapcidr"}, strings.Fields(args)...)

		main()
		os.Exit(0) // keep the test framework's "PASS" out of stdout
	}

	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "targets.txt"), []byte("192.0.2.0/30\n"), 0o600))

	run := func(args, stdin string) (string, string, error) {
		var stdout, stderr strings.Builder

		self := "-test.run=^TestStdinLineIsNotReadAsFile$"
		cmd := exec.CommandContext(t.Context(), os.Args[0], self) //nolint:gosec // re-exec of the test binary
		cmd.Dir = dir

		cmd.Env = append(os.Environ(), "MAPCIDR_TEST_MAIN_ARGS="+args)
		cmd.Stdin = strings.NewReader(stdin)
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()

		return stdout.String(), stderr.String(), err
	}

	stdout, stderr, err := run("-duc -silent", "targets.txt\n")
	require.Error(t, err, "a file name on stdin must be rejected")
	require.NotContains(t, stdout, "192.0.2.")
	require.Contains(t, stderr, "invalid CIDR address: targets.txt")

	stdout, _, err = run("-duc -silent", "192.0.2.0/31,192.0.2.4\n")
	require.NoError(t, err)
	require.Equal(t, "192.0.2.0\n192.0.2.1\n192.0.2.4\n", stdout)

	stdout, _, err = run("-duc -silent -cl targets.txt", "")
	require.NoError(t, err)
	require.Equal(t, "192.0.2.0\n192.0.2.1\n192.0.2.2\n192.0.2.3\n", stdout)

	stdout, stderr, err = run("-duc -silent", "\"192.0.2.0/24\n")
	require.Error(t, err, "malformed quoted stdin line must be rejected")
	require.Empty(t, stdout)
	require.Contains(t, stderr, "could not parse input")
}

const (
	ipv4Net30 = "10.0.0.0/30"
	ipv4Net29 = "10.0.0.0/29"
	ipv4Net24 = "10.0.0.0/24"
	ipv4Base  = "10.0.0.0"
	ipv6Net   = "2001:db8::/126"
	ipv6Base  = "2001:db8::"
	ipv6Host1 = "2001:db8::1"
)

// runCommonFunc returns what commonFunc prints for cidr with the given -mi
// and -fi entries, in order.
func runCommonFunc(t *testing.T, matchIP, filterIP []string, cidr string) []string {
	t.Helper()

	opts := new(Options)
	opts.MatchIP = matchIP
	opts.FilterIP = filterIP

	old := options

	t.Cleanup(func() { options = old })

	options = opts

	ch := make(chan string, 1024)
	commonFunc(cidr, ch)
	close(ch)

	var got []string
	for ip := range ch {
		got = append(got, ip)
	}

	return got
}

//nolint:paralleltest // commonFunc reads the package-level options.
func TestCommonFuncMatchAndFilterIP(t *testing.T) {
	tests := []struct {
		name   string
		match  []string
		filter []string
		cidr   string
		want   []string
	}{
		{"FilterSingleIPv4", nil, []string{"10.0.0.1"}, ipv4Net30,
			[]string{ipv4Base, "10.0.0.2", "10.0.0.3"}},
		{"FilterCIDRv4", nil, []string{ipv4Net30}, ipv4Net29,
			[]string{"10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7"}},
		{"FilterOverlapsInputTail", nil, []string{"10.0.0.2/31"}, ipv4Net30,
			[]string{ipv4Base, "10.0.0.1"}},
		{"FilterCIDRAndIPMixed", nil, []string{"10.0.0.0/31", "10.0.0.3"}, ipv4Net30,
			[]string{"10.0.0.2"}},
		{"FilterNoOverlap", nil, []string{"192.168.0.0/16"}, "10.0.0.0/31",
			[]string{ipv4Base, "10.0.0.1"}},
		{"FilterCoversInput", nil, []string{ipv4Net24}, ipv4Net30, nil},
		{"FilterCIDRv6", nil, []string{"2001:db8::2/127"}, ipv6Net,
			[]string{ipv6Base, ipv6Host1}},
		{"FilterSingleIPv6", nil, []string{ipv6Host1}, ipv6Net,
			[]string{ipv6Base, "2001:db8::2", "2001:db8::3"}},
		{"FilterIPv6LongForm", nil, []string{"2001:db8:0::1"}, ipv6Net,
			[]string{ipv6Base, "2001:db8::2", "2001:db8::3"}},
		{"FilterIPv6Uppercase", nil, []string{"2001:DB8::1"}, ipv6Net,
			[]string{ipv6Base, "2001:db8::2", "2001:db8::3"}},
		{"FilterIPv4MappedIP", nil, []string{"::ffff:10.0.0.1"}, ipv4Net30,
			[]string{ipv4Base, "10.0.0.2", "10.0.0.3"}},
		{"MatchIPv6LongForm", []string{"2001:0db8:0:0:0:0:0:1"}, nil, ipv6Net,
			[]string{ipv6Host1}},
		{"MatchIPv4MappedIP", []string{"::ffff:10.0.0.1"}, nil, ipv4Net30,
			[]string{"10.0.0.1"}},
		{"FilterIPv6NoOverlap", nil, []string{"2001:db9::/112"}, "2001:db8::/127",
			[]string{ipv6Base, ipv6Host1}},
		{"FilterIPv6DoesNotTouchIPv4", nil, []string{"2001:db8::/112"}, "10.0.0.0/31",
			[]string{ipv4Base, "10.0.0.1"}},
		{"FilterIPv4DoesNotTouchIPv6", nil, []string{"10.0.0.0/16"}, "2001:db8::/127",
			[]string{ipv6Base, ipv6Host1}},
		{"FilterIPv4MappedCIDR", nil, []string{"::ffff:10.0.0.0/126"}, ipv4Net29,
			[]string{"10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7"}},
		{"MatchSingleIPv4", []string{"10.0.0.2"}, nil, ipv4Net30,
			[]string{"10.0.0.2"}},
		{"MatchCIDRv4", []string{"10.0.0.2/31"}, nil, ipv4Net29,
			[]string{"10.0.0.2", "10.0.0.3"}},
		{"MatchCIDRAndIPMixed", []string{"10.0.0.0/31", "10.0.0.3"}, nil, ipv4Net30,
			[]string{ipv4Base, "10.0.0.1", "10.0.0.3"}},
		{"MatchNoOverlap", []string{"192.168.0.0/16"}, nil, "10.0.0.0/31", nil},
		{"MatchCIDRv6", []string{"2001:db8::2/127"}, nil, ipv6Net,
			[]string{"2001:db8::2", "2001:db8::3"}},
		{"MatchSingleIPv6IgnoresCase", []string{"2001:DB8::1"}, nil, ipv6Net,
			[]string{ipv6Host1}},
		{"MatchIPv4MappedCIDR", []string{"::ffff:10.0.0.0/126"}, nil, ipv4Net29,
			[]string{ipv4Base, "10.0.0.1", "10.0.0.2", "10.0.0.3"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, runCommonFunc(t, tt.match, tt.filter, tt.cidr))
		})
	}
}

// -mi/-fi CIDRs are tested for membership, not expanded into one string per
// address, so allocations per input CIDR do not grow with the filter's size
// (a /108 holds 1,048,576 addresses).
//
//nolint:paralleltest // commonFunc reads the package-level options.
func TestCommonFuncLargeFilterDoesNotExpand(t *testing.T) {
	old := options

	t.Cleanup(func() { options = old })

	filter := new(Options)
	filter.FilterIP = goflags.StringSlice{"2001:db8::/108"}
	match := new(Options)
	match.MatchIP = goflags.StringSlice{"2001:db8:101::/108"}

	for _, opts := range []*Options{filter, match} {
		options = opts
		allocs := testing.AllocsPerRun(3, func() {
			ch := make(chan string, 256)
			commonFunc("2001:db8:101::/120", ch)
		})
		// 256 addresses at a few allocations each; expansion costs over a million.
		require.Less(t, allocs, 10_000.0)
	}
}

func BenchmarkCommonFuncLargeFilter(b *testing.B) {
	old := options

	b.Cleanup(func() { options = old })

	options = new(Options)
	options.FilterIP = goflags.StringSlice{"2001:db8::/108"}

	for b.Loop() {
		ch := make(chan string, 256)
		commonFunc("2001:db8:101::/120", ch)
	}
}

// -t4 and -t6 convert the printed addresses, so sorting and shuffling, which
// print the same addresses as the expansion path, must convert them as well.
func TestProcessSortAndShuffleConvertIPVersion(t *testing.T) {
	tests := []struct {
		name           string
		cidrs          []string
		options        Options
		expectedOutput []string
	}{
		{
			name:    "SortAscendingIPv4ToIPv6",
			cidrs:   []string{"10.40.0.0/31"},
			options: Options{SortAscending: true, ToIP6: true},
			expectedOutput: []string{
				"00:00:00:00:00:ffff:0a28:0000",
				"00:00:00:00:00:ffff:0a28:0001",
			},
		},
		{
			name:    "SortDescendingIPv4ToIPv6",
			cidrs:   []string{"10.40.0.0/31"},
			options: Options{SortDescending: true, ToIP6: true},
			expectedOutput: []string{
				"00:00:00:00:00:ffff:0a28:0001",
				"00:00:00:00:00:ffff:0a28:0000",
			},
		},
		{
			name:           "ShuffleIPv4ToIPv6",
			cidrs:          []string{"10.40.0.9/32"},
			options:        Options{Shuffle: true, ToIP6: true},
			expectedOutput: []string{"00:00:00:00:00:ffff:0a28:0009"},
		},
		{
			// a pure IPv6 address has no IPv4 form, so it is dropped here too
			// instead of being echoed into IPv4 output
			name:    "SortAscendingIPv6ToIPv4DropsUnmappable",
			cidrs:   []string{"2c0f:fec9::/127"},
			options: Options{SortAscending: true, ToIP4: true},
		},
		{
			name:    "ShuffleIPv6ToIPv4DropsUnmappable",
			cidrs:   []string{"2c0f:fec9::2/128"},
			options: Options{Shuffle: true, ToIP4: true},
		},
		{
			name:           "ShuffleWithPortsIPv4ToIPv6",
			cidrs:          []string{"10.40.0.9/32"},
			options:        Options{Shuffle: true, ShufflePorts: "80", ToIP6: true},
			expectedOutput: []string{"[00:00:00:00:00:ffff:0a28:0009]:80"},
		},
		{
			name:    "ShuffleWithPortsIPv6ToIPv4DropsUnmappable",
			cidrs:   []string{"2c0f:fec9::2/128"},
			options: Options{Shuffle: true, ShufflePorts: "80", ToIP4: true},
		},
	}
	var wg sync.WaitGroup

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			old := options
			t.Cleanup(func() { options = old })
			options = &tt.options

			chancidr := make(chan string)
			outputchan := make(chan string)

			wg.Add(1)
			go process(&wg, chancidr, outputchan)

			var outputlist []string
			wg.Add(1)
			go func() {
				defer wg.Done()
				for output := range outputchan {
					outputlist = append(outputlist, output)
				}
			}()

			for _, item := range tt.cidrs {
				chancidr <- item
			}
			close(chancidr)
			wg.Wait()

			require.Equal(t, tt.expectedOutput, outputlist)
		})
	}
}

// -r, -sbc and -sbh print ranges and networks instead of addresses, and -t4
// and -t6 convert those as well.
//
//nolint:paralleltest // process reads the package-level options.
func TestProcessRangeAndSlicesConvertIPVersion(t *testing.T) {
	inputs := []string{"10.0.0.0/30", "2001:db8::/127"}
	tests := []struct {
		name    string
		options Options
		want    []string
	}{
		{
			name:    "range to IPv6",
			options: Options{Range: true, ToIP6: true},
			want: []string{
				"00:00:00:00:00:ffff:0a00:0000-00:00:00:00:00:ffff:0a00:0003",
				"2001:db8::-2001:db8::1",
			},
		},
		{
			name:    "range to IPv4",
			options: Options{Range: true, ToIP4: true},
			want:    []string{"10.0.0.0-10.0.0.3"},
		},
		{
			name:    "slices by CIDR count to IPv6",
			options: Options{Slices: 2, ToIP6: true},
			want: []string{
				"00:00:00:00:00:ffff:0a00:0000/127",
				"00:00:00:00:00:ffff:0a00:0002/127",
				"2001:db8::/128",
				"2001:db8::1/128",
			},
		},
		{
			name:    "slices by CIDR count to IPv4",
			options: Options{Slices: 2, ToIP4: true},
			want:    []string{"10.0.0.0/31", "10.0.0.2/31"},
		},
		{
			name:    "slices by host count to IPv6",
			options: Options{HostCount: 2, ToIP6: true},
			want: []string{
				"00:00:00:00:00:ffff:0a00:0000/127",
				"00:00:00:00:00:ffff:0a00:0002/127",
				"2001:db8::/127",
			},
		},
		{
			name:    "slices by host count to IPv4",
			options: Options{HostCount: 2, ToIP4: true},
			want:    []string{"10.0.0.0/31", "10.0.0.2/31"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.options.FileCidr = inputs
			require.Equal(t, tt.want, runProcessSkipFlags(t, tt.options))
		})
	}
}

// A -fi list can hold IPv4 and IPv6 entries at once. Each input network is
// filtered by the entries of its own IP version, and the others are ignored.
//
//nolint:paralleltest // process reads the package-level options.
func TestProcessFilterIPWithBothIPVersions(t *testing.T) {
	filter := goflags.StringSlice{"10.0.0.1", "2001:db8::1"}
	inputs := []string{"10.0.0.0/30", "2001:db8::/127"}
	want := []string{"10.0.0.0", "10.0.0.2", "10.0.0.3", "2001:db8::"}

	streamed := runProcessSkipFlags(t, Options{FileCidr: inputs, FilterIP: filter})
	require.ElementsMatch(t, want, streamed)

	sorted := runProcessSkipFlags(t, Options{FileCidr: inputs, FilterIP: filter, SortAscending: true})
	require.Equal(t, want, sorted)

	counted := runProcessSkipFlags(t, Options{FileCidr: inputs, FilterIP: filter, Count: true})
	require.Equal(t, []string{"4"}, counted)
}

func TestProcessFilterIPVersionOnRanges(t *testing.T) {
	inputs := []string{"10.0.0.1-10.0.0.2", "10.0.1.1-2", "2001:db8::1-2001:db8::2"}
	ipv4 := []string{"10.0.0.1", "10.0.0.2", "10.0.1.1", "10.0.1.2"}
	ipv6 := []string{"2001:db8::1", "2001:db8::2"}

	tests := []struct {
		name    string
		options Options
		want    []string
		count   string
	}{
		{name: "no filter", options: Options{}, want: append(slices.Clone(ipv4), ipv6...), count: "6"},
		{name: "filter-ipv4", options: Options{FilterIP4: true}, want: ipv4, count: "4"},
		{name: "filter-ipv6", options: Options{FilterIP6: true}, want: ipv6, count: "2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.options.FileCidr = inputs
			require.ElementsMatch(t, tt.want, runProcessSkipFlags(t, tt.options))

			sorted := tt.options
			sorted.SortAscending = true
			require.ElementsMatch(t, tt.want, runProcessSkipFlags(t, sorted))

			counted := tt.options
			counted.Count = true
			require.Equal(t, []string{tt.count}, runProcessSkipFlags(t, counted))
		})
	}
}

// -fi applies to an IP range the same way in every output mode, as it does to
// the CIDR of the same addresses.
//
//nolint:paralleltest // process reads the package-level options.
func TestProcessFilterIPWithIPRanges(t *testing.T) {
	filter := []string{"10.0.0.1", "10.0.0.4/31"}
	want := []string{"10.0.0.0", "10.0.0.2", "10.0.0.3", "10.0.0.6", "10.0.0.7"}

	for _, input := range []string{"10.0.0.0/29", "10.0.0.0-10.0.0.7", "10.0.0.0-7"} {
		t.Run(input, func(t *testing.T) {
			run := func(opts Options) []string {
				opts.FileCidr = []string{input}
				opts.FilterIP = filter
				return runProcessSkipFlags(t, opts)
			}

			require.ElementsMatch(t, want, run(Options{}))
			require.Equal(t, want, run(Options{SortAscending: true}))
			require.ElementsMatch(t, want, run(Options{Shuffle: true}))
			require.Equal(t, []string{"5"}, run(Options{Count: true}))
			require.Equal(t, []string{"10.0.0.0/32", "10.0.0.2/31", "10.0.0.6/31"}, run(Options{Aggregate: true}))
		})
	}
}

// -r and -sbh drop the -fi addresses of an IP range as they do for its CIDR.
//
//nolint:paralleltest // process reads the package-level options.
func TestProcessFilterIPWithIPRangesSplitOutput(t *testing.T) {
	filter := []string{"10.0.0.1", "10.0.0.4/31"}
	rangeWant := []string{"10.0.0.0-10.0.0.0", "10.0.0.2-10.0.0.3", "10.0.0.6-10.0.0.7"}
	hostsWant := []string{"10.0.0.0/32", "10.0.0.2/31", "10.0.0.6/31"}

	for _, input := range []string{"10.0.0.0/29", "10.0.0.0-10.0.0.7"} {
		t.Run(input, func(t *testing.T) {
			got := runProcessSkipFlags(t, Options{FileCidr: []string{input}, FilterIP: filter, Range: true})
			require.ElementsMatch(t, rangeWant, got)
			got = runProcessSkipFlags(t, Options{FileCidr: []string{input}, FilterIP: filter, HostCount: 2})
			require.ElementsMatch(t, hostsWant, got)
		})
	}

	got := runProcessSkipFlags(t, Options{FileCidr: []string{"10.0.0.0-7"}, FilterIP: filter, Range: true})
	require.ElementsMatch(t, []string{
		"10.0.0.0-10.0.0.0", "10.0.0.2-10.0.0.2", "10.0.0.3-10.0.0.3", "10.0.0.6-10.0.0.6", "10.0.0.7-10.0.0.7",
	}, got)
}

// The filters are compared with each host of a pattern, not with each other.
//
//nolint:paralleltest // process reads the package-level options.
func TestProcessCountsLargePatternWithManyFilters(t *testing.T) {
	filter := make([]string, 0, 500)
	for i := range 250 {
		filter = append(filter, fmt.Sprintf("10.0.%d.1", i), fmt.Sprintf("192.0.2.%d", i))
	}
	start := time.Now()
	got := runProcessSkipFlags(t, Options{FileCidr: []string{"10.0.0-255.0-255"}, FilterIP: filter, Count: true})
	require.Equal(t, []string{"65286"}, got)
	require.Less(t, time.Since(start), 30*time.Second)
}

// An IPv4-mapped -fi entry that overlaps an IPv6 input is kept, so it still
// reaches RemoveCIDRs (and its mixed-version error) instead of being dropped.
//
//nolint:paralleltest // filterNetworksFor reads the package-level options.
func TestFilterNetworksForKeepsOverlappingMappedEntries(t *testing.T) {
	old := options
	t.Cleanup(func() { options = old })
	options = &Options{FilterIP: goflags.StringSlice{"::ffff:10.0.0.0/126", "10.0.0.1", "192.168.0.0/16", "2001:db8::1"}}

	names := func(network string) []string {
		_, n, err := net.ParseCIDR(network)
		require.NoError(t, err)
		got, err := filterNetworksFor(n)
		require.NoError(t, err)
		var out []string
		for _, f := range got {
			out = append(out, f.String())
		}
		return out
	}

	require.Equal(t, []string{"10.0.0.0/30", "2001:db8::1/128"}, names("::/64"))
	require.Equal(t, []string{"2001:db8::1/128"}, names("2001:db8::/32"))
	require.Equal(t, []string{"2001:db8::1/128"}, names("0:0:0:1::/64"))
	require.Equal(t, []string{"10.0.0.0/30", "10.0.0.1/32", "192.168.0.0/16"}, names("10.0.0.0/8"))
}

// -c with an IPv4-mapped -fi entry: an overlapping one still stops with the
// mixed-version error, and a bare mapped host is the same as its /128 form.
func TestCountWithMappedFilterIP(t *testing.T) {
	if args := os.Getenv("MAPCIDR_TEST_MAIN_ARGS"); args != "" {
		os.Args = append([]string{"mapcidr"}, strings.Fields(args)...)

		main()
		os.Exit(0) // keep the test framework's "PASS" out of stdout
	}

	t.Parallel()

	run := func(args, stdin string) (string, string, error) {
		var stdout, stderr strings.Builder

		self := "-test.run=^TestCountWithMappedFilterIP$"
		cmd := exec.CommandContext(t.Context(), os.Args[0], self) //nolint:gosec // re-exec of the test binary
		cmd.Dir = t.TempDir()

		cmd.Env = append(os.Environ(), "MAPCIDR_TEST_MAIN_ARGS="+args)
		cmd.Stdin = strings.NewReader(stdin)
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()

		return stdout.String(), stderr.String(), err
	}

	const mixErr = "cannot mix IP addresses of different IP protocol versions"

	for _, filter := range []string{"::ffff:10.0.0.0/126", "::ffff:10.0.0.1", "::ffff:10.0.0.1/128"} {
		stdout, stderr, err := run("-c -silent -fi "+filter, "::/64\n")
		require.Error(t, err, filter)
		require.Empty(t, stdout, filter)
		require.Contains(t, stderr, mixErr, filter)
	}

	for _, filter := range []string{"::ffff:10.0.0.1", "::ffff:10.0.0.1/128", "10.0.0.1"} {
		stdout, _, err := run("-c -silent -fi "+filter, "10.0.0.0/30\n")
		require.NoError(t, err, filter)
		require.Equal(t, "3\n", stdout, filter)
	}

	for _, filter := range []string{"::ffff:10.0.0.1", "::ffff:10.0.0.1/128", "10.0.0.1"} {
		for _, args := range []string{"-c -silent -fi ", "-silent -fi "} {
			stdout, stderr, err := run(args+filter, "::ffff:10.0.0.0/126\n")
			require.NoError(t, err, args+filter+": "+stderr)
			if strings.HasPrefix(args, "-c") {
				require.Equal(t, "3\n", stdout, filter)
			} else {
				require.ElementsMatch(t, []string{"10.0.0.0", "10.0.0.2", "10.0.0.3"}, strings.Fields(stdout), filter)
			}
		}
	}

	stdout, _, err := run("-c -silent -fi 10.0.0.1", "::/64\n")
	require.NoError(t, err)
	require.Equal(t, "18446744073709551616\n", stdout)
}

// -mi keeps the same addresses whether the output is streamed or collected
// first by -c, -s, -sr, -si or -a.
func TestProcessMatchIPInCollectedModes(t *testing.T) {
	match := goflags.StringSlice{"10.0.0.0/31", "10.0.0.1", "2001:db8::2", "10.0.0.6/31"}
	inputs := []string{"10.0.0.0/29", "2001:db8::/126", "192.168.0.0/30"}
	want := []string{"10.0.0.0", "10.0.0.1", "10.0.0.6", "10.0.0.7", "2001:db8::2"}

	streamed := runProcessSkipFlags(t, Options{FileCidr: inputs, MatchIP: match})
	require.ElementsMatch(t, want, streamed)

	sorted := runProcessSkipFlags(t, Options{FileCidr: inputs, MatchIP: match, SortAscending: true})
	require.Equal(t, want, sorted)

	shuffled := runProcessSkipFlags(t, Options{FileCidr: inputs, MatchIP: match, Shuffle: true})
	require.ElementsMatch(t, want, shuffled)

	counted := runProcessSkipFlags(t, Options{FileCidr: inputs, MatchIP: match, Count: true})
	require.Equal(t, []string{"5"}, counted)

	aggregated := runProcessSkipFlags(t, Options{FileCidr: inputs, MatchIP: match, Aggregate: true})
	require.Equal(t, []string{"10.0.0.0/31", "10.0.0.6/31", "2001:db8::2/128"}, aggregated)

	// an IP range and a mapped -mi entry are matched as well
	ranged := runProcessSkipFlags(t, Options{FileCidr: []string{"10.0.0.0-10.0.0.7"}, MatchIP: goflags.StringSlice{"::ffff:10.0.0.4/126"}, Count: true})
	require.Equal(t, []string{"4"}, ranged)

	reversed := runProcessSkipFlags(t, Options{FileCidr: inputs, MatchIP: match, SortDescending: true})
	require.Equal(t, []string{"2001:db8::2", "10.0.0.7", "10.0.0.6", "10.0.0.1", "10.0.0.0"}, reversed)

	withPorts := runProcessSkipFlags(t, Options{FileCidr: []string{"10.0.0.0/30"}, MatchIP: goflags.StringSlice{"10.0.0.0/31"}, Shuffle: true, ShufflePorts: "80"})
	require.ElementsMatch(t, []string{"10.0.0.0:80", "10.0.0.1:80"}, withPorts)

	// -mi entries outside the input leave nothing
	noneCounted := runProcessSkipFlags(t, Options{FileCidr: []string{"192.168.0.0/30"}, MatchIP: goflags.StringSlice{"10.0.0.0/31"}, Count: true})
	require.Equal(t, []string{"0"}, noneCounted)
	noneSorted := runProcessSkipFlags(t, Options{FileCidr: []string{"192.168.0.0/30"}, MatchIP: goflags.StringSlice{"10.0.0.0/31"}, SortAscending: true})
	require.Empty(t, noneSorted)

	// the base address skipped from the input stays skipped
	skipped := runProcessSkipFlags(t, Options{FileCidr: []string{"10.0.0.0/29"}, MatchIP: goflags.StringSlice{"10.0.0.0/31"}, SortAscending: true, SkipBaseIP: true})
	require.Equal(t, []string{"10.0.0.1"}, skipped)
}

// TestProcessMatchIPApproxAggregateFewMatches checks that -aa does not fail
// when -mi leaves fewer than the two networks it needs to aggregate.
func TestProcessMatchIPApproxAggregateFewMatches(t *testing.T) {
	inputs := []string{"10.0.0.1", "10.0.0.2"}

	one := runProcessSkipFlags(t, Options{FileCidr: inputs, MatchIP: goflags.StringSlice{"10.0.0.1"}, AggregateApprox: true})
	require.Equal(t, []string{"10.0.0.1/32"}, one)

	none := runProcessSkipFlags(t, Options{FileCidr: inputs, MatchIP: goflags.StringSlice{"10.0.0.9"}, AggregateApprox: true})
	require.Empty(t, none)

	both := runProcessSkipFlags(t, Options{FileCidr: inputs, MatchIP: goflags.StringSlice{"10.0.0.0/30"}, AggregateApprox: true})
	require.Equal(t, []string{"10.0.0.0/30"}, both)
}

// A -mi entry of one family does not match the other family when the run
// collects its networks, the same answer the streamed output gives.
func TestProcessMatchIPKeepsFamiliesApartInCollectedModes(t *testing.T) {
	inputs := []string{"10.0.0.0/30", "2001:db8::/126"}
	ipv6 := []string{"2001:db8::", "2001:db8::1", "2001:db8::2", "2001:db8::3"}
	ipv4 := []string{"10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3"}

	for _, tc := range []struct {
		match     string
		want      []string
		aggregate string
	}{
		{match: "::/0", want: ipv6, aggregate: "2001:db8::/126"},
		{match: "0.0.0.0/0", want: ipv4, aggregate: "10.0.0.0/30"},
	} {
		t.Run(tc.match, func(t *testing.T) {
			match := goflags.StringSlice{tc.match}
			streamed := runProcessSkipFlags(t, Options{FileCidr: inputs, MatchIP: match})
			require.ElementsMatch(t, tc.want, streamed)

			counted := runProcessSkipFlags(t, Options{FileCidr: inputs, MatchIP: match, Count: true})
			require.Equal(t, []string{"4"}, counted)

			sorted := runProcessSkipFlags(t, Options{FileCidr: inputs, MatchIP: match, SortAscending: true})
			require.Equal(t, tc.want, sorted)

			aggregated := runProcessSkipFlags(t, Options{FileCidr: inputs, MatchIP: match, Aggregate: true})
			require.Equal(t, []string{tc.aggregate}, aggregated)
		})
	}
}

// A mapped-written -mi entry matches an IPv6 input in the collected modes, the
// same way it does in -r, -sbc and -sbh, while a plain IPv4 entry in the list
// does not.
func TestProcessMatchIPMappedMatchInCollectedModes(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  []string
		wantA []string
	}{
		{input: "::/64", want: []string{"256"}, wantA: []string{"10.0.0.0/24"}},
		{input: "::fffe:0:0/95", want: []string{"256"}, wantA: []string{"10.0.0.0/24"}},
	} {
		t.Run(tc.input, func(t *testing.T) {
			for _, match := range []goflags.StringSlice{
				{"::ffff:10.0.0.0/120"},
				{"0.0.0.0/0", "::ffff:10.0.0.0/120"},
			} {
				base := Options{FileCidr: []string{tc.input}, MatchIP: match}

				counted := base
				counted.Count = true
				require.Equal(t, tc.want, runProcessSkipFlags(t, counted), "-c %v", match)

				aggregated := base
				aggregated.Aggregate = true
				require.Equal(t, tc.wantA, runProcessSkipFlags(t, aggregated), "-a %v", match)

				sorted := base
				sorted.SortAscending = true
				require.Len(t, runProcessSkipFlags(t, sorted), 256, "-s %v", match)
			}
		})
	}
}

// A mapped-written -mi entry still matches an IPv6 input when a plain wider
// IPv4 entry is in the list too: plain 0.0.0.0/0 does not replace it, only the
// mapped-written entry matches.
func TestProcessMatchIPKeepsPlainWiderMatchApartFromMappedEntry(t *testing.T) {
	match := goflags.StringSlice{"0.0.0.0/0", "::ffff:10.0.0.0/120"}
	base := Options{FileCidr: []string{"::/64"}, MatchIP: match}

	ranged := base
	ranged.Range = true
	require.Equal(t, []string{"10.0.0.0-10.0.0.255"}, runProcessSkipFlags(t, ranged), "-r")

	sliced := base
	sliced.Slices = 2
	require.Equal(t, []string{"10.0.0.0/25", "10.0.0.128/25"}, runProcessSkipFlags(t, sliced), "-sbc")

	hosts := base
	hosts.HostCount = 128
	require.Equal(t, []string{"10.0.0.0/25", "10.0.0.128/25"}, runProcessSkipFlags(t, hosts), "-sbh")
}

// -r, -sbc and -sbh hold a plain IPv4 -mi entry and an IPv6 input apart, and
// the other way round, as the streamed output does: 0.0.0.0/0 does not take the
// place of ::/64, and ::/0 does not keep an IPv4 network, range or pattern.
func TestProcessMatchIPKeepsFamiliesApartInSplitModes(t *testing.T) {
	for _, tc := range []struct {
		input string
		match string
	}{
		{input: "::/64", match: "0.0.0.0/0"},
		{input: "2001:db8::1-2001:db8::2", match: "0.0.0.0/0"},
		{input: "10.0.0.0/30", match: "::/0"},
		{input: "10.0.0.0-10.0.0.3", match: "::/0"},
		{input: "10.0.0.1-3", match: "::/0"},
	} {
		t.Run(tc.input+" "+tc.match, func(t *testing.T) {
			base := Options{FileCidr: []string{tc.input}, MatchIP: goflags.StringSlice{tc.match}}
			ranged, sliced, hosts := base, base, base
			ranged.Range = true
			sliced.Slices = 2
			hosts.HostCount = 2
			require.Empty(t, runProcessSkipFlags(t, ranged), "-r")
			require.Empty(t, runProcessSkipFlags(t, sliced), "-sbc")
			require.Empty(t, runProcessSkipFlags(t, hosts), "-sbh")
		})
	}
}
