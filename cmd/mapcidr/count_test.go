package main

import (
	"math/big"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func mustCIDRs(t *testing.T, networks ...string) []*net.IPNet {
	t.Helper()
	var out []*net.IPNet
	for _, n := range networks {
		_, cidr, err := net.ParseCIDR(n)
		require.NoError(t, err)
		out = append(out, cidr)
	}
	return out
}

func TestCountUniqueIPs(t *testing.T) {
	tests := []struct {
		name             string
		networks         []string
		includeBase      bool
		includeBroadcast bool
		want             string
	}{
		{"single", []string{"10.0.0.0/24"}, true, true, "256"},
		{"duplicate", []string{"10.0.0.0/24", "10.0.0.0/24"}, true, true, "256"},
		{"overlap", []string{"10.0.0.0/24", "10.0.0.0/25"}, true, true, "256"},
		{"duplicate IP", []string{"10.0.0.1/32", "10.0.0.1/32"}, true, true, "1"},
		{"disjoint", []string{"10.0.0.0/25", "10.0.0.128/25"}, true, true, "256"},
		{"mixed v4/v6", []string{"10.0.0.0/24", "::1/128", "::1/128"}, true, true, "257"},
		{"skip base and broadcast", []string{"10.0.0.0/24"}, false, false, "254"},
		{"skip flags keep per-network endpoints", []string{"10.0.0.0/25", "10.0.0.128/25"}, false, false, "252"},
		{"skip flags with duplicate", []string{"10.0.0.0/24", "10.0.0.0/24"}, false, false, "254"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := countUniqueIPs(tt.includeBase, tt.includeBroadcast, mustCIDRs(t, tt.networks...))
			want, _ := new(big.Int).SetString(tt.want, 10)
			require.Equal(t, 0, got.Cmp(want), "got %s, want %s", got, want)
		})
	}
}
