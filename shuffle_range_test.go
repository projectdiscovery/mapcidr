package mapcidr

import (
	"net"
	"testing"

	"github.com/projectdiscovery/blackrock"
	"github.com/stretchr/testify/require"
)

func TestShuffleIndexStaysInRange(t *testing.T) {
	// Reported case: IPv6 /68 with 4 ports (2^62 combinations). blackrock.Shuffle
	// returns -16126490493 for this index because its int64 sum overflows.
	const size = int64(1) << 62
	const index = int64(9522762761856768)
	br := blackrock.New(size, -1028001813962170200)
	require.Less(t, br.Shuffle(index), int64(0), "library overflow no longer reproduces; revisit this test")
	for _, m := range []int64{index, 0, 1, size / 2, size - 1} {
		got := shuffleIndex(br, m)
		require.GreaterOrEqual(t, got, int64(0))
		require.Less(t, got, size)
	}
}

func TestShuffleIndexIsPermutation(t *testing.T) {
	for _, seed := range []int64{0, 1, -1, 1 << 62, -1028001813962170200} {
		const size = 1000
		br := blackrock.New(size, seed)
		seen := make(map[int64]bool, size)
		for i := int64(0); i < size; i++ {
			v := shuffleIndex(br, i)
			require.True(t, v >= 0 && v < size)
			require.False(t, seen[v])
			seen[v] = true
		}
	}
}

func TestShuffleIndexMatchesLibraryWithoutOverflow(t *testing.T) {
	br := blackrock.New(5000, 42)
	for i := int64(0); i < 5000; i++ {
		require.Equal(t, br.Shuffle(i), shuffleIndex(br, i))
	}
}

func TestShufflePortsNeverPanicsOnLargeIPv6(t *testing.T) {
	_, n, _ := net.ParseCIDR("2001:db8::/68")
	ch := ShuffleCidrsWithPortsAndSeed([]*net.IPNet{n}, []int{80, 443, 8080, 8443}, -1028001813962170200)
	for i := 0; i < 20000; i++ {
		it, ok := <-ch
		require.True(t, ok)
		require.Greater(t, it.Port, 0)
		require.NotEmpty(t, it.IP)
	}
}
