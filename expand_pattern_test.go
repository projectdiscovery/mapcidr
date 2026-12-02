package mapcidr

import (
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExpandIPPatternRejectsOversizedRangeWithoutAllocating(t *testing.T) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	ips, err := ExpandIPPattern("0-20000000.1.1.1")
	runtime.ReadMemStats(&after)

	require.Error(t, err)
	require.Empty(t, ips)
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(10<<20), "the range was expanded before it was validated")

	_, err = ExpandIPPattern("1.1.1.250-256")
	require.Error(t, err)
	ips, err = ExpandIPPattern("1.1.1.254-255")
	require.NoError(t, err)
	require.Len(t, ips, 2)
}
