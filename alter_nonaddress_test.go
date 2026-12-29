package mapcidr

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Only an address has a notation. A CIDR, a range, a count and an ip:port pair
// used to be formatted from a nil address, which prints the string "<nil>" and
// loses the line.
func TestAlterIPHasNoNotationForValuesThatAreNotAddresses(t *testing.T) {
	formats := []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11"}
	for _, value := range []string{
		"10.0.0.0/24",
		"2001:db8::/32",
		"10.0.0.1-10.0.0.5",
		"256",
		"10.0.0.1:443",
		"[2001:db8::1]:443",
		"",
		"not-an-address",
	} {
		require.Empty(t, AlterIP(value, formats, 3, false), "AlterIP(%q) must produce nothing", value)
	}
}

// The addresses themselves are untouched by that guard.
func TestAlterIPStillFormatsAddresses(t *testing.T) {
	require.Equal(t, []string{"127.0.0.1"}, AlterIP("127.0.0.1", []string{"1"}, 0, false))
	require.Equal(t, []string{"127.1"}, AlterIP("127.0.0.1", []string{"2"}, 0, false))
	require.Equal(t, []string{"2001:db8::1"}, AlterIP("2001:db8::1", []string{"1"}, 0, false))
}
