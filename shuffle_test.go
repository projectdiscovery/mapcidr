package mapcidr

import (
	"net"
	"sort"
	"strings"
	"testing"
)

func parseNets(t *testing.T, cidrs ...string) []*net.IPNet {
	t.Helper()
	var nets []*net.IPNet
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		nets = append(nets, n)
	}
	return nets
}

func TestShuffleCidrsWithSeedKeepsIPv6(t *testing.T) {
	nets := parseNets(t, "10.0.0.0/31", "2001:db8::/126")
	var got []string
	for item := range ShuffleCidrsWithSeed(nets, 1) {
		got = append(got, item.IP)
	}
	sort.Strings(got)
	want := []string{"10.0.0.0", "10.0.0.1", "2001:db8::", "2001:db8::1", "2001:db8::2", "2001:db8::3"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestShuffleCidrsWithPortsAndSeedKeepsIPv6(t *testing.T) {
	nets := parseNets(t, "2001:db8::/127")
	seen := map[string]bool{}
	for item := range ShuffleCidrsWithPortsAndSeed(nets, []int{80, 443}, 1) {
		seen[item.String()] = true
	}
	for _, want := range []string{"[2001:db8::]:80", "[2001:db8::]:443", "[2001:db8::1]:80", "[2001:db8::1]:443"} {
		if !seen[want] {
			t.Errorf("missing %s in %v", want, seen)
		}
	}
	if len(seen) != 4 {
		t.Errorf("got %d items, want 4", len(seen))
	}
}

func TestValidateShuffleSize(t *testing.T) {
	if err := ValidateShuffleSize(parseNets(t, "10.0.0.0/8", "2001:db8::/120"), 3); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := ValidateShuffleSize(parseNets(t, "2001:db8::/64"), 0); err == nil {
		t.Fatal("expected an error for a /64 that cannot be indexed")
	}
	if err := ValidateShuffleSize(parseNets(t, "10.0.0.0/8"), 1<<30); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// 2^63-1 is representable but hangs the blackrock constructor
	if err := ValidateShuffleSize(parseNets(t, "2001:db8::/65"), 0); err == nil {
		t.Fatal("expected an error for a /65")
	}
	if err := ValidateShuffleSize(parseNets(t, "2001:db8::/66"), 4); err == nil {
		t.Fatal("expected an error when ports push the total past the limit")
	}
	if err := ValidateShuffleSize(parseNets(t, "2001:db8::/66"), 0); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestShuffleRejectsOversizedInputWithoutHanging(t *testing.T) {
	huge := parseNets(t, "2001:db8::/64")
	for range ShuffleCidrsWithSeed(huge, 1) {
		t.Fatal("expected no items for an oversized range")
	}
	big := parseNets(t, "2001:db8::/66")
	for range ShuffleCidrsWithPortsAndSeed(big, []int{1, 2, 3, 4}, 1) {
		t.Fatal("expected no items for an oversized range")
	}
}

func TestShuffleSizeErrorNamesTheLimit(t *testing.T) {
	err := ValidateShuffleSize(parseNets(t, "2001:db8::/66"), 4)
	if err == nil || !strings.Contains(err.Error(), "the limit is 4611686018427387904") {
		t.Fatalf("expected the error to state the limit, got %v", err)
	}
}

func TestShuffleWithoutPortsEndsCleanly(t *testing.T) {
	for range ShuffleCidrsWithPortsAndSeed(parseNets(t, "10.0.0.0/30"), nil, 1) {
		t.Fatal("expected no items without ports")
	}
}
