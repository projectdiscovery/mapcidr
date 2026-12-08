package mapcidr

import (
	"net"
	"testing"
)

func TestSplitNNegativeDoesNotPanic(t *testing.T) {
	_, ipnet, _ := net.ParseCIDR("10.0.0.0/30")
	got, err := SplitIPNetIntoN(ipnet, -3)
	if err != nil || len(got) != 1 {
		t.Fatalf("got %v, %v; want the unsplit range", got, err)
	}
}
