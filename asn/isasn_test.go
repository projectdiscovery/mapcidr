package asn

import "testing"

func TestIsASNRequiresDigits(t *testing.T) {
	for in, want := range map[string]bool{"AS15133": true, "as15133": true, "AS-1": false, "AS+5": false, "AS 5": false, "AS": false, "ASx": false, "AS1x": false, "AS99999999999999999999": false, "AS4294967295": true, "AS4294967296": false} {
		if got := IsASN(in); got != want {
			t.Errorf("IsASN(%q) = %v, want %v", in, got, want)
		}
	}
}
