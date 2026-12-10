package mapcidr

import "testing"

// Formats 3, 4, 7 and 10 only exist for IPv4. An IPv6 or unparsable input must
// be skipped for them instead of panicking on the missing IPv4 bytes.
func TestAlterIPIPv4OnlyFormatsSkipIPv6(t *testing.T) {
	for _, ip := range []string{"::1", "2001:db8::1", "not-an-ip"} {
		for _, format := range []string{"3", "4", "7", "10"} {
			func() {
				defer func() {
					if p := recover(); p != nil {
						t.Fatalf("AlterIP(%q, format %s) panicked: %v", ip, format, p)
					}
				}()
				if got := AlterIP(ip, []string{format}, 0, false); len(got) != 0 {
					t.Fatalf("AlterIP(%q, format %s) = %v, want nothing", ip, format, got)
				}
			}()
		}
	}
	if got := AlterIP("127.0.0.1", []string{"3"}, 0, false); len(got) != 1 {
		t.Fatalf("IPv4 octal lost: %v", got)
	}
	if got := AlterIP("127.0.0.1", []string{"10"}, 3, false); len(got) != 1 || got[0] != "127.000.000.001" {
		t.Fatalf("IPv4 zero padding lost: %v", got)
	}
}
