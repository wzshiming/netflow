package rule

import (
	"fmt"
	"strings"
	"testing"
)

// TestCheckReachable checks that Check refuses a rule an earlier one matches all the traffic of, and only such a rule.
func TestCheckReachable(t *testing.T) {
	for _, test := range []struct {
		rules []string
		// never is the number of the rule never reached, 0 for none.
		never int
	}{
		{[]string{"tcp", "tcp->443"}, 2},
		{[]string{"capture", "pass:udp->53"}, 2},
		{[]string{"udp->53", "udp"}, 0},
		{[]string{"tcp->443", "tcp"}, 0},
		{[]string{"tcp", "udp", "tcp->10.0.0.0/8"}, 3},
		{[]string{"tcp->1..100,101..200", "pass:tcp->50..150"}, 2},
		{[]string{"tcp->1..100,102..200", "pass:tcp->50..150"}, 0},
		{[]string{"tcp->80", "tcp->80..81"}, 0},
		{[]string{"pass->10.0.0.0/8", "tcp->10.1.0.0/16"}, 2},
		{[]string{"pass->10.1.0.0/16", "tcp->10.0.0.0/8"}, 0},
		{[]string{"pass->10.0.0.0/8", "tcp->10.1.0.0/16,@local"}, 0},
		{[]string{"pass->@local", "tcp->@local"}, 2},
		{[]string{"pass->@local", "tcp"}, 0},
		{[]string{"pass->0.0.0.0/0,::/0", "tcp"}, 0},
		{[]string{"pass<-10.0.0.0/8", "tcp"}, 0},
		{[]string{"pass<-10.0.0.0/8", "tcp<-10.1.0.0/16"}, 2},
		{[]string{"pass<-10.1.0.0/16", "tcp<-10.0.0.0/8"}, 0},
		{[]string{"pass", "tcp<-10.0.0.0/8"}, 2},
		{[]string{"pass<-1000..2000", "tcp<-1500"}, 2},
		{[]string{"pass<-1000..2000", "tcp<-1500,3000"}, 0},
		{[]string{"pass<-1000..2000", "tcp"}, 0},
		{[]string{"pass:tcp<-10.0.0.0/8:1000..2000", "a=tcp->192.0.2.0/24:443<-10.1.0.0/16:1500"}, 2},
		{[]string{"pass:tcp<-10.0.0.0/8:1000..2000", "a=tcp->192.0.2.0/24:443<-10.1.0.0/16"}, 0},
		{[]string{"pass<-@reserved", "tcp<-192.168.1.0/24"}, 2},
		{defaultRulesText(t), 0},
	} {
		var rules []Rule
		for _, s := range test.rules {
			r, err := Parse(s)
			if err != nil {
				t.Fatalf("Parse(%q): %v", s, err)
			}
			rules = append(rules, r)
		}
		err := Check(rules, nil)
		if test.never == 0 {
			if err != nil {
				t.Errorf("Check(%q) = %v, want nil", test.rules, err)
			}
			continue
		}
		if want := fmt.Sprintf("rule %d %q is never reached", test.never, test.rules[test.never-1]); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Check(%q) = %v, want an error with %s", test.rules, err, want)
		}
	}
}
