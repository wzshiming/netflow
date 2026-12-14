package flags_test

import (
	"errors"
	"flag"
	"net/netip"
	"strings"
	"testing"

	"github.com/wzshiming/netflow/flags"
)

func TestPrefixListDefaultsUntilAFlagSetsIt(t *testing.T) {
	defaults := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::/8")}
	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{"unset keeps the defaults", nil, "127.0.0.0/8,::/8"},
		{"a value replaces them", []string{"10.0.0.0/8"}, "10.0.0.0/8"},
		{"default adds them to others", []string{"default", "10.0.0.0/8"}, "127.0.0.0/8,::/8,10.0.0.0/8"},
		{"a comma-separated list", []string{"10.0.0.0/8, fd00::/8,default"}, "10.0.0.0/8,fd00::/8,127.0.0.0/8,::/8"},
		{"an address is a prefix of its own", []string{"10.0.0.1,fd00::1"}, "10.0.0.1/32,fd00::1/128"},
		{"an empty value alone leaves none", []string{""}, ""},
		{"an empty value adds nothing", []string{"", "10.0.0.0/8"}, "10.0.0.0/8"},
	} {
		p := flags.NewPrefixList(defaults)
		for _, v := range tc.values {
			if err := p.Set(v); err != nil {
				t.Fatalf("%s: Set(%q) = %v", tc.name, v, err)
			}
		}
		if got := p.String(); got != tc.want {
			t.Errorf("%s: after Set %q the list is %q, want %q", tc.name, tc.values, got, tc.want)
		}
		if p.IsSet() != (tc.values != nil) {
			t.Errorf("%s: IsSet = %t after Set %q", tc.name, p.IsSet(), tc.values)
		}
	}
	for _, v := range []string{"10.0.0.0/33", "example.com"} {
		if err := flags.NewPrefixList(nil).Set(v); err == nil {
			t.Errorf("Set(%q) = nil, want an error", v)
		}
	}
	var unset *flags.List[netip.Prefix]
	if unset.String() != "" {
		t.Error("String of a nil list is not empty")
	}
}

// Without Sep each value is one item, commas and all, and String separates the items with a space.
func TestListWithoutSepTakesEachValueWhole(t *testing.T) {
	l := &flags.List[string]{
		Defaults: []string{"a,b"},
		Parse: func(s string) (string, error) {
			if strings.HasPrefix(s, "!") {
				return "", errors.New("bad")
			}
			return s, nil
		},
	}
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.Var(l, "item", "")
	if err := fs.Parse([]string{"-item", " c,d ", "-item", "default", "-item", ""}); err != nil {
		t.Fatal(err)
	}
	if got, want := l.String(), "c,d a,b"; got != want {
		t.Errorf("String = %q, want %q", got, want)
	}
	if got := l.Values(); len(got) != 2 || got[0] != "c,d" || got[1] != "a,b" {
		t.Errorf("Values = %q, want [c,d a,b]", got)
	}
	if err := l.Set("!x"); err == nil {
		t.Error(`Set("!x") = nil, want the error of Parse`)
	}
}
