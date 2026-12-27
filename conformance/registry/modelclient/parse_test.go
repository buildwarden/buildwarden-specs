package modelclient

import (
	"slices"
	"testing"
)

// TestNumbers: the model client conforms, so it reads a driver file whose
// numbers no int or float64 holds, and takes 1.0 for 1.
func TestNumbers(t *testing.T) {
	c := &client{}
	es, err := c.parse([]byte(`{"registry_version": 1.0, "name": "finch", "later": 1e400, "entries": [{
		"name": "finch", "version": "0.1.0", "host": "linux/amd64", "guests": ["vm:linux/amd64"], "location": "finch",
		"spec_version": [1.0, 9223372036854775807, 9223372036854775808, 1e20], "later": {"n": -1e400}}]}`), "finch")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1", "9223372036854775807", "9223372036854775808", "100000000000000000000"}
	if len(es) != 1 || !slices.Equal(es[0].specVersion, want) {
		t.Errorf("the entries are %+v, and the spec_version wanted is %v", es, want)
	}
}

func TestVersionsRefused(t *testing.T) {
	for _, list := range []string{`[]`, `[0]`, `[-1]`, `[1.5]`, `[1e-400]`, `["1"]`, `[1, 1.0]`, `[9223372036854775808, 9.223372036854775808e18]`} {
		o, err := object([]byte(`{"v": ` + list + `}`))
		if err != nil {
			t.Fatal(err)
		}
		if vs, err := versions(o["v"]); err == nil {
			t.Errorf("%s is taken as %v", list, vs)
		}
	}
}

// TestMemberComparesIntegers: REG-28's comparison is of values, so 1.0 is
// equal to 1, and two integers that one float64 stands for are not equal.
func TestMemberComparesIntegers(t *testing.T) {
	text := func(list string) string {
		o, err := object([]byte(`{"spec_version": ` + list + `}`))
		if err != nil {
			t.Fatal(err)
		}
		return member(o, "spec_version")
	}
	if a, b := text(`[1, 2.0]`), text(`[1.0, 2]`); a != b {
		t.Errorf("%s and %s are not equal", a, b)
	}
	if a, b := text(`[9007199254740992]`), text(`[9007199254740993]`); a == b {
		t.Errorf("both are %s", a)
	}
}
