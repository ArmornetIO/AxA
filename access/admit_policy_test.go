package access

import "testing"

func TestAppPolicyAdmits(t *testing.T) {
	cases := []struct {
		name   string
		p      AppPolicy
		groups []string
		want   bool
	}{
		{"unset is every member", AppPolicy{}, nil, true},
		{"everyone", AppPolicy{Everyone: true, Users: []string{"bob"}}, nil, true},
		{"named", AppPolicy{Users: []string{"ann"}}, nil, true},
		{"group", AppPolicy{Users: []string{"bob"}, Groups: []string{"ops"}}, []string{"eng", "ops"}, true},
		{"outside", AppPolicy{Users: []string{"bob"}, Groups: []string{"ops"}}, []string{"eng"}, false},
	}
	for _, c := range cases {
		if got := c.p.Admits("ann", c.groups); got != c.want {
			t.Errorf("%s = %v", c.name, got)
		}
	}
}
