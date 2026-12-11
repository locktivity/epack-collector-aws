package aws

import (
	"strings"
	"testing"
)

func TestMissingFieldJSON(t *testing.T) {
	fields := []string{"/services/*/desiredCount", "/services/*/deployment/rollback"}
	cases := []struct {
		name, body, want string
	}{
		{"every service holds them", `{"services":[{"desiredCount":2,"deployment":{"rollback":true}},{"desiredCount":0,"deployment":{"rollback":false}}]}`, ""},
		{"one service leaves one out", `{"services":[{"desiredCount":2,"deployment":{"rollback":true}},{"deployment":{"rollback":true}}]}`, "/services/*/desiredCount"},
		{"a null counts as missing", `{"services":[{"desiredCount":null,"deployment":{"rollback":true}}]}`, "/services/*/desiredCount"},
		{"a nested field left out", `{"services":[{"desiredCount":1,"deployment":{}}]}`, "/services/*/deployment/rollback"},
		{"a parent left out is not checked", `{"services":[{"desiredCount":1}]}`, ""},
		{"no services", `{"services":[]}`, ""},
		{"no list", `{}`, ""},
	}
	for _, c := range cases {
		if got := missingField([]byte(c.body), fields); got != c.want {
			t.Errorf("%s: missingField = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestMissingFieldXML(t *testing.T) {
	fields := []string{"/DescribeVpcsResponse/vpcSet/item/isDefault"}
	ok := `<DescribeVpcsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><vpcSet><item><vpcId>vpc-1</vpcId><isDefault>true</isDefault></item><item><vpcId>vpc-2</vpcId><isDefault>false</isDefault></item></vpcSet></DescribeVpcsResponse>`
	if got := missingField([]byte(ok), fields); got != "" {
		t.Errorf("every item holds isDefault: missingField = %q", got)
	}
	missing := strings.Replace(ok, "<isDefault>false</isDefault>", "", 1)
	if got := missingField([]byte(missing), fields); got != fields[0] {
		t.Errorf("an item without isDefault: missingField = %q, want %q", got, fields[0])
	}
	empty := `<DescribeVpcsResponse><vpcSet/></DescribeVpcsResponse>`
	if got := missingField([]byte(empty), fields); got != "" {
		t.Errorf("no VPCs: missingField = %q", got)
	}
}

func TestRequiredFieldsAreNamedOperations(t *testing.T) {
	for op, fields := range RequiredFields() {
		if !strings.HasPrefix(op, "aws.") || strings.Count(op, ".") != 2 {
			t.Errorf("%s is not an operation name such as aws.ecs.DescribeServices", op)
		}
		for _, f := range fields {
			if !strings.HasPrefix(f, "/") {
				t.Errorf("%s: %s is not a pattern such as /services/*/desiredCount", op, f)
			}
		}
	}
}
