package collector

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/aws/smithy-go"

	"github.com/locktivity/epack-collector-aws/internal/aws"
)

// userAccessFrom builds the user rows of users from client's answers.
func userAccessFrom(client iamPolicyClient, users ...string) (*Collector, IAMMetrics) {
	c := newTestCollector(Config{})
	var report aws.CredentialReport
	for _, name := range users {
		report.Users = append(report.Users, aws.CredentialReportUser{User: name})
	}
	metrics := IAMMetrics{Users: c.iamUsersFromReport(&report)}
	policies := newIAMPolicies(context.Background(), client, c.policiesWarn("111122223333"))
	policies.readAll(users)
	c.collectIAMUserAccess(policies, &metrics, accountAt(0).sub("iam"))
	return c, metrics
}

// Every user has its groups and its own policies listed, whether or not it
// can sign in, and each group with a member has one row, read once.
func TestCollectIAMUserAccess(t *testing.T) {
	client := &fakeAdminPolicies{
		user:        map[string][]string{"ana": {"arn:aws:iam::111122223333:policy/deploy", "arn:aws:iam::aws:policy/ReadOnlyAccess"}},
		userInline:  map[string][]string{"ana": {"office-network"}},
		groupsOf:    map[string][]string{"ana": {"ops", "developers"}, "ben": {"developers"}},
		group:       map[string][]string{"ops": {"arn:aws:iam::aws:policy/AdministratorAccess"}},
		groupInline: map[string][]string{"developers": {"write-logs", "read-queue"}},
		boundary:    map[string]string{"ben": kitBoundaryPolicy},
	}

	c, metrics := userAccessFrom(client, "ana", "ben", "cam")

	requireNoGaps(t, c)
	wantUsers := []IAMUser{
		{UserName: "ana", Groups: []string{"developers", "ops"}, IAMPolicies: IAMPolicies{
			AttachedPolicyARNs: []string{"arn:aws:iam::111122223333:policy/deploy", "arn:aws:iam::aws:policy/ReadOnlyAccess"}, InlinePolicyNames: []string{"office-network"}}},
		{UserName: "ben", Groups: []string{"developers"}, IAMPolicies: IAMPolicies{AttachedPolicyARNs: []string{}, InlinePolicyNames: []string{}}, PermissionsBoundaryARN: kitBoundaryPolicy},
		{UserName: "cam", Groups: []string{}, IAMPolicies: IAMPolicies{AttachedPolicyARNs: []string{}, InlinePolicyNames: []string{}}},
	}
	if !reflect.DeepEqual(metrics.Users, wantUsers) {
		t.Errorf("users = %+v, want %+v", metrics.Users, wantUsers)
	}
	wantGroups := []IAMGroup{
		{GroupName: "developers", IAMPolicies: IAMPolicies{AttachedPolicyARNs: []string{}, InlinePolicyNames: []string{"read-queue", "write-logs"}}},
		{GroupName: "ops", IAMPolicies: IAMPolicies{AttachedPolicyARNs: []string{"arn:aws:iam::aws:policy/AdministratorAccess"}, InlinePolicyNames: []string{}}},
	}
	if !reflect.DeepEqual(metrics.Groups, wantGroups) {
		t.Errorf("groups = %+v, want %+v", metrics.Groups, wantGroups)
	}
	if client.groupReads["developers"] != 1 {
		t.Errorf("developers was read %d times, want once", client.groupReads["developers"])
	}
}

// A user or group whose policies could not be listed keeps its row, with
// only its policies left out.
func TestCollectIAMUserAccess_PoliciesUnread(t *testing.T) {
	denied := errors.New("AccessDenied")
	client := &fakeAdminPolicies{
		groupsOf: map[string][]string{"ana": {"ops"}, "ben": {"developers"}},
		userErr:  map[string]error{"ana": denied},
		groupErr: map[string]error{"ops": denied},
	}

	c, metrics := userAccessFrom(client, "ana", "ben")

	want := []string{
		"/accounts/0/iam/groups/1/attached_policy_arns", "/accounts/0/iam/groups/1/inline_policy_names",
		"/accounts/0/iam/users/0/attached_policy_arns", "/accounts/0/iam/users/0/inline_policy_names",
	}
	requireGap(t, c, want...)
	if got := c.gaps.pointers(awsPath); len(got) != len(want) {
		t.Errorf("gaps = %v, want %v", got, want)
	}
	if got := metrics.Users[0]; got.AttachedPolicyARNs != nil || got.InlinePolicyNames != nil || !reflect.DeepEqual(got.Groups, []string{"ops"}) {
		t.Errorf("ana = %+v, want the group and no policies", got)
	}
	if len(metrics.Groups) != 2 || metrics.Groups[1].GroupName != "ops" || metrics.Groups[1].AttachedPolicyARNs != nil {
		t.Errorf("groups = %+v, want a row for ops with no policies", metrics.Groups)
	}
}

// When one user's groups could not be listed, a group may be missing, so the
// group rows are left out and the other users keep their groups.
func TestCollectIAMUserAccess_GroupsUnread(t *testing.T) {
	client := &fakeAdminPolicies{
		groupsOf:    map[string][]string{"ben": {"developers"}},
		groupsOfErr: map[string]error{"ana": errors.New("AccessDenied")},
	}

	c, metrics := userAccessFrom(client, "ana", "ben")

	requireGap(t, c, "/accounts/0/iam/groups", "/accounts/0/iam/users/0/groups")
	if metrics.Groups != nil || metrics.Users[0].Groups != nil {
		t.Errorf("groups = %+v and ana's %v, want neither", metrics.Groups, metrics.Users[0].Groups)
	}
	if !reflect.DeepEqual(metrics.Users[1].Groups, []string{"developers"}) {
		t.Errorf("ben's groups = %v, want developers", metrics.Users[1].Groups)
	}
}

// A user deleted since the credential report was made keeps its row with
// its groups and policies left out, and the group rows are still written.
func TestCollectIAMUserAccess_UserDeleted(t *testing.T) {
	gone := &smithy.GenericAPIError{Code: "NoSuchEntity", Message: "The user with name ana cannot be found."}
	client := &fakeAdminPolicies{
		groupsOf:    map[string][]string{"ben": {"developers"}},
		userErr:     map[string]error{"ana": gone},
		groupsOfErr: map[string]error{"ana": gone},
	}

	c, metrics := userAccessFrom(client, "ana", "ben")

	requireGap(t, c, "/accounts/0/iam/users/0/groups", "/accounts/0/iam/users/0/attached_policy_arns")
	if c.gaps.covered("/accounts/0/iam/groups") {
		t.Error("the group rows have a gap, want them written")
	}
	if len(metrics.Groups) != 1 || metrics.Groups[0].GroupName != "developers" {
		t.Errorf("groups = %+v, want developers", metrics.Groups)
	}
}

// When IAM lists every user and group in one call, only a user or group
// missing from its answer is read on its own.
func TestCollectIAMUserAccess_OneCall(t *testing.T) {
	client := &fakeAdminPolicies{
		access: &aws.IAMAccess{
			Users: []aws.IAMUserAccess{
				{UserName: "ana", Groups: []string{"ops"}, PermissionsBoundaryARN: kitBoundaryPolicy, IAMPolicySet: aws.IAMPolicySet{InlinePolicyNames: []string{"office-network"}}},
				{UserName: "outside-the-report", Groups: []string{"unlisted"}},
			},
			Groups: []aws.IAMGroupAccess{
				{GroupName: "ops", IAMPolicySet: aws.IAMPolicySet{AttachedPolicyARNs: []string{kitAdminARN}}},
				{GroupName: "unlisted"},
			},
		},
		groupsOf: map[string][]string{"ben": {"developers"}},
	}

	c, metrics := userAccessFrom(client, "ana", "ben")

	requireNoGaps(t, c)
	wantUsers := []IAMUser{
		{UserName: "ana", Groups: []string{"ops"}, PermissionsBoundaryARN: kitBoundaryPolicy, IAMPolicies: IAMPolicies{AttachedPolicyARNs: []string{}, InlinePolicyNames: []string{"office-network"}}},
		{UserName: "ben", Groups: []string{"developers"}, IAMPolicies: IAMPolicies{AttachedPolicyARNs: []string{}, InlinePolicyNames: []string{}}},
	}
	if !reflect.DeepEqual(metrics.Users, wantUsers) {
		t.Errorf("users = %+v, want %+v", metrics.Users, wantUsers)
	}
	wantGroups := []IAMGroup{
		{GroupName: "developers", IAMPolicies: IAMPolicies{AttachedPolicyARNs: []string{}, InlinePolicyNames: []string{}}},
		{GroupName: "ops", IAMPolicies: IAMPolicies{AttachedPolicyARNs: []string{kitAdminARN}, InlinePolicyNames: []string{}}},
	}
	if !reflect.DeepEqual(metrics.Groups, wantGroups) {
		t.Errorf("groups = %+v, want %+v", metrics.Groups, wantGroups)
	}
	if want := map[string]int{"ben": 1}; !reflect.DeepEqual(client.userReads, want) {
		t.Errorf("users read on their own = %v, want %v", client.userReads, want)
	}
	if want := map[string]int{"developers": 1}; !reflect.DeepEqual(client.groupReads, want) {
		t.Errorf("groups read on their own = %v, want %v", client.groupReads, want)
	}
}

// A user whose permissions boundary could not be read has only that left
// out.
func TestCollectIAMUserAccess_BoundaryUnread(t *testing.T) {
	client := &fakeAdminPolicies{boundaryErr: map[string]error{"ana": errors.New("AccessDenied")}}

	c, metrics := userAccessFrom(client, "ana", "ben")

	requireGap(t, c, "/accounts/0/iam/users/0/permissions_boundary_arn")
	if got := c.gaps.pointers(awsPath); len(got) != 1 {
		t.Errorf("gaps = %v, want ana's permissions boundary alone", got)
	}
	if metrics.Users[0].Groups == nil || metrics.Users[0].AttachedPolicyARNs == nil {
		t.Errorf("ana = %+v, want the groups and policies kept", metrics.Users[0])
	}
}
