package collector

import (
	"maps"
	"slices"
)

// collectIAMUserAccess writes the groups, policies and permissions boundary
// of each IAM user row, and one row for each group a user belongs to. A user
// or group whose policies could not be listed has them left out with a gap,
// and so does a user whose groups or permissions boundary could not be read. The group rows are left out when any user's
// groups could not be listed, since a group may be missing from them. A user
// IAM no longer has is in no group: AWS can answer with a credential report
// up to four hours old
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_getting-report.html).
func (c *Collector) collectIAMUserAccess(policies *iamPolicies, metrics *IAMMetrics, iamAt at) {
	names := map[string]bool{}
	unlisted := 0
	var groupsErr error
	for i := range metrics.Users {
		row, rowAt := &metrics.Users[i], iamAt.sub("users", i)
		row.IAMPolicies = c.policyRow(policies.user(row.UserName), rowAt)
		boundary := policies.boundaryOf(row.UserName)
		c.gaps.leaveOut(boundary.err, rowAt.p("permissions_boundary_arn"))
		row.PermissionsBoundaryARN = boundary.arn
		groups := policies.groupsOf(row.UserName)
		if groups.err != nil {
			c.gaps.leaveOut(groups.err, rowAt.p("groups"))
			if apiErrorCode(groups.err) == "NoSuchEntity" {
				continue
			}
			unlisted++
			if groupsErr == nil {
				groupsErr = groups.err
			}
			continue
		}
		row.Groups = sortedNames(groups.names)
		for _, name := range groups.names {
			names[name] = true
		}
	}
	if unlisted > 0 {
		c.gaps.partial(unlisted, groupsErr, iamAt.p("groups"))
		return
	}
	metrics.Groups = make([]IAMGroup, 0, len(names))
	for i, name := range slices.Sorted(maps.Keys(names)) {
		metrics.Groups = append(metrics.Groups, IAMGroup{
			GroupName:   name,
			IAMPolicies: c.policyRow(policies.group(name), iamAt.sub("groups", i)),
		})
	}
}

// policyRow is a user's or a group's own policies as its row lists them.
func (c *Collector) policyRow(set policySet, rowAt at) IAMPolicies {
	if set.err != nil {
		c.gaps.leaveOut(set.err, rowAt.p("attached_policy_arns"), rowAt.p("inline_policy_names"))
		return IAMPolicies{}
	}
	return IAMPolicies{AttachedPolicyARNs: sortedNames(set.attached), InlinePolicyNames: sortedNames(set.inline)}
}

// sortedNames returns names sorted, and an empty list for none, which the
// artifact writes as [].
func sortedNames(names []string) []string {
	sorted := append([]string{}, names...)
	slices.Sort(sorted)
	return sorted
}
