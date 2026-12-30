package aws

import (
	"context"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/locktivity/epack/componentsdk"
)

const iamAccessPage1 = `<UserDetailList>
<member><GroupList><member>ops</member></GroupList><AttachedManagedPolicies/><UserId>AIDAKITANA</UserId><Path>/</Path><UserName>ana</UserName>
<Arn>arn:aws:iam::111122223333:user/ana</Arn><CreateDate>2024-01-01T00:00:00Z</CreateDate></member>
<member><GroupList/><AttachedManagedPolicies><member><PolicyName>deploy</PolicyName><PolicyArn>arn:aws:iam::111122223333:policy/deploy</PolicyArn></member></AttachedManagedPolicies>
<UserPolicyList><member><PolicyName>office-network</PolicyName><PolicyDocument>%7B%7D</PolicyDocument></member></UserPolicyList>
<PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType><PermissionsBoundaryArn>arn:aws:iam::111122223333:policy/limit</PermissionsBoundaryArn></PermissionsBoundary>
<UserId>AIDAKITBEN</UserId><Path>/</Path><UserName>ben</UserName><Arn>arn:aws:iam::111122223333:user/ben</Arn><CreateDate>2024-01-01T00:00:00Z</CreateDate></member>
</UserDetailList><GroupDetailList/><IsTruncated>true</IsTruncated><Marker>page-2</Marker>`

const iamAccessPage2 = `<UserDetailList/><GroupDetailList>
<member><AttachedManagedPolicies><member><PolicyName>AdministratorAccess</PolicyName><PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn></member></AttachedManagedPolicies>
<GroupPolicyList><member><PolicyName>needs-mfa</PolicyName><PolicyDocument>%7B%7D</PolicyDocument></member></GroupPolicyList>
<GroupId>AGPAKITOPS</GroupId><Path>/</Path><GroupName>ops</GroupName><Arn>arn:aws:iam::111122223333:group/ops</Arn><CreateDate>2024-01-01T00:00:00Z</CreateDate></member>
</GroupDetailList><IsTruncated>false</IsTruncated>`

func iamAccessAnswer(result string) string {
	return `<GetAccountAuthorizationDetailsResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetAccountAuthorizationDetailsResult>` + result +
		`</GetAccountAuthorizationDetailsResult><ResponseMetadata><RequestId>kit</RequestId></ResponseMetadata></GetAccountAuthorizationDetailsResponse>`
}

// iamAccessClient answers with page1, then page2, through the collector's
// own checks of an answer, and keeps each request.
func iamAccessClient(page1, page2 string, requests *[]url.Values) *AWSClient {
	client := testClient(func(_ *http.Request, body string) (string, string) {
		form, err := url.ParseQuery(body)
		if err != nil {
			return "text/plain", err.Error()
		}
		*requests = append(*requests, form)
		if form.Get("Marker") == "page-2" {
			return "text/xml", iamAccessAnswer(page2)
		}
		return "text/xml", iamAccessAnswer(page1)
	})
	useTransport(&client.cfg, client.cfg.HTTPClient.(*http.Client))
	return client
}

// Every page of users and groups is read, asking for only those two. A user
// with no inline policy or permissions boundary has neither element.
func TestListIAMAccess(t *testing.T) {
	var requests []url.Values
	access, err := iamAccessClient(iamAccessPage1, iamAccessPage2, &requests).ListIAMAccess(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := &IAMAccess{
		Users: []IAMUserAccess{
			{UserName: "ana", Groups: []string{"ops"}},
			{UserName: "ben", Groups: []string{}, PermissionsBoundaryARN: "arn:aws:iam::111122223333:policy/limit", IAMPolicySet: IAMPolicySet{
				AttachedPolicyARNs: []string{"arn:aws:iam::111122223333:policy/deploy"}, InlinePolicyNames: []string{"office-network"}}},
		},
		Groups: []IAMGroupAccess{{GroupName: "ops", IAMPolicySet: IAMPolicySet{
			AttachedPolicyARNs: []string{"arn:aws:iam::aws:policy/AdministratorAccess"}, InlinePolicyNames: []string{"needs-mfa"}}}},
	}
	if !reflect.DeepEqual(access, want) {
		t.Errorf("access = %+v, want %+v", access, want)
	}
	if len(requests) != 2 {
		t.Fatalf("made %d calls, want one for each page", len(requests))
	}
	for i, r := range requests {
		if r.Get("Filter.member.1") != "User" || r.Get("Filter.member.2") != "Group" || r.Has("Filter.member.3") || r.Get("MaxItems") != "1000" {
			t.Errorf("request %d = %v, want users and groups, 1000 to a page", i, r)
		}
	}
}

// An answer without a field AWS always sends is an error, so a user is never
// taken to have no groups or policies because the answer left them out.
func TestListIAMAccess_FieldMissing(t *testing.T) {
	for _, tc := range []struct{ name, old, new string }{
		{"the users", "UserDetailList>", "Dropped>"},
		{"a user's name", "<UserName>ana</UserName>", ""},
		{"a user's groups", "<GroupList><member>ops</member></GroupList>", ""},
		{"a user's attached policies", "<AttachedManagedPolicies/>", ""},
		{"an attached policy's ARN", "<PolicyArn>arn:aws:iam::111122223333:policy/deploy</PolicyArn>", ""},
		{"an inline policy's name", "<PolicyName>office-network</PolicyName>", ""},
		{"a permissions boundary's ARN", "<PermissionsBoundaryArn>arn:aws:iam::111122223333:policy/limit</PermissionsBoundaryArn>", ""},
		{"the groups", "<GroupDetailList/>", ""},
		{"whether there are more pages", "<IsTruncated>true</IsTruncated>", ""},
		{"a group's name", "<GroupName>ops</GroupName>", ""},
		{"a group's inline policies", "GroupPolicyList>", "Dropped>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page1, page2 := strings.ReplaceAll(iamAccessPage1, tc.old, tc.new), iamAccessPage2
			if page1 == iamAccessPage1 {
				page2 = strings.ReplaceAll(iamAccessPage2, tc.old, tc.new)
			}
			if page1 == iamAccessPage1 && page2 == iamAccessPage2 {
				t.Fatalf("neither page holds %q", tc.old)
			}
			var requests []url.Values
			access, err := iamAccessClient(page1, page2, &requests).ListIAMAccess(context.Background())
			if componentsdk.Classify(err) != componentsdk.CodeInvalidResponse {
				t.Errorf("access = %+v, err = %v, want an invalid response", access, err)
			}
		})
	}
}
