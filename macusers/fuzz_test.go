package macusers

import (
	"bytes"
	"testing"

	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
	"github.com/Get-Sybers/godaemonhunter/internal/proplist"
)

// FuzzParseByFamily: whatever the bytes, a user or group file gives one record
// that lists every attribute, or an error and no record.
func FuzzParseByFamily(f *testing.F) {
	policy := map[string]any{"creationTime": 1708527967.6681762, "failedLoginCount": 2, "failedLoginTimestamp": 1709000000, "passwordLastSetTime": 1709288298.372935}
	account := map[string]any{
		"name": []any{"gl", "georg"}, "uid": []any{"501"}, "gid": []any{"20"}, "home": []any{"/Users/gl"},
		"shell": []any{"/bin/bash"}, "realname": []any{"Georg L"}, "generateduid": []any{"4508EE9C-084B-4BA8-842E-4A2434933DDF"},
		"authentication_authority": []any{";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>", ";SecureToken;"},
		"ShadowHashData":           []any{[]byte{1, 2, 3}}, "IsHidden": []any{"1"}, "smb_sid": "S-1-5-21-1", "picture": "/x.tif",
		"accountPolicyData": []any{"not data", []byte("not a list"), parsertest.BinaryPlist(policy)},
	}
	f.Add(false, parsertest.BinaryPlist(account))
	f.Add(false, []byte(`<plist version="1.0"><dict><key>name</key><string>daemon</string><key>uid</key><integer>1</integer>`+
		`<key>accountPolicyData</key><data>PHBsaXN0PjxkaWN0PjxrZXk+Y3JlYXRpb25UaW1lPC9rZXk+PHJlYWw+MWUzMDA8L3JlYWw+PC9kaWN0PjwvcGxpc3Q+</data></dict></plist>`))
	f.Add(true, parsertest.BinaryPlist(map[string]any{
		"name": []any{"admin", "BUILTIN\\Administrators"}, "gid": []any{"80"}, "users": []any{"root", "gl"},
		"groupmembers": []any{"FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000"}, "realname": "Administrators",
	}))
	f.Add(true, parsertest.BinaryPlist(map[string]any{"name": []any{}}))

	f.Fuzz(func(t *testing.T, group bool, data []byte) {
		family := "account"
		if group {
			family = "group"
		}
		recs, err := parsertest.Records[userRecord](t, 2*parsertest.PlistText(len(data)), func(w *record.Writer) (int, error) {
			return parseByFamily(bytes.NewReader(data), family, w)
		})
		if err != nil {
			if len(recs) > 0 {
				t.Fatalf("%d records and the error %v", len(recs), err)
			}
			return
		}
		d, err := proplist.Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		if len(recs) != 1 || recs[0].RecordType != family || len(recs[0].Keys) != len(d) {
			t.Fatalf("%+v of a file with %d attributes", recs, len(d))
		}
	})
}
