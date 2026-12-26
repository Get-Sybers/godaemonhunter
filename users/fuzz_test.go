package users

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
)

// keyBlob is a public key of the shortest kind that sshd knows, all zeros.
var keyBlob = base64.StdEncoding.EncodeToString(append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 "), make([]byte, 32)...))

// hostTakes tells the lines the C library makes an entry of: LINE_PARSER in its
// pwd, grp and shadow. The fields behind those needed may be missing. sshd
// refuses a file with a line that is no directive.
var hostTakes = map[string]*regexp.Regexp{
	"passwd":      regexp.MustCompile(`^[^:]+:[^:]*:\d{1,9}:\d{1,9}(:|$)`),
	"group":       regexp.MustCompile(`^[^:]+:[^:]*:\d{1,9}(:|$)`),
	"shadow":      regexp.MustCompile(`^[^:]+:[^:]*:\d{0,9}:\d{0,9}:\d{1,9}(:\d{0,9}){0,4}$`),
	"sshd_config": regexp.MustCompile(``),
}

// FuzzParseFile: whatever the text, each line gives a record or is counted as
// malformed, and a line the host acts on gives a record that says what it does.
func FuzzParseFile(f *testing.F) {
	families := []string{"passwd", "master_passwd", "shadow", "group", "gshadow", "sudoers", "sshd_config", "authorized_keys", "known_hosts"}
	f.Add(uint8(0), "root:x:0:0:root:/root:/bin/bash\n# comment\nalice:x:1000:1000:Alice:/home/alice:/bin/zsh\r\n+::::::\nshort:x:0:0\n")
	f.Add(uint8(1), "root:*:0:0::0:9999999999:Charlie &:/root:/bin/csh\nnobody:*:-2:-2::0:0:Unprivileged User:/var/empty:/usr/bin/false\n")
	f.Add(uint8(2), "alice:$y$j9T$abc$def:20454:0:99999:7:::\nlocked:!:20000::::::\nold:x:1:2:3\nodd:x:99999999999999:0:0:::99999999999:\n")
	f.Add(uint8(3), "sudo:x:27:alice, bob\nwheel:x:10:\nshort:x:0\n")
	f.Add(uint8(4), "sudo:!:root:alice,bob\n")
	f.Add(uint8(5), "# comment\nDefaults env_reset\nUser_Alias ADMINS = alice, \\\n\tbob\n%sudo ALL=(ALL:ALL) ALL\n"+
		"alice ALL=(root) NOPASSWD: SETENV: /usr/bin/id, /bin/true\n#1000 ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n@include x\nbob ALL = ALL \\")
	f.Add(uint8(6), "Port 22\nPermitRootLogin\tyes\nUsePAM=no\n# \\\nMatch User git\nPasswordAuthentication no\n")
	f.Add(uint8(7), "command=\"/usr/bin/rrsync /backup\",no-pty ssh-ed25519 "+keyBlob+" backup@host\nssh-ed25519 "+keyBlob+"\nssh-rsa\n")
	f.Add(uint8(8), "|1|hash|morehash ssh-ed25519 "+keyBlob+"\n@revoked badhost ssh-ed25519 "+keyBlob+" old key\nhost ssh-rsa\n")

	f.Fuzz(func(t *testing.T, which uint8, text string) {
		if len(text) > parsertest.MaxText {
			return
		}
		family := families[int(which)%len(families)]
		malformed := 0
		recs, err := parsertest.Records[userRecord](t, 4*maxContext*(len(text)+1), func(w *record.Writer) (int, error) {
			malformed = 0
			return parseFile(strings.NewReader(text), family, w, func(_ string, args ...interface{}) { malformed = args[0].(int) })
		})
		if err != nil && len(recs) > 0 {
			t.Fatalf("%d records and the error %v", len(recs), err)
		}
		if family == "sudoers" {
			sudoers(t, text, recs)
			return
		}
		meant, left := 0, recs
		for i, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || line[0] == '#' {
				continue
			}
			meant++
			taken := hostTakes[family] != nil && hostTakes[family].MatchString(line)
			if len(left) == 0 || left[0].Line != i+1 {
				if taken {
					t.Fatalf("no record for line %d, %q", i+1, line)
				}
				continue
			}
			rec, line := left[0], parsertest.Text(line)
			left = left[1:]
			switch family {
			case "passwd":
				if taken && (rec.Username != strings.SplitN(line, ":", 2)[0] || rec.UID == nil || rec.GID == nil) {
					t.Fatalf("%+v from %q", rec, line)
				}
			case "sshd_config":
				if !strings.HasSuffix(line, rec.Value) || strings.ContainsAny(rec.Keyword, " \t=") && !strings.Contains(line, `"`) {
					t.Fatalf("keyword %q, value %q from %q", rec.Keyword, rec.Value, line)
				}
			}
		}
		if len(left) > 0 || err == nil && len(recs)+malformed != meant {
			t.Fatalf("%d lines, %d records and %d malformed", meant, len(recs), malformed)
		}
	})
}

var noComment = regexp.MustCompile(`^#(include|-?\d)`)

// sudoers holds the records of a sudoers file to its text: every word is in a
// record, but for comments. A comment ends with its line, whatever it ends in,
// and "#" with a number is a user id.
func sudoers(t *testing.T, text string, recs []userRecord) {
	t.Helper()
	var want, got []string
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' && !noComment.MatchString(line) {
			continue
		}
		if n := len(line) - len(strings.TrimRight(line, `\`)); n%2 == 1 {
			line = line[:len(line)-1]
		}
		want = append(want, strings.Fields(parsertest.Text(line))...)
	}
	for _, rec := range recs {
		got = append(got, strings.Fields(rec.Raw)...)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("records say %q, the file %q", got, want)
	}
}

// FuzzAuthorizedKey: a key sshd accepts gives a record, whatever its options
// and its comment hold.
func FuzzAuthorizedKey(f *testing.F) {
	f.Add("/usr/bin/rrsync /backup", "backup@host")
	f.Add(`sh -c "id; date"`, "")
	f.Add("", `a "comment" with 'quotes`)
	f.Fuzz(func(t *testing.T, command, comment string) {
		if strings.ContainsAny(command+comment, "\r\n") || strings.HasSuffix(command, `\`) || len(command)+len(comment) > parsertest.MaxText/4 {
			return // not in one line, or the backslash would escape the closing quote
		}
		comment = strings.Join(strings.Fields(comment), " ")
		options := `command="` + strings.ReplaceAll(command, `"`, `\"`) + `",no-pty`
		line := options + " \t ssh-ed25519 " + keyBlob + " " + comment
		recs, err := parsertest.Records[userRecord](t, 64*len(line), func(w *record.Writer) (int, error) {
			return parseFile(strings.NewReader(line+"\n"), "authorized_keys", w, func(string, ...interface{}) {})
		})
		if err != nil || len(recs) != 1 {
			t.Fatalf("%d records, %v, of %q", len(recs), err, line)
		}
		if rec := recs[0]; rec.Options != parsertest.Text(options) || rec.KeyType != "ssh-ed25519" || rec.Fingerprint != sshKeyFingerprint(keyBlob) ||
			strings.Join(strings.Fields(rec.Comment), " ") != parsertest.Text(comment) {
			t.Fatalf("%+v of %q", rec, line)
		}
	})
}
