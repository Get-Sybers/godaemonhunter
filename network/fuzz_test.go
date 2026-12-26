package network

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
)

func parseText(t *testing.T, family, text string) ([]netRecord, error) {
	t.Helper()
	if len(text) > parsertest.MaxText {
		t.Skip()
	}
	return parsertest.Records[netRecord](t, 1024*(len(text)+1), func(w *record.Writer) (int, error) {
		return parseByFamily(strings.NewReader(text), family, w)
	})
}

// FuzzLines: whatever the text, the records of a file of lines say word for
// word what its lines say, but for comments.
func FuzzLines(f *testing.F) {
	families := []struct {
		name   string
		line   func(line string) string // what the host reads of a line
		record func(r netRecord) string
	}{
		{"hosts", func(line string) string {
			line, _, _ = strings.Cut(line, "#")
			return line
		}, func(r netRecord) string { return r.IPAddress + " " + strings.Join(r.Hostnames, " ") }},
		{"resolv", func(line string) string {
			if strings.HasPrefix(line, ";") {
				return ""
			}
			return line
		}, func(r netRecord) string { return r.Directive + " " + r.Value }},
		{"nsswitch", func(line string) string { // the C library does without the colon too
			i := strings.IndexAny(line, " \t:")
			if i < 1 {
				return ""
			}
			return line[:i] + " " + strings.TrimLeft(line[i:], " \t:")
		}, func(r netRecord) string { return r.Database + " " + strings.Join(r.Sources, " ") }},
		{"tcpwrappers", func(line string) string {
			if (len(line)-len(strings.TrimRight(line, `\`)))%2 == 1 {
				line = line[:len(line)-1] // goes on in the next line
			}
			return line
		}, func(r netRecord) string { return r.Raw }},
		{"iptables", func(line string) string {
			if line == "COMMIT" || strings.HasPrefix(line, "*") {
				return ""
			}
			if chain, ok := strings.CutPrefix(line, ":"); ok {
				part := strings.Fields(chain)
				return strings.Join(part[:min(2, len(part))], " ")
			}
			return line
		}, func(r netRecord) string {
			if r.RecordType == "iptables_chain" {
				return r.Chain + " " + r.Policy
			}
			return r.Rule
		}},
	}
	f.Add(uint8(0), "127.0.0.1 localhost\r\n192.0.2.10\tintranet.example intranet # portal\n#\n::1\n")
	f.Add(uint8(1), "nameserver 192.0.2.53\nnameserver\t192.0.2.54\n; note\nsearch a.example  b.example\ndomain\n")
	f.Add(uint8(2), "passwd: files systemd\nhosts : files dns [NOTFOUND=return]\nshadow files\n")
	f.Add(uint8(3), "# note\nsshd : 192.0.2.0/24 \\\n 198.51.100.0/24 : allow\nALL : ALL : spawn (echo a:b)\nno colon \\")
	f.Add(uint8(4), "# note\n*filter\n:INPUT DROP [0:0]\n-A INPUT -i lo -j ACCEPT\nCOMMIT\n*nat\n:\n-I\n")

	f.Fuzz(func(t *testing.T, which uint8, text string) {
		family := families[int(which)%len(families)]
		recs, err := parseText(t, family.name, text)
		if err != nil {
			t.Fatal(err)
		}
		var got, want []string
		for _, r := range recs {
			if strings.ContainsAny(r.Directive+r.Database, " \t") {
				t.Fatalf("a name with white space in %+v", r)
			}
			got = append(got, strings.Fields(family.record(r))...)
		}
		for line := range strings.SplitSeq(parsertest.Text(text), "\n") {
			if line = strings.TrimSpace(line); !strings.HasPrefix(line, "#") {
				want = append(want, strings.Fields(family.line(line))...)
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("the records say %q, the lines %q", got, want)
		}
	})
}

// FuzzProfile: every option set in a profile is in its record, one that is set
// more than once with all its values: the host acts on each of them.
func FuzzProfile(f *testing.F) {
	f.Add(uint8(0), "address 192.0.2.20/24\npost-up /bin/a\npost-up /bin/b --flag\nhostname x")
	f.Add(uint8(1), "Address 192.0.2.20/24\nAddress 192.0.2.21/24\nDNS 192.0.2.53")
	f.Add(uint8(2), "method auto\naddress1 192.0.2.20/24,192.0.2.1")
	f.Fuzz(func(t *testing.T, which uint8, options string) {
		if len(options) > parsertest.MaxText/4 {
			return
		}
		family := []string{"interfaces", "networkd", "nmconnection"}[which%3]
		head, option, prefix := "iface eth0 inet static\n", "\t%s %s\n", ""
		if family != "interfaces" {
			head, option, prefix = "[S]\n", "%s = %s\n", "S."
		}
		var file strings.Builder
		file.WriteString(head)
		want := map[string][]string{}
		for line := range strings.SplitSeq(strings.ToValidUTF8(options, "?"), "\n") {
			k, v, _ := strings.Cut(strings.Join(strings.Fields(line), " "), " ")
			if v == "" || strings.ContainsAny(k, "=#;[") || strings.HasSuffix(v, `\`) ||
				slices.Contains([]string{"iface", "auto", "allow-hotplug", "source", "source-directory", "mapping"}, k) {
				continue // not an option
			}
			fmt.Fprintf(&file, option, k, v)
			want[prefix+k] = append(want[prefix+k], v)
		}
		recs, err := parseText(t, family, file.String())
		if err != nil || len(recs) != 1 {
			t.Fatalf("%d records, %v, of\n%s", len(recs), err, file.String())
		}
		got := map[string][]string{}
		for k, v := range recs[0].Fields {
			got[k] = strings.Split(v, "\n")
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("options %q, want %q, of\n%s", got, want, file.String())
		}
	})
}

// FuzzParseByFamily: whatever the text, a profile gives one record or an error,
// and a configuration this tool does not take apart comes out as it is.
func FuzzParseByFamily(f *testing.F) {
	families := []string{"interfaces", "networkd", "nmconnection", "netplan", "nftables"}
	f.Add(uint8(0), "auto eth0\niface eth0 inet static\n    post-up /bin/b \\\n  --flag\niface eth1 inet dhcp\n    # note \\\n    hostname x\nsource /etc/x/*\n")
	f.Add(uint8(1), "[Match]\nName=eth0\n[Network]\nAddress=192.0.2.20/24\nDNS=192.0.2.53 \\\n; note\n 192.0.2.54\n")
	f.Add(uint8(2), "[connection]\nid=Office WiFi\ntype=wifi\nuuid=8a2f0000-1111-2222-3333-444455556666\n[wifi]\nssid=OfficeNet\n[ipv4]\nmethod=auto\nx\n")
	f.Add(uint8(3), "network:\n  version: 2\n")
	f.Fuzz(func(t *testing.T, which uint8, text string) {
		family := families[int(which)%len(families)]
		recs, err := parseText(t, family, text)
		switch family {
		case "interfaces":
			if err != nil {
				t.Fatal(err)
			}
		case "networkd", "nmconnection":
			if (err == nil) != (len(recs) == 1) {
				t.Fatalf("%d records and the error %v", len(recs), err)
			}
		default:
			if err != nil || len(recs) != 1 || recs[0].Config != parsertest.Text(text) {
				t.Fatalf("%+v, %v", recs, err)
			}
		}
	})
}
