package ctl

import (
	"slices"
	"strings"
	"testing"

	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
)

// FuzzParseByFamily: whatever the text, the records of a file say word for word
// what the host reads in its lines.
func FuzzParseByFamily(f *testing.F) {
	raw := func(r ctlRecord) string { return r.Raw }
	whole := func(line string) string { return line }
	uncommented := func(line string) string { // a comment starts anywhere in the loader's files
		line, _, _ = strings.Cut(line, "#")
		return line
	}
	families := []struct {
		name   string
		line   func(line string) string
		record func(r ctlRecord) string
	}{
		{"sysctl", whole, raw},
		{"modules_load", whole, func(r ctlRecord) string {
			if r.Raw != "" {
				return r.Raw
			}
			return r.Module
		}},
		{"modprobe", func(line string) string {
			if (len(line)-len(strings.TrimRight(line, `\`)))%2 == 1 {
				line = line[:len(line)-1] // goes on in the next line
			}
			return line
		}, raw},
		{"ld_preload", func(line string) string {
			return strings.ReplaceAll(uncommented(line), ":", " ")
		}, func(r ctlRecord) string { return r.Library }},
		{"ld_conf", uncommented, func(r ctlRecord) string {
			if r.Include != "" {
				return "include " + r.Include
			}
			if strings.HasPrefix(r.Path, "include ") || strings.HasPrefix(r.Path, "include\t") {
				return "taken for a path: " + r.Path
			}
			return r.Path
		}},
	}
	f.Add(uint8(0), "# comment\n; comment\nnet.ipv4.ip_forward = 1\nkernel.yama.ptrace_scope=0\r\n-net.core.bpf_jit_enable = 2\nno value\n")
	f.Add(uint8(1), "br_netfilter\nloop max_loop=8\n")
	f.Add(uint8(2), "blacklist pcspkr\noptions snd_hda_intel power_save=1  model=x\nInstall examplemod \\\n/bin/true\nalias\nunknown word \\")
	f.Add(uint8(3), "/usr/lib/libexample.so\t/opt/lib/libother.so:/lib/third.so # why\n#none\n/lib/fourth.so#\n")
	f.Add(uint8(4), "include /etc/ld.so.conf.d/*.conf\ninclude\t/etc/x.conf\n/opt/custom/lib # why\n#\n")

	f.Fuzz(func(t *testing.T, which uint8, text string) {
		if len(text) > parsertest.MaxText {
			return
		}
		family := families[int(which)%len(families)]
		recs, err := parsertest.Records[ctlRecord](t, 128*(len(text)+1), func(w *record.Writer) (int, error) {
			return parseByFamily(strings.NewReader(text), family.name, "admin", w)
		})
		if err != nil {
			t.Fatal(err)
		}
		var got, want []string
		for _, r := range recs {
			got = append(got, strings.Fields(family.record(r))...)
		}
		for line := range strings.SplitSeq(parsertest.Text(text), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "#") && (!strings.HasPrefix(line, ";") || family.name == "ld_preload") {
				want = append(want, strings.Fields(family.line(line))...)
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("the records say %q, the lines %q", got, want)
		}
	})
}
