package host

import (
	"slices"
	"strings"
	"testing"

	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
)

// FuzzParseByFamily: whatever the text, a file that says one thing gives one
// record or an error, and a table gives its lines word for word.
func FuzzParseByFamily(f *testing.F) {
	families := []string{"os_release", "lsb_release", "locale", "hostname", "machine_id", "timezone", "localtime", "fstab", "crypttab"}
	f.Add(uint8(0), "NAME=\"Debian GNU/Linux\"\nID=debian\n# note\nVERSION_ID='13'\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nHOME_URL=x\nno pair\n")
	f.Add(uint8(1), "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=jammy\nDISTRIB_DESCRIPTION=\"Ubuntu 22.04.2 LTS\"\n")
	f.Add(uint8(2), "LANG=en_US.UTF-8\nLC_TIME=C\n")
	f.Add(uint8(3), "# note\n\nweb01.internal.example\nmore\n")
	f.Add(uint8(4), "0123456789abcdef0123456789abcdef\n")
	f.Add(uint8(5), "Europe/Berlin\n")
	f.Add(uint8(6), "TZif2"+strings.Repeat("\x00", 60)+"\nCET-1CEST,M3.5.0,M10.5.0/3\n")
	f.Add(uint8(6), "/var/db/timezone/zoneinfo/Europe/Tallinn")
	f.Add(uint8(7), "# note\nUUID=9f8e7d6c-1a2b-3c4d-5e6f-708192a3b4c5 / ext4 errors=remount-ro 0 1\nLABEL=data\t/data xfs\nPARTUUID=1 /a\n"+
		"PARTLABEL=x /b\n/dev/disk/by-uuid/1 /c\n/dev/disk/by-label/x /d\n/dev/sda1 /e\nhost:/x /f\ntmpfs /g\nalone\n")
	f.Add(uint8(8), "cryptroot UUID=00112233-4455-6677-8899-aabbccddeeff none luks,discard\nswap /dev/sdb2 /dev/urandom swap\ndata LABEL=x -\nalone\n")

	f.Fuzz(func(t *testing.T, which uint8, text string) {
		if len(text) > parsertest.MaxText {
			return
		}
		family := families[int(which)%len(families)]
		recs, err := parsertest.Records[hostRecord](t, 128*(len(text)+2), func(w *record.Writer) (int, error) {
			return parseByFamily(strings.NewReader(text), family, w)
		})
		if family != "fstab" && family != "crypttab" {
			if (err == nil) != (len(recs) == 1) {
				t.Fatalf("%d records and the error %v", len(recs), err)
			}
			for _, r := range recs {
				for _, v := range []string{r.Name, r.VersionID, r.PrettyName, r.Lang, r.Hostname, r.MachineID, r.Timezone, r.PosixTZ} {
					if !strings.Contains(parsertest.Text(text), v) {
						t.Fatalf("%q is not in the file", v)
					}
				}
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(parsertest.Text(text), "\n") {
			want := strings.Fields(line)
			if len(want) == 0 || strings.HasPrefix(want[0], "#") {
				continue
			}
			if len(recs) == 0 || recs[0].Line != i+1 {
				t.Fatalf("no record for line %d, %q", i+1, line)
			}
			r := recs[0]
			recs = recs[1:]
			got := strings.Fields(strings.Join([]string{r.Raw, r.MapperName, r.Device, r.KeyFile, r.MountPoint, r.FSType, r.Options, r.Dump, r.Pass}, " "))
			if family == "crypttab" {
				want = want[:min(len(want), 4)]
				if len(want) > 2 && (want[2] == "none" || want[2] == "-") {
					want = slices.Delete(want, 2, 3)
				}
			} else {
				want = want[:min(len(want), 6)]
			}
			if !slices.Equal(got, want) {
				t.Fatalf("%q from %q", got, line)
			}
			if !strings.HasSuffix(r.Device, r.UUID+r.Label) || r.Device != "" && r.SpecType == "" {
				t.Fatalf("device %q: %q, uuid %q, label %q", r.Device, r.SpecType, r.UUID, r.Label)
			}
		}
		if len(recs) > 0 {
			t.Fatalf("%d records too many: %+v", len(recs), recs[0])
		}
	})
}
