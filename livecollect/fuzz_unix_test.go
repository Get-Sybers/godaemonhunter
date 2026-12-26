//go:build unix

package livecollect

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// FuzzStage: whatever stands in the live root, the stage holds every file of
// the collected trees under its own name and as it is, and one manifest row for
// each. Nothing outside the root gets into it, wherever a link points, and what
// else is in the work directory stays.
func FuzzStage(f *testing.F) {
	// The places a tree is made of: files that are collected, and others.
	collected := strings.Fields(`etc/passwd etc/aaa etc/cron.d etc/cron.d/job etc/localtime etc/os-release var/log/auth.log var/log/journal/m/x.journal
		home/alice/.bash_history home/alice/.ssh/authorized_keys home/bob/.config/systemd/user root/.zsh_history
		usr/lib/systemd usr/lib/systemd/system/x.service lib/systemd run/systemd/x.mount`)
	places := slices.Concat(collected, strings.Fields(`home/alice home/alice/.ssh lib tmp/x proc/1/environ usr/lib/os-release`))
	const file, directory, link, hardLink, pipe = 0, 1, 2, 3, 4
	at := func(place string) byte {
		for i, p := range places {
			if p == place {
				return byte(i)
			}
		}
		panic(place)
	}
	f.Add("web01", []byte{file, at("etc/passwd"), 0, link, at("etc/localtime"), 200, link, at("etc/os-release"), at("usr/lib/os-release"), file, at("usr/lib/os-release"), 0})
	f.Add("..", []byte{link, at("home/bob/.config/systemd/user"), 255, link, at("home/alice/.bash_history"), 254, link, at("home/alice/.ssh"), at("etc/cron.d")})
	f.Add("x", []byte{file, at("etc/passwd"), 0, link, at("etc/aaa"), at("etc/passwd"), hardLink, at("etc/cron.d"), 0})
	f.Add("y", []byte{link, at("home/alice"), 255, pipe, at("root/.zsh_history"), 0})
	f.Add("a/b c", []byte{file, at("usr/lib/systemd/system/x.service"), 0, link, at("lib"), 253, hardLink, at("etc/passwd"), 0, pipe, at("var/log/auth.log"), 0, file, at("tmp/x"), 0})

	f.Fuzz(func(t *testing.T, item string, ops []byte) {
		if len(item) > 64 {
			return // no host name is longer
		}
		dir, err := filepath.EvalSymlinks(t.TempDir()) // a Mac's is behind a link
		if err != nil {
			t.Fatal(err)
		}
		root, outside, work := filepath.Join(dir, "root"), filepath.Join(dir, "outside"), filepath.Join(dir, "work")
		for _, rel := range []string{"file", ".bash_history", ".ssh/authorized_keys", "authorized_keys", "job", "systemd/x.service", "system/x.service"} {
			mk(t, filepath.Join(outside, rel), "OUTSIDE")
		}
		mk(t, filepath.Join(work, "kept"), "KEPT")
		mk(t, filepath.Join(root, "etc/hostname"), "/etc/hostname")
		for n := 0; len(ops) >= 3 && n < 12; n, ops = n+1, ops[3:] {
			rel := places[int(ops[1])%len(places)]
			p := filepath.Join(root, rel)
			if os.MkdirAll(filepath.Dir(p), 0o755) != nil {
				continue // a file or a link already stands in the way
			}
			switch ops[0] % 5 {
			case file:
				if _, err := os.Lstat(p); err != nil {
					_ = os.WriteFile(p, []byte("/"+rel), 0o644)
				}
			case directory:
				_ = os.Mkdir(p, 0o755)
			case link:
				target := filepath.Join(root, places[int(ops[2])%len(places)])
				switch ops[2] {
				case 255:
					target = outside
				case 254:
					target = filepath.Join(outside, "file")
				case 253:
					target = "usr/lib"
				case 252:
					target = root
				}
				_ = os.Symlink(target, p)
			case hardLink:
				_ = os.Link(filepath.Join(root, "etc/hostname"), p)
			case pipe:
				_ = syscall.Mkfifo(p, 0o644)
			}
		}

		res, err := Stage(Options{OS: "linux", Root: root, WorkDir: work, Item: item})
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Dir(res.Dir) != work || !staged(t, work, "kept") {
			t.Fatalf("%q is staged at %s", item, res.Dir)
		}
		for _, rel := range append([]string{"etc/hostname"}, collected...) {
			p := filepath.Join(root, rel)
			fi, err := os.Lstat(p)
			if place, perr := filepath.EvalSymlinks(p); err != nil || perr != nil || place != p || !fi.Mode().IsRegular() {
				continue // no file, or one behind a link: it stands elsewhere
			}
			if !staged(t, res.Dir, rel) {
				t.Errorf("%s is not staged", rel)
			}
		}
		_, rows := readManifest(t, res.Dir)
		files := 0
		err = filepath.WalkDir(res.Dir, func(p string, d fs.DirEntry, err error) error {
			rel, _ := filepath.Rel(res.Dir, p)
			if err != nil || d.IsDir() || rel == manifestName {
				return err
			}
			got, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			files++
			if row := rows[rel]; !d.Type().IsRegular() || row.Path != "/"+rel {
				t.Errorf("%s, %v, has the manifest row %+v", rel, d.Type(), row)
			}
			want, err := os.Readlink(filepath.Join(root, rel))
			if err != nil || rel != "etc/localtime" { // the zone is the name of the link's target
				if fi, err := os.Stat(filepath.Join(root, rel)); err != nil || !fi.Mode().IsRegular() {
					t.Errorf("%s is staged and no file in the root: %v", rel, err)
					return nil
				}
				var b []byte
				b, err = os.ReadFile(filepath.Join(root, rel))
				want = string(b)
			}
			if err != nil || string(got) != want || want == "OUTSIDE" {
				t.Errorf("%s is staged as %q, in the root it is %q, %v", rel, got, want, err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if files != res.Files || files != len(rows) {
			t.Fatalf("%d files and %d manifest rows, reported %+v", files, len(rows), res)
		}
	})
}
