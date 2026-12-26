// Disk images as items. The parsers read artefact FILES; a disk image under
// the input tree is not one, it holds them. This file makes the image the
// item: the artefact sets the selected parsers read are pulled out of the
// image's OS volume by the baked-in gomount (materialise — no mount, no FUSE,
// no privilege, the image opened read-only) into a scratch tree under the
// work dir, the ordinary batch loop runs over that tree exactly as it would
// over a loose evidence folder, the records land under <OUT_DIR>/…/<image>/,
// and the scratch tree goes. Nothing is exported to the output tree: the
// parsers run on the image.
//
// Selection: GODAEMONHUNTER_IMAGE (a sub-tool run: <SUBTOOL>_IMAGE) names ONE
// image relative to INPUT_DIR; empty means every disk image found directly
// under INPUT_DIR (an EWF set's first segment, a VMDK descriptor or
// monolithic extent — never a -flat/-sNNN extent or an .E02… segment) plus,
// for the hunt, the loose tree itself.
//
// A UAC collection is a host too. The tar.gz, tar or zip UAC writes
// (github.com/tclahr/uac) holds the host's files under [root]/ with their
// paths intact, and gomount reads that tree as the
// archive's root volume (`gomount identify` names it: a volume of fstype
// `uac`). So a collection is simply another image item: IMAGE may name one,
// and without IMAGE every archive directly under INPUT_DIR that identify
// confirms as a collection is hunted beside the disk images — the same
// materialise, the same layered run, the records under <OUT_DIR>/<subtool>/
// <archive>/. A zip or tar of anything else is left alone.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Get-Sybers/gopinfo/batch"
	"github.com/Get-Sybers/gopinfo/diskimage"
)

// macSystemSets is what the second pass pulls off a Mac's sealed System
// volume when the volume gomount selected for the image is the Data
// volume (macOS 10.15+ keeps the OS apart from the user data): the OS
// version and Apple's own launchd jobs.
var macSystemSets = []string{"macos-system"}

// materialiseImage pulls the artefact sets out of image into the scratch
// tree <work>/<name> and returns it. name is the image's own in this run
// (itemNames): two images in one tree would be one host. A tree a killed run
// left behind is cleared before the pull. gomount's exit 1 (nothing on the
// volume matched) is not an error: the tree is simply empty and the parsers
// find nothing, like a loose folder without their artefact. missed says what
// is on the image and could not be read, "" when that is nothing: the parsers
// run on the rest, and the run is partial.
func materialiseImage(getenv func(string) string, work, name, image string, sets []string) (scratch, missed string, err error) {
	scratch = filepath.Join(work, name)
	if err := os.RemoveAll(scratch); err != nil {
		return "", "", fmt.Errorf("clear scratch %s: %w", scratch, err)
	}
	if err := os.MkdirAll(scratch, 0o755); err != nil {
		return "", "", fmt.Errorf("scratch under %s: %w", work, err)
	}
	// --manifest: the origin record of every staged file (rule 2), which
	// the batch runtime joins onto the records as Origin
	missed, err = runMaterialise(getenv, scratch, image, sets, 0, true)
	if err != nil {
		os.RemoveAll(scratch)
		return "", "", err
	}
	// the second pass is best-effort: without the System volume's surface the
	// Data volume's stands. A collection is one host's root tree, never a Mac
	// Data/System pair, so it gets no second identify (which would spool a
	// gzip'd archive once more for nothing).
	if !isArchiveItem(image) {
		system, err := materialiseMacSystem(getenv, work, scratch, image)
		if err != nil {
			system = err.Error()
		}
		if system != "" {
			missed = strings.TrimPrefix(missed+"; system volume: "+system, "; ")
		}
	}
	if missed != "" {
		fmt.Fprintf(os.Stderr, "godaemonhunter: %s: incomplete: %s\n", filepath.Base(image), missed)
	}
	return scratch, missed, nil
}

// runMaterialise pulls sets from the image (volume 0 = gomount's choice)
// into out with a manifest. gomount's exit 1 (nothing matched) is not an
// error, and neither is its exit 3 when a part of the artefacts landed: missed
// then has what gomount says of the others. hash adds --hash, streaming a sha256 over the container bytes as
// delivered and recording it as image_sha256 on the manifest's metadata row
// (the shared stamp joins it onto every record as Origin.ImageSHA256) — one
// extra sequential read of the image, paid once on the primary pull. The Mac
// System-volume second pass passes hash=false: image_sha256 is image-level, so
// the System rows inherit it as the metadata default rather than re-read the
// whole image to hash it twice.
func runMaterialise(getenv func(string) string, out, image string, sets []string, volume int, hash bool) (missed string, err error) {
	args := []string{"materialise", "--out", out, "--manifest"}
	if hash {
		args = append(args, "--hash")
	}
	if volume > 0 {
		args = append(args, "--volume", strconv.Itoa(volume))
	}
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	args = append(args, image)
	cmd := exec.Command(diskimage.GomountPath(getenv), args...)
	cmd.Stderr = os.Stderr
	var line bytes.Buffer // its summary line is not ours to print
	cmd.Stdout = &line
	// a gzip'd collection is spooled under TMPDIR while gomount reads it:
	// the disk-backed work dir, never the container's tmpfs
	cmd.Env = append(os.Environ(), "TMPDIR="+filepath.Dir(out))
	err = cmd.Run()
	var ee *exec.ExitError
	if err == nil || errors.As(err, &ee) && ee.ExitCode() == 1 {
		return "", nil // all of it, or nothing to pull
	}
	var sum batch.Summary
	if json.Unmarshal(line.Bytes(), &sum) == nil && len(sum.Failures) > 0 {
		if sum.Processed > 0 {
			return "gomount materialise: " + sum.Failures[0].Error, nil
		}
		err = fmt.Errorf("%w: %s", err, sum.Failures[0].Error)
	}
	return "", fmt.Errorf("gomount materialise %s: %w", filepath.Base(image), err)
}

// identifiedVolume is the slice of gomount identify's volume rows this
// file reads: the --volume index, the filesystem type and the OS guess.
type identifiedVolume struct {
	Volume int    `json:"volume"`
	Source string `json:"source"`
	FSType string `json:"fstype"`
	OS     string `json:"os"`
}

// collectionFSType is what gomount identify calls a UAC collection's root
// volume (the host's files under [root]/).
const collectionFSType = "uac"

// archiveExt matches the containers a collection comes in — what UAC writes
// with `--output-format tar|zip`: a gzip'd or plain tar, or a zip. A name
// makes a CANDIDATE; gomount identify decides by content, since a zip of
// anything else wears the same extension. UAC's acquisition-log sidecar
// (uac-<host>-<os>-<ts>.log) never matches.
var archiveExt = regexp.MustCompile(`(?i)\.(tar\.gz|tgz|tar|zip)$`)

// isArchiveItem reports whether path names an archive that may be a collection.
func isArchiveItem(path string) bool { return archiveExt.MatchString(path) }

// discoverArchives lists the archive candidates directly under dir, sorted.
func discoverArchives(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() && isArchiveItem(e.Name()) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out
}

// candidates lists what a run over all of in can take for a host: the disk
// images and the archives directly under it, by name.
func candidates(in string) []string {
	return append(diskimage.DiscoverImages(in), discoverArchives(in)...)
}

// itemNames gives each of items the name of its folders in this run. Names are
// folded, so two items can be called the same; both are named with a hash then,
// and none hides behind the other. All candidates count for that, not items
// alone: an image has the name in a run over it that it has in a run over all.
func itemNames(in string, items []string) map[string]string {
	return diskimage.ImageItemNames(in, append(candidates(in), items...))
}

// selectedItems resolves the IMAGE setting: one named image or archive, or every
// image directly under the input tree. IMAGE can spell the path of one there in
// its own way, or go by a link: it is the same item, under the path it has there.
func selectedItems(in, selected string) ([]string, error) {
	items, err := selection(in, selected)
	if err != nil || selected == "" {
		return items, err
	}
	known := candidates(in)
	if slices.Contains(known, items[0]) {
		return items, nil
	}
	st, err := os.Stat(items[0])
	if err != nil {
		return nil, fmt.Errorf("IMAGE %s: %w", selected, err)
	}
	for _, p := range known {
		if other, err := os.Stat(p); err == nil && os.SameFile(st, other) {
			return []string{p}, nil
		}
	}
	return items, nil
}

// selection finds what IMAGE names: a collection archive is taken as it is
// (gomount confirms it when the hunt opens it), anything else goes through the
// shared disk-image selection.
func selection(in, selected string) ([]string, error) {
	if selected == "" || !isArchiveItem(selected) {
		return diskimage.SelectedImages(in, selected)
	}
	p := selected
	if !filepath.IsAbs(p) {
		p = filepath.Join(in, filepath.FromSlash(selected))
	}
	st, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("IMAGE %s: %w", selected, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("IMAGE %s: not a file", selected)
	}
	return []string{p}, nil
}

// discoverCollections lists the UAC collections directly under in: every
// archive candidate by name (discoverArchives) that gomount identify
// confirms by content — a volume of fstype `uac`. A zip or tar of anything
// else is not an item, and an archive identify cannot read is not one
// either; both are reported on stderr and skipped. The identify runs
// spool under the work dir, which is made first.
func discoverCollections(getenv func(string) string, in, work string) []string {
	cands := discoverArchives(in)
	if len(cands) > 0 {
		_ = os.MkdirAll(work, 0o755) // gomount reports a work dir it cannot use
	}
	var out []string
	for _, p := range cands {
		vols, err := identifyVolumes(getenv, work, p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "godaemonhunter: %s: not readable as a collection (%v) — skipped\n", filepath.Base(p), err)
			continue
		}
		if !isCollection(vols) {
			fmt.Fprintf(os.Stderr, "godaemonhunter: %s: not a UAC collection — skipped\n", filepath.Base(p))
			continue
		}
		out = append(out, p)
	}
	return out
}

// isCollection reports whether an identified stack is a UAC collection.
func isCollection(vols []identifiedVolume) bool {
	for _, v := range vols {
		if v.FSType == collectionFSType {
			return true
		}
	}
	return false
}

// identifyVolumes asks gomount for the image's resolved stack. The run
// gets TMPDIR = the work dir exactly as materialise does: identify spools a
// gzip'd collection too, and the container's /tmp is a small tmpfs — or,
// in a FROM scratch image, not there at all. gomount's first stderr line
// rides the error, so a skipped candidate says why.
func identifyVolumes(getenv func(string) string, work, image string) ([]identifiedVolume, error) {
	cmd := exec.Command(diskimage.GomountPath(getenv), "identify", image)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Env = append(os.Environ(), "TMPDIR="+work)
	out, err := cmd.Output()
	if err != nil {
		if line, _, _ := strings.Cut(strings.TrimSpace(stderr.String()), "\n"); line != "" {
			return nil, fmt.Errorf("%w: %s", err, line)
		}
		return nil, err
	}
	var doc struct {
		Volumes []identifiedVolume `json:"volumes"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, err
	}
	return doc.Volumes, nil
}

// materialiseMacSystem is the second pass of a modern Mac: when the stack
// holds both a Data volume (what the first pass read) and a System
// volume, the System volume's version plist and Apple's launchd jobs are
// pulled into a side tree and merged into the scratch — files the Data
// side already staged are left as they are, the manifest rows are
// appended (each row names its own volume, so provenance stays exact).
// An image without that pair, or a gomount without identify, is left as
// the first pass staged it. missed is what could not be read, as for
// runMaterialise.
func materialiseMacSystem(getenv func(string) string, work, scratch, image string) (missed string, err error) {
	vols, err := identifyVolumes(getenv, work, image)
	if err != nil {
		return "", nil // no stack to consult: nothing to add
	}
	data, system := 0, 0
	for _, v := range vols {
		switch v.OS {
		case "macos (data)":
			if data == 0 {
				data = v.Volume
			}
		case "macos (system)":
			if system == 0 {
				system = v.Volume
			}
		}
	}
	if data == 0 || system == 0 {
		return "", nil
	}
	side := scratch + ".system"
	if err := os.RemoveAll(side); err != nil {
		return "", err
	}
	if err := os.MkdirAll(side, 0o755); err != nil {
		return "", err
	}
	defer os.RemoveAll(side)
	missed, err = runMaterialise(getenv, side, image, macSystemSets, system, false)
	if err != nil {
		return "", err
	}
	return missed, mergeStage(side, scratch)
}

// mergeStage moves every staged file of src that dst lacks into dst and
// appends src's manifest rows to dst's.
func mergeStage(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == "materialise.jsonl" {
			return appendFile(p, filepath.Join(dst, rel))
		}
		target := filepath.Join(dst, rel)
		if _, err := os.Lstat(target); err == nil {
			return nil // the Data side's copy stands
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := os.Rename(p, target); err != nil {
			return copyFile(p, target)
		}
		return nil
	})
}

// appendFile appends src's lines to dst (creating it), so two manifests
// become one.
func appendFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			if _, err := out.WriteString(line + "\n"); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

// copyFile is the cross-device fallback of the merge.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o400)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chtimes(dst, st.ModTime(), st.ModTime())
}
