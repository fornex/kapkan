package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// releaseConfig is what the repository's .goreleaser.yaml says a release
// ships: the files each archive carries and what each package lays out.
type releaseConfig struct {
	Archives []struct {
		ID    string        `yaml:"id"`
		Files []shippedFile `yaml:"files"`
	} `yaml:"archives"`
	NFPMs []struct {
		ID         string   `yaml:"id"`
		Formats    []string `yaml:"formats"`
		nfpmLayout `yaml:",inline"`
		// Overrides replace parts of the layout in one format's package, by
		// format.
		Overrides map[string]nfpmLayout `yaml:"overrides"`
	} `yaml:"nfpms"`
}

// nfpmLayout is what an nfpm entry takes from the repository for its
// packages: in every format, or under overrides in one.
type nfpmLayout struct {
	Contents []shippedFile `yaml:"contents"`
	// Scripts are the maintainer scripts, by hook (postinstall, …).
	Scripts map[string]string `yaml:"scripts"`
	// Deb, RPM, APK and Archlinux add a format's own maintainer files: deb's
	// rules, templates and config, rpm's pretrans and posttrans, apk's and
	// archlinux's preupgrade and postupgrade.
	Deb       nfpmFormat `yaml:"deb"`
	RPM       nfpmFormat `yaml:"rpm"`
	APK       nfpmFormat `yaml:"apk"`
	Archlinux nfpmFormat `yaml:"archlinux"`
}

// nfpmFormat is one format's section of an nfpm entry, read for its scripts.
type nfpmFormat struct {
	Scripts map[string]string `yaml:"scripts"`
}

// sources is every path the layout ships from: its contents' sources, its
// scripts and each format's own.
func (l nfpmLayout) sources() []string {
	var srcs []string
	for _, c := range l.Contents {
		srcs = append(srcs, c.Src)
	}
	for _, scripts := range []map[string]string{l.Scripts, l.Deb.Scripts, l.RPM.Scripts, l.APK.Scripts, l.Archlinux.Scripts} {
		for _, s := range scripts {
			srcs = append(srcs, s)
		}
	}
	return srcs
}

// shippedFile is an archive file or a package's content: Src as goreleaser
// reads it, from the repository root, and Dst where it lands. A bare archive
// entry lands at its own path. Packager, when set on a package's content,
// puts it in that format only. Mode is a package content's file_info.mode;
// an archive entry's stays 0, and the archive takes the mode the checkout
// gives the file.
type shippedFile struct {
	Src, Dst, Packager string
	Mode               uint32
}

func (f *shippedFile) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		f.Src, f.Dst = n.Value, n.Value
		return nil
	}
	var entry struct {
		Src      string `yaml:"src"`
		Dst      string `yaml:"dst"`
		Packager string `yaml:"packager"`
		FileInfo struct {
			Mode uint32 `yaml:"mode"` // 0755 reads as octal
		} `yaml:"file_info"`
	}
	if err := n.Decode(&entry); err != nil {
		return err
	}
	f.Src, f.Dst, f.Packager, f.Mode = entry.Src, entry.Dst, entry.Packager, entry.FileInfo.Mode
	return nil
}

// readReleaseConfig reads root's .goreleaser.yaml.
func readReleaseConfig(t *testing.T, root string) releaseConfig {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, ".goreleaser.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var rc releaseConfig
	if err := yaml.Unmarshal(raw, &rc); err != nil {
		t.Fatalf(".goreleaser.yaml: %v", err)
	}
	if len(rc.Archives) == 0 || len(rc.NFPMs) == 0 {
		t.Fatalf(".goreleaser.yaml has %d archives and %d nfpms; want both", len(rc.Archives), len(rc.NFPMs))
	}
	return rc
}

// A release ships the edge role's systemd unit and annotated config as it
// ships the brain's unit: in the archive's deploy/ and in both packages, at
// the paths kapkan.io/docs/edge-install and the README send operators to. 1.8.0's notes
// said the edge pair shipped while .goreleaser.yaml never listed it, and
// `goreleaser check` passes a config that drops an entry, so the config itself
// is read here. The steering consumer for bird2 ships beside them: its script
// executable, in /usr/local/bin where its unit runs it.
func TestReleaseShipsTheUnitsAndTheEdgeExample(t *testing.T) {
	root := filepath.Join("..", "..", "..") // where goreleaser runs
	rc := readReleaseConfig(t, root)
	formats := []string{"deb", "rpm"}
	for _, p := range rc.NFPMs {
		for _, format := range formats {
			if !slices.Contains(p.Formats, format) {
				t.Errorf("nfpm %q builds no %s", p.ID, format)
			}
		}
	}
	for _, f := range []struct {
		src, archive, pkg string
		mode              uint32
	}{
		{"engine/deploy/kapkan.service", "deploy/kapkan.service", "/usr/lib/systemd/system/kapkan.service", 0o644},
		{"engine/deploy/kapkan-edge.service", "deploy/kapkan-edge.service", "/usr/share/kapkan/kapkan-edge.service", 0o644},
		{"engine/deploy/edge.example.yaml", "deploy/edge.example.yaml", "/usr/share/kapkan/edge.example.yaml", 0o644},
		{"engine/deploy/kapkan-steer-bird", "deploy/kapkan-steer-bird", "/usr/local/bin/kapkan-steer-bird", 0o755},
		{"engine/deploy/kapkan-steer-bird.service", "deploy/kapkan-steer-bird.service", "/usr/share/kapkan/kapkan-steer-bird.service", 0o644},
		{"engine/deploy/steer.example.env", "deploy/steer.example.env", "/usr/share/kapkan/steer.example.env", 0o644},
	} {
		if fi, err := os.Stat(filepath.Join(root, f.src)); err != nil {
			t.Error(err)
		} else if !fi.Mode().IsRegular() {
			t.Errorf("%s is not a regular file", f.src)
		}
		for _, a := range rc.Archives {
			if !slices.Contains(a.Files, shippedFile{Src: f.src, Dst: f.archive}) {
				t.Errorf("archive %q does not carry %s as %s", a.ID, f.src, f.archive)
			}
		}
		for _, p := range rc.NFPMs {
			for _, format := range formats {
				if !slices.ContainsFunc(p.Contents, func(c shippedFile) bool {
					return c.Src == f.src && c.Dst == f.pkg && c.Mode == f.mode && (c.Packager == "" || c.Packager == format)
				}) {
					t.Errorf("nfpm %q does not put %s in its %s as %s, mode %#o", p.ID, f.src, format, f.pkg, f.mode)
				}
			}
		}
	}
	// An archive entry takes its mode from the checkout: the script must be
	// executable there, or a tarball install cannot run it.
	if fi, err := os.Stat(filepath.Join(root, "engine/deploy/kapkan-steer-bird")); err != nil {
		t.Error(err)
	} else if fi.Mode()&0o111 != 0o111 {
		t.Errorf("engine/deploy/kapkan-steer-bird is %v in the checkout; want it executable by all (git mode 100755)", fi.Mode())
	}
}

// Every shell script a release ships runs as root on an operator's box, and
// CI's shellcheck job lints them by name: a script added to a release and not
// to that job would ship unlinted. The job's image is pinned, so a newer
// shellcheck's checks arrive as a deliberate bump. A script ships as an
// archive's file, or as a package's content or maintainer script, a format's
// own and an override's included; every one of them is read here.
func TestShellcheckCoversShippedScripts(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	rc := readReleaseConfig(t, root)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var ci struct {
		Jobs map[string]struct {
			Steps []struct {
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &ci); err != nil {
		t.Fatalf("ci.yml: %v", err)
	}
	job, ok := ci.Jobs["shellcheck"]
	if !ok {
		t.Fatal("ci.yml has no shellcheck job")
	}
	var fields []string
	for _, s := range job.Steps {
		fields = append(fields, strings.Fields(s.Run)...)
	}
	pinned := regexp.MustCompile(`^koalaman/shellcheck:v[0-9]+(\.[0-9]+)+$`)
	if !slices.ContainsFunc(fields, pinned.MatchString) {
		t.Errorf("the shellcheck job runs no koalaman/shellcheck:v<version> image (latest and stable are not pinned): %q", fields)
	}

	var scripts []string
	shipped := func(src string) {
		if src == "" {
			return
		}
		// goreleaser's ** spans directories; filepath.Glob reads it as *,
		// within one, and would leave files out without a word.
		if strings.Contains(src, "**") {
			t.Errorf("%s ships, and this test cannot expand its ** as goreleaser does: name the files", src)
			return
		}
		matches, err := filepath.Glob(filepath.Join(root, src))
		if err != nil || len(matches) == 0 {
			t.Errorf("%s ships, and the checkout has no such file (%v)", src, err)
			return
		}
		for _, m := range matches {
			body, err := os.ReadFile(m)
			if err != nil {
				t.Error(err)
				continue
			}
			if bytes.HasPrefix(body, []byte("#!")) {
				rel, err := filepath.Rel(root, m)
				if err != nil {
					t.Fatal(err)
				}
				scripts = append(scripts, filepath.ToSlash(rel))
			}
		}
	}
	for _, a := range rc.Archives {
		for _, f := range a.Files {
			shipped(f.Src)
		}
	}
	for _, p := range rc.NFPMs {
		for _, src := range p.sources() {
			shipped(src)
		}
		for _, o := range p.Overrides {
			for _, src := range o.sources() {
				shipped(src)
			}
		}
	}
	slices.Sort(scripts)
	for _, s := range slices.Compact(scripts) {
		if !slices.Contains(fields, s) {
			t.Errorf("%s ships, and CI's shellcheck job does not lint it", s)
		}
	}
	if !slices.Contains(scripts, "engine/deploy/kapkan-steer-bird") {
		t.Errorf("the shipped scripts %q lack engine/deploy/kapkan-steer-bird", scripts)
	}
}
