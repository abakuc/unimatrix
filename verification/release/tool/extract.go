package main

// extract: bounded remote-only extraction of an exact GitHub candidate artifact.
// Replaces verification/release/extract.py with the same reads, writes and limits.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"strings"
	"time"
)

const (
	extractMaxArchive = 268435456
	extractMaxEntries = 256
	extractMaxTotal   = 1073741824
	extractMaxEntry   = 536870912
)

func runExtract() error {
	raw, err := os.ReadFile("promotion/admission.json")
	if err != nil {
		return err
	}
	record, err := parseJSON(raw, false, false)
	if err != nil {
		return err
	}
	artifact, err := index(record, "artifact")
	if err != nil {
		return err
	}
	idValue, err := index(artifact, "id")
	if err != nil {
		return err
	}
	id, err := pyStr(idValue)
	if err != nil {
		return err
	}
	archivePath := "promotion/candidate.zip"
	out, err := os.OpenFile(archivePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "gh", "api", "repos/abakuc/unimatrix/actions/artifacts/"+id+"/zip")
	cmd.Stdout, cmd.Stderr = out, os.Stderr
	runErr := cmd.Run()
	if err := out.Close(); err != nil && runErr == nil {
		runErr = err
	}
	if runErr != nil {
		return fmt.Errorf("artifact download: %w", runErr)
	}
	info, err := os.Stat(archivePath)
	if err != nil {
		return err
	}
	if info.Size() > extractMaxArchive {
		return errors.New("artifact digest or size mismatch")
	}
	data, err := os.ReadFile(archivePath)
	if err != nil {
		return err
	}
	digest, err := index(artifact, "digest")
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if !pyEqual("sha256:"+hex.EncodeToString(sum[:]), digest) {
		return errors.New("artifact digest or size mismatch")
	}
	root := "promotion/extracted"
	if err := os.Mkdir(root, 0o777); err != nil {
		return err
	}
	// Every write goes through an os.Root, so the kernel also confines it to the
	// extraction directory; the path checks below already refuse any escape.
	extracted, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer extracted.Close()
	entries, err := openPyZip(data)
	if err != nil {
		return err
	}
	var total uint64
	for _, e := range entries {
		total += e.size
	}
	if len(entries) > extractMaxEntries || total > extractMaxTotal {
		return errors.New("archive limits")
	}
	seen := map[string]bool{}
	for _, e := range entries {
		p := parsePurePath(e.name)
		unsafe := p.root != "" || len(p.parts) == 0 ||
			(p.parts[0] != "release-candidate" && p.parts[0] != "release-evidence") ||
			strings.Contains(e.name, `\`) || seen[e.name]
		for _, part := range p.parts {
			if part == ".." || part == "." {
				unsafe = true
			}
		}
		if unsafe {
			return errors.New("unsafe archive path")
		}
		seen[e.name] = true
		kind := e.mode & 0o170000
		if kind == 0o120000 || (kind != 0 && kind != 0o100000 && kind != 0o040000) || e.size > extractMaxEntry {
			return errors.New("unsafe archive entry")
		}
		destination := path.Join(p.parts...)
		if e.isDir() {
			if err := extracted.MkdirAll(destination, 0o777); err != nil {
				return err
			}
			continue
		}
		if err := extracted.MkdirAll(path.Dir(destination), 0o777); err != nil {
			return err
		}
		if err := extractEntry(e, extracted, destination); err != nil {
			return err
		}
	}
	return nil
}

func extractEntry(e pyZipEntry, root *os.Root, destination string) error {
	in, err := e.open()
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := root.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return err
	}
	defer out.Close()
	// zipfile's read(65536) returns whole blocks and raises in the call that reaches
	// the end of a damaged entry, so that call's block is never written. Read the
	// same blocks and hold back the last one until the end has been checked.
	var count uint64
	block := make([]byte, 65536)
	for {
		n, readErr := io.ReadFull(in, block)
		switch {
		case readErr == nil && count+uint64(n) == e.size:
			if _, probeErr := in.Read(make([]byte, 1)); probeErr != io.EOF {
				if probeErr == nil {
					probeErr = errors.New("archive length")
				}
				return probeErr
			}
			readErr = io.EOF
		case readErr == io.ErrUnexpectedEOF:
			readErr = io.EOF
		case readErr != nil && readErr != io.EOF:
			return readErr
		}
		count += uint64(n)
		if count > e.size {
			return errors.New("archive length")
		}
		if _, err := out.Write(block[:n]); err != nil {
			return err
		}
		if readErr == io.EOF {
			break
		}
	}
	if count != e.size {
		return errors.New("truncated archive")
	}
	return out.Close()
}
