package main

// POSIX paths with pathlib's lexical rules: empty and "." components are dropped,
// ".." is kept, a leading "//" (but not "///") is its own root, and joining an
// absolute path replaces the base.

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type purePath struct {
	root  string // "", "/" or "//"
	parts []string
}

func parsePurePath(s string) purePath {
	var p purePath
	rest := s
	switch {
	case strings.HasPrefix(s, "//") && !strings.HasPrefix(s, "///"):
		p.root, rest = "//", s[2:]
	case strings.HasPrefix(s, "/"):
		p.root, rest = "/", strings.TrimLeft(s, "/")
	}
	for _, part := range strings.Split(rest, "/") {
		if part != "" && part != "." {
			p.parts = append(p.parts, part)
		}
	}
	return p
}

func (p purePath) String() string {
	s := p.root + strings.Join(p.parts, "/")
	if s == "" {
		return "."
	}
	return s
}

func (p purePath) join(other string) purePath {
	q := parsePurePath(other)
	if q.root != "" {
		return q
	}
	return purePath{root: p.root, parts: append(slices.Clone(p.parts), q.parts...)}
}

func (p purePath) parent() purePath {
	if len(p.parts) == 0 {
		return p
	}
	return purePath{root: p.root, parts: slices.Clone(p.parts[:len(p.parts)-1])}
}

func (p purePath) name() string {
	if len(p.parts) == 0 {
		return ""
	}
	return p.parts[len(p.parts)-1]
}

// suffix is PurePath.suffix.
func (p purePath) suffix() string {
	name := p.name()
	i := strings.LastIndex(name, ".")
	if 0 < i && i < len(name)-1 {
		return name[i:]
	}
	return ""
}

// comparePaths orders paths as pathlib does: component by component.
func comparePaths(a, b purePath) int {
	return slices.Compare(strings.Split(a.String(), "/"), strings.Split(b.String(), "/"))
}

// resolve is Path.resolve() for a path that exists: an absolute path with every
// symbolic link resolved.
func resolve(p purePath) (purePath, error) {
	s := p.String()
	if p.root == "" {
		wd, err := os.Getwd()
		if err != nil {
			return purePath{}, err
		}
		s = wd + "/" + s
	}
	real, err := filepath.EvalSymlinks(s)
	if err != nil {
		return purePath{}, err
	}
	return parsePurePath(real), nil
}

// isRelativeTo is PurePath.is_relative_to.
func isRelativeTo(p, base purePath) bool {
	return p.root == base.root && len(p.parts) >= len(base.parts) && slices.Equal(p.parts[:len(base.parts)], base.parts)
}
