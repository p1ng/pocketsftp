package main

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/pkg/sftp"
)

// All filesystem operations are relative to an open os.Root. Reject symlinks
// in every path component as an additional policy. Only share a dedicated
// directory with ordinary files, no hardlinks/mounts, and no untrusted local
// modifications while serving (Lstat checks and opens are not atomic).
type sharedFS struct {
	root           *os.Root
	readOnly       bool
	allowOverwrite bool
}

func localName(remote string) (string, error) {
	if remote == "/" || remote == "." || remote == "" {
		return ".", nil
	}
	name := strings.TrimPrefix(remote, "/")
	// Validate before joining: no traversal, alternate separators, Windows
	// device/ADS syntax, or ambiguous trailing dots/spaces.
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "\\:\x00") || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") || !filepath.IsLocal(part) {
			return "", fs.ErrPermission
		}
	}
	return filepath.Localize(name)
}

// Check each ancestor without following symlinks. os.Root still provides
// the actual traversal-resistant boundary for all subsequent operations.
func (s *sharedFS) checkParents(name string) error {
	parent := filepath.Dir(name)
	if parent == "." {
		return nil
	}
	current := "."
	for _, part := range strings.Split(parent, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, err := s.root.Lstat(current)
		if err != nil {
			return safeError(err)
		}
		if !info.IsDir() {
			return fs.ErrPermission
		}
	}
	return nil
}

// Convert OS errors into protocol-safe errors, without leaking local paths.
func safeError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fs.ErrNotExist
	case errors.Is(err, fs.ErrExist):
		return fs.ErrExist
	default:
		return fs.ErrPermission
	}
}

func (s *sharedFS) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	name, err := localName(r.Filepath)
	if err != nil {
		return nil, err
	}
	if name == "." {
		return nil, fs.ErrPermission
	}
	if err := s.checkParents(name); err != nil {
		return nil, err
	}
	info, err := s.root.Lstat(name)
	if err != nil {
		return nil, safeError(err)
	}
	if !info.Mode().IsRegular() {
		return nil, fs.ErrPermission
	}
	f, err := s.root.Open(name)
	if err != nil {
		return nil, safeError(err)
	}
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, fs.ErrPermission
	}
	return f, nil
}

func (s *sharedFS) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	if s.readOnly {
		return nil, fs.ErrPermission
	}
	name, err := localName(r.Filepath)
	if err != nil {
		return nil, err
	}
	flags := r.Pflags()
	if name == "." || !flags.Write || !flags.Creat || flags.Append || flags.Read {
		return nil, fs.ErrPermission
	}
	if err := s.checkParents(name); err != nil {
		return nil, err
	}
	// Exclusive creation remains the default, and also honors an explicit
	// SFTP EXCL request even when overwriting is enabled.
	f, err := s.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err == nil {
		return f, nil
	}
	if !errors.Is(err, fs.ErrExist) || !s.allowOverwrite || flags.Excl || !flags.Trunc {
		return nil, safeError(err)
	}
	// Only overwrite ordinary existing files. Open without truncation first
	// so the opened file can be checked before modifying its contents.
	info, err := s.root.Lstat(name)
	if err != nil {
		return nil, safeError(err)
	}
	if !info.Mode().IsRegular() {
		return nil, fs.ErrPermission
	}
	f, err = s.root.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		return nil, safeError(err)
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		f.Close()
		return nil, fs.ErrPermission
	}
	if err := f.Truncate(0); err != nil {
		f.Close()
		return nil, safeError(err)
	}
	return f, nil
}

// Allow mkdir and acknowledge directory permission-only SETSTAT requests
// for recursive OpenSSH uploads, without modifying host permissions.
// All other metadata changes, deletion, rename and links remain denied.
func (s *sharedFS) Filecmd(r *sftp.Request) error {
	if s.readOnly || (r.Method != "Mkdir" && r.Method != "Setstat") {
		return fs.ErrPermission
	}
	name, err := localName(r.Filepath)
	if err != nil {
		return err
	}
	if name == "." {
		return fs.ErrPermission
	}
	if err := s.checkParents(name); err != nil {
		return err
	}
	if r.Method == "Mkdir" {
		return safeError(s.root.Mkdir(name, 0700))
	}
	// SFTP v3 SSH_FILEXFER_ATTR_PERMISSIONS = 0x00000004.
	// Match exactly: size, ownership, timestamps and extensions are denied.
	if r.Flags != 0x00000004 || len(r.Attrs) != 4 {
		return fs.ErrPermission
	}
	info, err := s.root.Lstat(name)
	if err != nil {
		return safeError(err)
	}
	if !info.IsDir() {
		return fs.ErrPermission
	}
	// Intentionally ignore the requested mode. Our fixed creation policy
	// takes precedence; never apply client-supplied chmod to the host.
	return nil
}

func (s *sharedFS) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	name, err := localName(r.Filepath)
	if err != nil {
		return nil, err
	}
	if err := s.checkParents(name); err != nil {
		return nil, err
	}
	switch r.Method {
	case "Stat", "Lstat":
		info, err := s.root.Lstat(name)
		if err != nil {
			return nil, safeError(err)
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return nil, fs.ErrPermission
		}
		return fileList{info}, nil
	case "List":
		info, err := s.root.Lstat(name)
		if err != nil {
			return nil, safeError(err)
		}
		if !info.IsDir() {
			return nil, fs.ErrPermission
		}
		entries, err := fs.ReadDir(s.root.FS(), filepath.ToSlash(name))
		if err != nil {
			return nil, safeError(err)
		}
		result := make(fileList, 0, len(entries))
		for _, e := range entries {
			if _, err := localName(e.Name()); err != nil {
				continue
			}
			info, err := e.Info()
			if err == nil && (info.Mode().IsRegular() || info.IsDir()) {
				result = append(result, info)
			}
		}
		return result, nil
	default:
		return nil, fs.ErrPermission
	}
}

func (s *sharedFS) RealPath(p string) (string, error) {
	// REALPATH is a virtual namespace operation, not a host filesystem
	// lookup. Validate non-navigation components before cleaning so invalid
	// names cannot disappear behind a parent component. All actual I/O still
	// uses localName and os.Root, with separate symlink checks.
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			continue
		}
		if _, err := localName(part); err != nil {
			return "", err
		}
	}
	// Anchor to the virtual root and clamp parent navigation at that root.
	return path.Clean("/" + p), nil
}

type fileList []os.FileInfo

func (l fileList) ListAt(dst []os.FileInfo, offset int64) (int, error) {
	if offset < 0 {
		return 0, fs.ErrInvalid
	}
	if offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(dst, l[int(offset):])
	if int(offset)+n >= len(l) {
		return n, io.EOF
	}
	return n, nil
}
