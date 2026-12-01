package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pkg/sftp"
)

func TestLocalName(t *testing.T) {
	for _, p := range []string{"../outside", "/../outside", "/sub/../file", "/sub//file", "/sub/./file", "/sub/name.", "a\\b", "C:secret", "//host", "/..", "/name.", "/name "} {
		if _, err := localName(p); err == nil {
			t.Errorf("accepted %q", p)
		}
	}
	for _, p := range []string{"/", "/hello.txt", "hello.txt", "/sub/file", "sub/nested/file.txt"} {
		if _, err := localName(p); err != nil {
			t.Errorf("rejected %q: %v", p, err)
		}
	}
}

func TestRejectSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	handler := &sharedFS{root: root}
	f, err := handler.Fileread(sftp.NewRequest("Get", "/link"))
	if err == nil {
		if c, ok := f.(interface{ Close() error }); ok {
			c.Close()
		}
		t.Fatal("symlink unexpectedly readable")
	}
}

func TestRejectNestedSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "real"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "real", "secret"), []byte("inside"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"outside": outside, "inside": "real", "leaf": filepath.Join(outside, "secret")} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	handler := &sharedFS{root: root, allowOverwrite: true}
	for _, name := range []string{"outside", "inside"} {
		if _, err := handler.Filelist(sftp.NewRequest("List", "/"+name)); err == nil {
			t.Errorf("listed symlink %s", name)
		}
		if f, err := handler.Fileread(sftp.NewRequest("Get", "/"+name+"/secret")); err == nil {
			f.(*os.File).Close()
			t.Errorf("read through symlink %s", name)
		}
		if err := handler.Filecmd(sftp.NewRequest("Mkdir", "/"+name+"/newdir")); err == nil {
			t.Errorf("mkdir through symlink %s", name)
		}
	}
	for _, path := range []string{"/outside/secret", "/inside/secret", "/outside/newfile", "/leaf"} {
		req := sftp.NewRequest("Put", path)
		// SFTP v3 WRITE (2), CREAT (8), TRUNC (16).
		req.Flags = 2 | 8 | 16
		if f, err := handler.Filewrite(req); err == nil {
			f.(*os.File).Close()
			t.Errorf("write through symlink %s", path)
		}
	}
	for _, check := range []struct{ path, want string }{{filepath.Join(outside, "secret"), "secret"}, {filepath.Join(dir, "real", "secret"), "inside"}} {
		data, err := os.ReadFile(check.path)
		if err != nil || string(data) != check.want {
			t.Errorf("symlink target changed: %q %v", data, err)
		}
	}
}

func TestVirtualRealPath(t *testing.T) {
	handler := &sharedFS{}
	for input, want := range map[string]string{
		"/": "/", ".": "/", "": "/", "/testdir/": "/testdir",
		"testdir/subdir/": "/testdir/subdir", "/testdir/..": "/",
		"/testdir/subdir/../": "/testdir", "/../../": "/",
		"/testdir//./subdir/": "/testdir/subdir",
	} {
		got, err := handler.RealPath(input)
		if err != nil || got != want {
			t.Errorf("RealPath(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"/bad:/../ok", "/bad\\name/", "/name./../ok", "/name /"} {
		if _, err := handler.RealPath(input); err == nil {
			t.Errorf("RealPath accepted invalid name %q", input)
		}
	}
}
