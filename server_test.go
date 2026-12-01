package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func TestSFTP(t *testing.T) {
	for _, mode := range []struct {
		name                string
		readonly, overwrite bool
	}{
		{"read-write", false, false}, {"read-only", true, false}, {"overwrite", false, true},
	} {
		name, readonly, overwrite := mode.name, mode.readonly, mode.overwrite
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "existing.txt"), []byte("hello"), 0600); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			_, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := ssh.NewSignerFromKey(key)
			if err != nil {
				t.Fatal(err)
			}
			cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
				if c.User() == "guest" && string(p) == "test-password" {
					return nil, nil
				}
				return nil, errors.New("denied")
			}}
			cfg.AddHostKey(signer)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				done <- serve(ctx, ln, cfg, &sharedFS{root: root, readOnly: readonly, allowOverwrite: overwrite})
			}()
			defer func() {
				cancel()
				select {
				case err := <-done:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(5 * time.Second):
					t.Error("server did not stop")
				}
			}()
			clientConfig := &ssh.ClientConfig{User: "guest", Auth: []ssh.AuthMethod{ssh.Password("test-password")}, HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), Timeout: 5 * time.Second}
			sshClient, err := ssh.Dial("tcp", ln.Addr().String(), clientConfig)
			if err != nil {
				t.Fatal(err)
			}
			defer sshClient.Close()
			// Use a separate SSH connection to test command rejection.
			// Closing a channel does not guarantee that the server has released
			// its session slot before another channel is requested.
			shellClient, err := ssh.Dial("tcp", ln.Addr().String(), clientConfig)
			if err != nil {
				t.Fatal(err)
			}
			defer shellClient.Close()
			session, err := shellClient.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			if err := session.Run("echo not allowed"); err == nil {
				t.Error("remote command accepted")
			}
			session.Close()
			shellClient.Close()
			client, err := sftp.NewClient(sshClient)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			entries, err := client.ReadDir("/")
			if err != nil || len(entries) != 1 || entries[0].Name() != "existing.txt" {
				t.Fatalf("list: %v %v", entries, err)
			}
			f, err := client.Open("/existing.txt")
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(f)
			f.Close()
			if err != nil || string(data) != "hello" {
				t.Fatalf("read: %q %v", data, err)
			}
			f, err = client.OpenFile("/existing.txt", os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
			if overwrite {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.Write([]byte("hi")); err != nil {
					f.Close()
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				f.Close()
				t.Fatal("overwrite accepted")
			}
			want := "hello"
			if overwrite {
				want = "hi"
			}
			data, err = os.ReadFile(filepath.Join(dir, "existing.txt"))
			if err != nil || string(data) != want {
				t.Fatalf("existing file: %q %v", data, err)
			}
			// Simultaneous read/write opens are intentionally unsupported.
			// Check a new path so denial is not confused with overwrite policy.
			if f, err := client.Create("/read-write-handle.txt"); err == nil {
				f.Close()
				t.Fatal("simultaneous read/write open accepted")
			}
			if _, err := os.Lstat(filepath.Join(dir, "read-write-handle.txt")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("rejected read/write open created a file or stat failed: %v", err)
			}
			if f, err := client.OpenFile("/existing.txt", os.O_CREATE|os.O_WRONLY|os.O_EXCL); err == nil {
				f.Close()
				t.Fatal("exclusive create accepted on existing file")
			}
			f, err = client.OpenFile("/new.txt", os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
			if readonly {
				if err == nil {
					f.Close()
					t.Fatal("read-only upload accepted")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if _, err = f.Write([]byte("upload")); err != nil {
					f.Close()
					t.Fatal(err)
				}
				if err = f.Close(); err != nil {
					t.Fatal(err)
				}
				data, err = os.ReadFile(filepath.Join(dir, "new.txt"))
				if err != nil || string(data) != "upload" {
					t.Fatalf("upload: %q %v", data, err)
				}
			}
			// Existing nested directories are browsable in all modes.
			if err := os.MkdirAll(filepath.Join(dir, "preexisting", "deep"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "preexisting", "deep", "seed.txt"), []byte("seed"), 0600); err != nil {
				t.Fatal(err)
			}
			info, err := client.Stat("/preexisting/deep")
			if err != nil || !info.IsDir() {
				t.Fatalf("nested stat: %v %v", info, err)
			}
			nested, err := client.ReadDir("/preexisting/deep")
			if err != nil || len(nested) != 1 || nested[0].Name() != "seed.txt" {
				t.Fatalf("nested list: %v %v", nested, err)
			}
			f, err = client.Open("/preexisting/deep/seed.txt")
			if err != nil {
				t.Fatal(err)
			}
			data, err = io.ReadAll(f)
			f.Close()
			if err != nil || string(data) != "seed" {
				t.Fatalf("nested read: %q %v", data, err)
			}
			// REALPATH requests from OpenSSH may retain trailing slashes,
			// dot and parent components.
			for input, want := range map[string]string{
				"/preexisting/": "/preexisting", "/preexisting/deep/": "/preexisting/deep",
				"/preexisting/deep/..": "/preexisting", "/../../": "/",
			} {
				got, err := client.RealPath(input)
				if err != nil || got != want {
					t.Fatalf("realpath %q: %q %v; want %q", input, got, err, want)
				}
			}
			before, err := os.Stat(filepath.Join(dir, "preexisting", "deep"))
			if err != nil {
				t.Fatal(err)
			}
			err = client.Chmod("/preexisting/deep", 0777)
			if (readonly && err == nil) || (!readonly && err != nil) {
				t.Fatalf("directory permission request: %v (read-only=%v)", err, readonly)
			}
			after, err := os.Stat(filepath.Join(dir, "preexisting", "deep"))
			if err != nil || before.Mode() != after.Mode() {
				t.Fatalf("directory mode changed or stat failed: %v %v", after, err)
			}
			if err := client.Chmod("/existing.txt", 0777); err == nil {
				t.Fatal("file chmod accepted")
			}
			if err := client.Chmod("/", 0777); err == nil {
				t.Fatal("root chmod accepted")
			}
			if err := client.Chtimes("/preexisting/deep", time.Now(), time.Now()); err == nil {
				t.Fatal("directory timestamp change accepted")
			}
			if err := client.Truncate("/existing.txt", 0); err == nil {
				t.Fatal("setstat truncate accepted")
			}
			if readonly {
				if err := client.Mkdir("/sub"); err == nil {
					t.Fatal("read-only mkdir accepted")
				}
				if f, err := client.OpenFile("/preexisting/deep/new.txt", os.O_CREATE|os.O_WRONLY|os.O_TRUNC); err == nil {
					f.Close()
					t.Fatal("read-only nested upload accepted")
				}
			} else {
				for _, path := range []string{"/sub", "/sub/deep"} {
					if err := client.Mkdir(path); err != nil {
						t.Fatal(err)
					}
				}
				f, err := client.OpenFile("/sub/deep/file.txt", os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.Write([]byte("nested")); err != nil {
					f.Close()
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(filepath.Join(dir, "sub", "deep", "file.txt"))
				if err != nil || string(data) != "nested" {
					t.Fatalf("nested upload: %q %v", data, err)
				}
				f, err = client.OpenFile("/sub/deep/file.txt", os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
				if overwrite {
					if err != nil {
						t.Fatal(err)
					}
					if _, err := f.Write([]byte("new")); err != nil {
						f.Close()
						t.Fatal(err)
					}
					if err := f.Close(); err != nil {
						t.Fatal(err)
					}
					data, err = os.ReadFile(filepath.Join(dir, "sub", "deep", "file.txt"))
					if err != nil || string(data) != "new" {
						t.Fatalf("nested overwrite: %q %v", data, err)
					}
				} else if err == nil {
					f.Close()
					t.Fatal("nested overwrite accepted")
				}
				if f, err := client.OpenFile("/sub/deep", os.O_CREATE|os.O_WRONLY|os.O_TRUNC); err == nil {
					f.Close()
					t.Fatal("directory overwrite accepted")
				}
				if err := client.RemoveDirectory("/sub/deep"); err == nil {
					t.Fatal("rmdir accepted")
				}
				if err := client.Rename("/sub/deep/file.txt", "/sub/deep/renamed.txt"); err == nil {
					t.Fatal("rename accepted")
				}
			}
			if err := client.Remove("/existing.txt"); err == nil {
				t.Fatal("delete accepted")
			}
		})
	}
}
