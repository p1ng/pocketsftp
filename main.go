package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"golang.org/x/crypto/ssh"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:2222", "TCP address to listen on")
	readOnly := flag.Bool("read-only", false, "disable uploads and directory creation")
	allowOverwrite := flag.Bool("allow-overwrite", false, "allow truncating existing regular files during uploads")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Usage: pocketsftp [options] DIRECTORY")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		return errors.New("specify exactly one shared directory")
	}
	if *readOnly && *allowOverwrite {
		return errors.New("--read-only and --allow-overwrite cannot be combined")
	}
	dir, err := filepath.Abs(flag.Arg(0))
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	// All credentials and the host key exist only for this process lifetime.
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	password := base64.RawURLEncoding.EncodeToString(secret)
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		return err
	}
	const username = "guest"
	cfg := &ssh.ServerConfig{
		MaxAuthTries: 3,
		PasswordCallback: func(c ssh.ConnMetadata, supplied []byte) (*ssh.Permissions, error) {
			valid := subtle.ConstantTimeCompare(supplied, []byte(password))
			if c.User() != username || valid != 1 {
				return nil, errors.New("authentication failed")
			}
			return nil, nil
		},
	}
	cfg.AddHostKey(signer)
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	mode := "download + new-file upload + mkdir"
	if *allowOverwrite {
		mode = "download + upload + overwrite + mkdir"
	}
	if *readOnly {
		mode = "read only"
	}
	fmt.Printf("PocketSFTP prototype\nDirectory: %s\nListening: %s\nMode: %s\nUsername: %s\nPassword: %s\nHost key: %s\nPress Ctrl+C to stop.\n", dir, listener.Addr(), mode, username, password, ssh.FingerprintSHA256(signer.PublicKey()))
	return serve(ctx, listener, cfg, &sharedFS{root: root, readOnly: *readOnly, allowOverwrite: *allowOverwrite})
}
