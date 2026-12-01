package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const maxConnections = 8

// Track every accepted socket, including connections still authenticating.
// Closing these sockets wakes both the SSH and SFTP protocol handlers.
func serve(ctx context.Context, listener net.Listener, cfg *ssh.ServerConfig, fs *sharedFS) error {
	var mu sync.Mutex
	var wg sync.WaitGroup
	clients := make(map[net.Conn]struct{})
	done := make(chan struct{})
	shutdown := make(chan struct{})
	go func() {
		defer close(shutdown)
		select {
		case <-ctx.Done():
		case <-done:
		}
		listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for c := range clients {
			c.Close()
		}
	}()
	defer func() { close(done); <-shutdown; wg.Wait() }()
	for {
		c, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		mu.Lock()
		if ctx.Err() != nil || len(clients) >= maxConnections {
			mu.Unlock()
			c.Close()
			continue
		}
		clients[c] = struct{}{}
		wg.Add(1)
		mu.Unlock()
		go func() {
			defer wg.Done()
			defer func() { c.Close(); mu.Lock(); delete(clients, c); mu.Unlock() }()
			handleConnection(c, cfg, fs)
		}()
	}
}

func handleConnection(raw net.Conn, cfg *ssh.ServerConfig, fs *sharedFS) {
	// Limit time spent on unauthenticated sockets.
	if err := raw.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return
	}
	conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	if err := raw.SetDeadline(time.Time{}); err != nil {
		return
	}
	log.Printf("authenticated: %s", raw.RemoteAddr())
	defer log.Printf("disconnected: %s", raw.RemoteAddr())
	go ssh.DiscardRequests(requests)
	// Only one session per connection. No TCP forwarding, shell, or exec.
	active := make(chan struct{}, 1)
	var wg sync.WaitGroup
	defer wg.Wait()
	for incoming := range channels {
		if incoming.ChannelType() != "session" {
			incoming.Reject(ssh.UnknownChannelType, "only SFTP sessions supported")
			continue
		}
		select {
		case active <- struct{}{}:
		default:
			incoming.Reject(ssh.ResourceShortage, "one session per connection")
			continue
		}
		ch, reqs, err := incoming.Accept()
		if err != nil {
			<-active
			continue
		}
		wg.Add(1)
		go func() { defer wg.Done(); defer func() { <-active }(); handleSession(ch, reqs, fs) }()
	}
}

func handleSession(ch ssh.Channel, requests <-chan *ssh.Request, fs *sharedFS) {
	defer ch.Close()
	for req := range requests {
		var subsystem struct{ Name string }
		allowed := req.Type == "subsystem" && ssh.Unmarshal(req.Payload, &subsystem) == nil && subsystem.Name == "sftp"
		if req.WantReply {
			if err := req.Reply(allowed, nil); err != nil {
				return
			}
		}
		if !allowed {
			continue
		}
		// Reject subsequent requests while the SFTP stream is running.
		go ssh.DiscardRequests(requests)
		handler := sftp.Handlers{FileGet: fs, FilePut: fs, FileCmd: fs, FileList: fs}
		srv := sftp.NewRequestServer(ch, handler)
		defer srv.Close()
		if err := srv.Serve(); err != nil && !errors.Is(err, io.EOF) {
			log.Printf("SFTP session: %v", err)
		}
		return
	}
}
