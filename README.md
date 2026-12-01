# PocketSFTP (v0.2.2 development prototype)

A foreground, temporary SFTP server in Go. No installed SSH daemon is needed.

## Status

Uncompiled and untested in the authoring environment (Go 1.23.2, no network access to the Go module proxy). Requires Go 1.26 or newer. This is a reviewable development prototype, not a production or internet-facing server. Do not expose it to untrusted clients yet.

## Build and test

```sh
go mod tidy
go test -race -timeout 60s ./...
CGO_ENABLED=0 go build -trimpath -o pocketsftp .
```

`go mod tidy` fetches the pinned direct dependencies and creates `go.sum`. Commit the generated `go.mod` and `go.sum` after review. The race detector requires a supported platform and C toolchain.

## Run (test locally first)

```sh
mkdir -p shared
printf 'Hello\n' > shared/hello.txt
./pocketsftp ./shared
```

In another terminal:

```sh
sftp -P 2222 guest@127.0.0.1
```

Verify the SHA256 host key fingerprint shown by the client against the server's output **before accepting it**, and enter the generated password. Each launch generates a different key; for subsequent local tests use a dedicated known-hosts file and remove only the old PocketSFTP entry when you expect a new key. Do not disable host key verification.

Try `ls`, `get hello.txt`, `put some-local-file.txt`, and `bye`. `Ctrl+C` in the server terminal closes sockets and stops the server. Uploads require a new filename by default. Clients may create and browse nested directories. To replace existing regular files, explicitly enable `--allow-overwrite`. Directory permission-only SETSTAT requests in writable mode are acknowledged but ignored for OpenSSH recursive upload compatibility; host permissions do not change. Other metadata changes and atomic rename uploads are denied.

For an explicitly chosen LAN address (trusted testing only):

```sh
./pocketsftp --listen 192.168.1.42:2222 ./shared
```

Replace that IP with your host's actual LAN IP. A host firewall may still block the port; the program does not change firewall settings. Options must precede the directory argument. `--read-only` disables uploads and directory creation. Existing directories remain browsable. `--allow-overwrite` and `--read-only` cannot be combined.

```sh
./pocketsftp --allow-overwrite ./shared
```

In OpenSSH sftp, use `mkdir`, `cd`, and `put -r local-directory` (without `-p`, because preserving metadata is unsupported). Overwrites truncate the existing file directly: interrupted uploads can leave partial files and simultaneous writes to the same file are not coordinated.

## Cross compilation

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o pocketsftp-linux-amd64 .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o pocketsftp-linux-arm64 .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o pocketsftp-windows-amd64.exe .
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -o pocketsftp-darwin-arm64 .
```

These are target-specific executables, not a single universal binary. Cross-platform builds and runtime behavior have not been verified yet.

## Design and limits

- `main.go`: CLI, ephemeral Ed25519 host key, random 192-bit password, signal handling.
- `server.go`: SSH handshake, SFTP-only sessions, connection tracking, shutdown.
- `filesystem.go`: nested directories and ordinary files; root-relative operations through `os.Root`; symlink components rejected; exclusive creation by default; opt-in overwrite; virtual REALPATH normalization for navigation; no remote deletion, renames, links, or metadata modification (directory chmod requests are acknowledged without changing modes in writable mode).
- Tests: path validation, symlink rejection, end-to-end loopback transfer, shell rejection, read-only mode, nested transfers, overwrite policy, symlink-component rejection, deletion rejection, shutdown.
- Only share a dedicated directory containing ordinary files. No hard links, device nodes, mounted directories, or untrusted local modifications. `os.Root` is not an OS sandbox; it does not prevent all access via hard links or mounts. Local changes can introduce races between file checks and opening. Run unprivileged.
- No disk quotas, upload size limits, idle-session timeouts, per-IP rate limits, atomic upload completion or comprehensive protocol/fuzz testing. Incomplete files may remain after disconnect. Eight connections max; authentication handshake deadline 15 seconds; three auth attempts per SSH connection.
- Password and host fingerprint appear in terminal output; share the password privately and verify the host fingerprint independently. No persistent server credential files are written.
- Default listen address is loopback only. No shell, forwarding, or service installation. No public exposure until a threat-model review and additional testing.

## Suggested next steps

Verify the build and tests on Linux, test with actual OpenSSH and GUI clients, add resource limits, then decide on public key authentication and platform-specific packaging.
