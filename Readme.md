# selfcert

This is a library and CLI tool for generating self-signed TLS certificates.
It is a port of [`self-cert`](https://github.com/jsumners/self-cert) with some
minor improvements.

## Example

```sh
selfcert --expires 2050-04-01 --domains foo.example.com,bar.example.com > cert.pem
```

## Installation

### Library

```sh
go get https://github.com/jsumners/go-selfcert@latest
```

### Go Install

This tool can be installed through Go's
[`install`](https://go.dev/ref/mod#go-install) command:

```sh
go install github.com/jsumners/go-selfcert@latest
```

### Manual Install

1. Navigate to the [releases page](https://github.com/jsumners/go-selfcert/releases).
2. Download the tarball associated with your platform.
3. Extract the tarball and place the binary in a directory within your `PATH`.

## Contributing

1. Clone repo
2. `go mod tidy`
3. `go tool task --list-all` to see available tasks

Open a PR with your changes.

## License

[Blue Oak Model License 1.0.0](https://blueoakcouncil.org/license/1.0.0)
