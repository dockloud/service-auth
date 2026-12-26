# service-auth

A Go library for authenticating service-to-service requests using HMAC-SHA256 signatures.

`service-auth` provides a shared authentication mechanism for internal communication between services. It supports HTTP requests and unary gRPC calls, allowing services to verify the identity of their callers without relying on user-facing authentication tokens.

## Features

- HMAC-SHA256 request signing.
- Timestamp-based protection against replay of stale requests.
- Key identification and resolution through a customizable `KeyResolver` interface.
- HTTP client transport and server middleware.
- gRPC unary client and server interceptors.
- Configurable request body and message size limits.
- Authenticated caller information available through `context.Context`.

## Architecture

The library is divided into three packages:

| Package | Responsibility |
| --- | --- |
| `core` | Request signing, signature verification, key resolution interfaces, and authenticated principal management. |
| `grpcauth` | gRPC unary client and server interceptors. |
| `httpauth` | HTTP client transport and server middleware. |

Both HTTP and gRPC adapters use the same signing and verification logic from the `core` package.

## How It Works

1. The calling service signs an outgoing request using its secret key.
2. The signature, key ID, and timestamp are attached to the request.
3. The receiving service extracts the authentication credentials.
4. The receiver resolves the corresponding key and verifies the request signature.
5. If verification succeeds, the authenticated service identity is added to the request context.

The signature covers the key ID, timestamp, request method, request target, and SHA-256 hash of the request body.

## Security Defaults

| Setting | Default |
| --- | --- |
| Signature algorithm | HMAC-SHA256 |
| Minimum secret length | 32 bytes |
| Maximum clock skew | 5 minutes |
| Maximum HTTP body size | 10 MiB |
| Maximum gRPC message size | 10 MiB |

The maximum clock skew and request size limits can be configured when creating the corresponding components.

## Installation

```bash
go get github.com/dockloud/service-auth
```

## Usage

### Core

Create a signer using the credentials of the calling service:

```go
key := serviceauth.Key{
    ID:      "gateway-key",
    Service: "gateway",
    Secret:  []byte("your-secret-key-at-least-32-bytes"),
}

signer, err := serviceauth.NewSigner(key)
if err != nil {
    return err
}
```

On the receiving side, implement `KeyResolver` to provide keys by their IDs and create a verifier:

```go
type KeyResolver interface {
    ResolveKey(ctx context.Context, keyID string) (serviceauth.Key, error)
}

verifier, err := serviceauth.NewVerifier(resolver, 0)
if err != nil {
    return err
}
```

Passing `0` as the maximum clock skew enables the default five-minute window.

### gRPC

Create client and server interceptors:

```go
clientInterceptor, err := grpcauth.NewClientInterceptor(signer, 0)
if err != nil {
    return err
}

serverInterceptor, err := grpcauth.NewServerInterceptor(verifier, 0)
if err != nil {
    return err
}
```

The client interceptor signs outgoing unary RPC requests, while the server interceptor verifies incoming requests.

### HTTP

For outgoing HTTP requests, use the provided transport:

```go
transport, err := httpauth.NewTransport(
    http.DefaultTransport,
    signer,
    0,
)
if err != nil {
    return err
}

client := &http.Client{
    Transport: transport,
}
```

For incoming requests, wrap an HTTP handler with the authentication middleware:

```go
middleware, err := httpauth.NewMiddleware(verifier, 0)
if err != nil {
    return err
}

handler := middleware(nextHandler)
```

## Authenticated Principal

After successful verification, the library stores the caller's identity in the request context.

Retrieve it using:

```go
principal, ok := serviceauth.PrincipalFromContext(ctx)
if !ok {
    // No authenticated service identity in the context.
}

fmt.Println(principal.Service)
fmt.Println(principal.KeyID)
```

The `Principal` contains the authenticated service name and the ID of the key used to sign the request.

## Requirements

- Go 1.26 or later.
- `google.golang.org/grpc`
- `google.golang.org/protobuf`

## Testing

Run the test suite:

```bash
go test ./...
```
