# Plug HTTPS transport modes

Plug supports two explicit external HTTPS postures in the `transport` section
of `.plug/config.yaml`.

```yaml
auth:
  mode: authenticated
transport:
  mode: native-tls
  cert_file: certs/server.pem
  key_file: certs/server-key.pem
```

`native-tls` loads both files before the store opens, terminates TLS in Plug,
and enforces TLS 1.2 or newer. The files must be a matching certificate and
private key. Startup refuses missing, unreadable, malformed, or mismatched
files.

```yaml
auth:
  mode: authenticated
transport:
  mode: trusted-proxy
  trusted_proxies: [192.0.2.0/24, 2001:db8:1234::/48]
```

`trusted-proxy` serves plain HTTP to the configured proxy. The list must contain
at least one valid CIDR. Plug trusts forwarded metadata only when the immediate
TCP peer is inside one of those prefixes. A peer outside the list cannot use
forwarded headers to change request identity, origin, host, scheme, or client
address.

The effective request values use the first `Forwarded` element when present.
For each field, a valid `Forwarded` parameter takes precedence over its
`X-Forwarded-*` counterpart. Plug reads `proto`, `host`, and `for`, then falls
back to `X-Forwarded-Proto`, `X-Forwarded-Host`, and the first value of
`X-Forwarded-For`. Invalid values are ignored and the direct request value is
retained. The effective scheme and host are used for every Host/Origin and TLS
posture decision. The effective client address is used for peer-aware checks.

An omitted `transport` section preserves the historical loopback HTTP behavior
and ignores forwarded headers. Either explicit transport mode requires
`auth.mode: authenticated`, because both modes are intended for off-host
access. The stock CLI does not add an authentication provider or OIDC settings.
Operators must select an existing authenticated provider through host
composition or an injected integration-test provider. Choosing a transport mode
alone therefore does not make the stock CLI remotely usable.
