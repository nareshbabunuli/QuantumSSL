# Quantum SSL — Post-Quantum TLS Toolkit

Live site: https://quantumssl.co.uk/

Quantum SSL helps you check whether a domain is ready for post-quantum TLS, and generate the keys and certificates you need to move a server to it.

## What it is, in plain words

Today, most websites use classical cryptography (RSA / ECDSA) for their certificates, and a classical key exchange for the TLS handshake.

Quantum SSL does two separate things, and they must not be mixed up:

1. **Certificate** — proves who the server is. Here it is signed with **ML-DSA-44** (NIST FIPS 204).
2. **Handshake / key exchange** — agrees the secret keys for the TLS connection. Here it uses **X25519MLKEM768**, a hybrid of classical X25519 and post-quantum **ML-KEM-768** (NIST FIPS 203).

A site is **full PQC** only when *both* are post-quantum. If only the handshake is, the site is **hybrid**. If neither is, it is **classical**.

## What the generator makes

Click **Generate PQC certificate** on the site and you get, for your domain:

- `leaf.crt` — signed **ML-DSA-44** leaf certificate
- `leaf.key` — leaf private key (keep secret)
- `ca.crt` / `ca.key` — the private test CA that signed it
- `leaf.csr` — certificate signing request
- `kem-768.key` / `kem-768.pub` — **ML-KEM-768 keypair for the handshake only**

There is **no ML-KEM certificate**. ML-KEM never signs a certificate — it only agrees TLS session keys. If you see "ML-KEM certificate" anywhere, that is wrong.

The certificates are signed by a **private test CA**. They are **not browser-trusted**. Do not install them on a live site expecting browsers to accept them. They are for testing, Cloudflare Authenticated Origin Pulls, and controlled OpenSSL 3.5+ servers. Public browsers will reject private CAs until public CAs issue ML-DSA certificates.

Files are generated live by OpenSSL 3.5 on the server, verified (`openssl verify`, ML-DSA sign/verify, ML-KEM round-trip), and the server temp files are deleted after the response. Private keys are never logged. Limit: 30 generations per day.

## Use the generated files in Nginx

Use our library, `nginx-pqc-migration`, to convert a classical Nginx config to PQC. It installs the ML-DSA-44 certificate and key, sets TLS 1.3 only, and enables the X25519MLKEM768 handshake.

```sh
npm install -g nginx-pqc-migration

# Dry-run first — nothing is written
npx nginx-pqc-migration --config ./my.conf --domain example.com \
  --cert ./example.com.leaf.crt --key ./example.com.leaf.key \
  --ca ./example.com.ca.crt --serve-test

# Apply, only on a copy of your config — never on /etc/nginx directly
npx nginx-pqc-migration --config ./my.conf --domain example.com \
  --cert ./example.com.leaf.crt --key ./example.com.leaf.key \
  --ca ./example.com.ca.crt --apply

# Verify after installing
npx nginx-pqc-migration verify --host 127.0.0.1 --port 18444 \
  --ca ./example.com.ca.crt --config ./migrated.conf
```

Package: https://www.npmjs.com/package/nginx-pqc-migration
Repo: https://github.com/nareshbabunuli/nginx-pqc-migration

## Check a domain

Enter a domain on the site and it reports, separately:

- **Certificate** — signature algorithm, public key, issuer, expiry, trust chain. Source: public Certificate Transparency logs (crt.sh) and the live VM `/verify` endpoint.
- **Handshake** — TLS version, negotiated group, cipher. Source: a real server-side TLS probe.

If a source does not answer, the page says so. No result is ever filled in by guesswork.

## Run the site locally

```sh
npm install
npm run build
npm run preview
```

The frontend is React + Vite. The generation and verification backend is an OpenSSL 3.5 engineering server (not in this repo).

## Limits

- TLS 1.3 only after migration — older clients that cannot do TLS 1.3 will not connect.
- Nginx must be built against OpenSSL 3.5+ (a distro Nginx linked to OpenSSL 3.0 cannot load an ML-DSA certificate).
- Cloudflare's edge certificate is classical — that is expected. Check the origin directly for the ML-DSA-44 certificate.
