# Security assessment: vault-server on the internet

Date: 2026-12-01. Version reviewed: 0.3.1 (main at `c092d14`), with the
fixes from the release after it. Scope: the server program, its systemd
service and Docker setup, for a server that **anyone on the internet can
reach**. The vault apps and the vault file format are out of scope (see the
vault repo's `docs/threat-model.md`).

## Summary

No way was found for a stranger to read, change or delete a vault, take
over a device, or run code on the server. The vault file is end-to-end
encrypted, so even someone who takes over the server learns no item or
password.

The weak points were about **disturbing** the server, and one was serious
for a public server: a few addresses could lock every device out by holding
connections open. That and the smaller ones are fixed in the release after
0.3.1. What is left is listed under "Remaining risks".

## How it was checked

- Read every source file (about 3,000 lines), the systemd unit, the
  Dockerfile and `compose.yaml`.
- Ran attacks against a local server on Linux: 512 silent connections from
  8 addresses, TLS 1.2 and older (refused), wrong admin keys and tokens,
  oversized live-update messages, too many vaults.
- `cargo audit` and `cargo deny` over all 326 dependencies.
- The test suite: 17 unit and 25 end-to-end tests over real TLS, 5 of them
  covering these findings.

## What holds up well

| Area | Finding |
|---|---|
| Secrets | Device tokens, join tickets and the admin key are 256 random bits each; guessing one is not feasible. Tokens and tickets are stored only as SHA-256, so a copy of the database does not let anyone in. The admin key is compared in constant time |
| Encryption in transit | TLS 1.3 only, hybrid post-quantum key exchange X25519MLKEM768 preferred (checked with OpenSSL 4.1); since then it is the only one (release notes, Unreleased). Devices pin the server's own authority by fingerprint, so a public certificate is not needed and a fake server is refused |
| What leaks | The answers do not say whether a vault exists ("unknown mailbox or wrong token" for both). The server sees sizes, times, device names and addresses, never content |
| Join links | One use, ten minutes, at most 5 unused per vault |
| Input | Ids and tokens are checked against strict formats before any database call; all SQL uses parameters; device names are cut to 64 characters with control characters removed |
| Writes | A save needs the version it was merged from (no lost updates); 60 saves a minute per vault; 4 MiB per file; 2 minutes for it to arrive |
| Service | Runs as its own user with an empty capability set, read-only system, private /tmp and devices, a system call filter and no new privileges. Docker: read-only, all capabilities dropped |
| Backups | Sealed to a post-quantum backup key (X-Wing) whose secret half the server never keeps |

## Findings and fixes

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | **High** for a public server | **Connection flood locks devices out.** 512 places, 64 per address: 8 addresses each holding 64 silent connections filled the server, refreshed every 20 seconds. Tested: real requests got no answer | A newcomer now takes the place of the oldest connection that has not shown a valid token or the admin key; devices' connections are never pushed out. Tested: with 512 silent connections held, a real request is answered in 0.1 s |
| 2 | Medium | **IPv6 bypass of the per-address limit.** One computer usually has a whole /64 (2^64 addresses) | Counted per /64 |
| 3 | Medium | **No record of guessing.** Refusals were not logged, so nothing like fail2ban could act and the owner could not see attacks | `refused request from ADDRESS: REASON` at warn level, throttled to one line per address per 10 s; fail2ban filter and jail in `contrib/fail2ban/` |
| 4 | Medium | **Disk could be filled by a stolen device.** Every joined device holds the admin key, which can make any number of vaults (up to 80 MiB of history each) | At most 1000 vaults by default, `VAULT_SERVER_MAX_VAULTS` |
| 5 | Low | **Big live-update messages.** The WebSocket library's defaults allowed 64 MiB messages from a device | 1 KiB messages and frames |
| 6 | Low | **Dead live-update sockets** stayed open until TCP gave up | Ping every minute |
| 7 | Low | `cargo audit` failed: curve25519-dalek 4.1.3 (RUSTSEC-2026-0620, AVX-512 code that stable builds never use) | Built with the current vault-core (5.1.0) |
| 8 | Info | Open-file limit was the systemd default (1024 soft) | `LimitNOFILE=8192` |

## Remaining risks (by design, or for later)

- **A stolen, unlocked device** can delete the server copy of its vault or
  remove other devices, as any device can (that is how you cut off a lost
  phone). Every device keeps its own full copy, and backups (user guide
  section 9) restore the server copy. Remove a lost device at once.
- **The admin key is in every joined vault.** Setup needs it on the first
  device, and the vault shares it with devices that join. Finding 4 limits
  the harm; a later version could keep it only on the server owner's device.
- **Large floods from many addresses** (thousands of addresses, or sheer
  bandwidth) are beyond any single program. A hosting provider's DDoS
  protection, or keeping the server behind a VPN (user guide 10.1), covers
  that.
- **Version shown to anyone** at `/v1`. Clients use it; it helps an attacker
  only if an old version with a known flaw is running, so keep it updated.
- **The certificate authority's private key lives on the server**, so
  someone who takes over the server can impersonate it. Such a person still
  cannot read vaults.

## What to do when running it on the internet

The user guide, section 10.2, has the steps: newest version, the Linux
service, only port 8443 open, fail2ban, backups off the server, and a look at
the log now and then. Through a VPN (section 10.1) is still the safer choice
when it is possible.
