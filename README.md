# cffNET — The internet, reinvented

cffNET is the whole internet, built from zero.

It does every job the current internet does: web pages, mail, chat, voice and video,
file transfer, naming, routing and trust. It does them with new parts, written for this
project. It is not a layer on top of the old internet and it shares no protocol with it.

The current internet is a pile of separate systems that grew over 40 years: IP for
addressing, TCP and UDP for transport, DNS for names, TLS and a certificate authority
(CA) system for trust, plus a different protocol for mail, chat and media. cffNET is one
stack with one packet format that does all of those jobs. The next section maps each
old part to its replacement.

> **Status: specification only.** This repository has the design, not the code.
> The `Makefile` is empty and the `src/` tree does not exist yet. All file paths,
> libraries and commands in this document are the agreed target, not current facts.
> See [Roadmap](#roadmap).

**Spec version:** cffNET/1.0-draft
**License:** BSD 2-Clause (see `LICENSE`)
**Maintainer:** cff.sh

---

## Contents

1. [Design goals](#design-goals)
2. [Non-goals](#non-goals)
3. [The whole internet, from zero](#the-whole-internet-from-zero)
4. [Architecture](#architecture)
5. [Addressing](#addressing)
6. [Packet format](#packet-format)
7. [Layer 1 — Link](#layer-1--link)
8. [Layer 2 — Route](#layer-2--route)
9. [Layer 3 — Session](#layer-3--session)
10. [Layer 4 — Content](#layer-4--content)
11. [Services](#services)
12. [Security model](#security-model)
13. [Quality of service](#quality-of-service)
14. [Operations](#operations)
15. [cffGW — gateway to TCP/IP](#cffgw--gateway-to-tcpip)
16. [API](#api)
17. [Repository layout](#repository-layout)
18. [Build](#build)
19. [Testing](#testing)
20. [Compatibility and versioning](#compatibility-and-versioning)
21. [Roadmap](#roadmap)
22. [Contributing](#contributing)

---

## Design goals

| # | Goal | How cffNET meets it |
|---|------|---------------------|
| G1 | No central authority | Names are self-certifying. No CA, no root zone, no ICANN. |
| G2 | Encrypted by default | Every packet after the handshake is encrypted. Plain text is not a mode. |
| G3 | Identity, not location | The address is a public key hash. It does not change when the host moves. |
| G4 | One stack, not five | No IP + TCP + UDP + DNS + TLS. Four layers with one packet format. |
| G5 | Cheap on small devices | Fixed 16-byte header. No per-packet signature check. Fits in 512 KB of RAM. |
| G6 | Interoperable during migration | cffGW speaks TCP/IP on one side and cffNET on the other. |
| G7 | Multipath and migration | One session can run on Wi-Fi and mobile at the same time, and survive an address change. |
| G8 | Honest failure | No silent drop. Errors are signed and returned to the sender. |

---

## Non-goals

- cffNET does **not** replace the physical layer. It runs on Ethernet, Wi-Fi, cellular,
  a serial link or a Unix pipe.
- cffNET does **not** give you anonymity against a global observer. It hides payloads and
  resists tampering. It does not hide traffic patterns. Onion routing can run on top.
- cffNET does **not** keep IPv4 compatibility in the core. That work belongs to cffGW.

---

## The whole internet, from zero

Every service the current internet gives you has a cffNET counterpart. The behaviour is
the same. The parts are new.

| Job | Current internet | cffNET from zero | Where |
|-----|------------------|------------------|-------|
| Addressing | IPv4 / IPv6 | cffID + route tag | L2 |
| Host discovery | DHCP, ARP, ND | link discovery + name record | L1 |
| Reliable transport | TCP | streams | L3 `0x10`–`0x13` |
| Unreliable transport | UDP | datagrams | L3 `0x20` |
| Encryption and trust | TLS + CA system | session crypto + key-hash check | L3 handshake |
| Names | DNS, root zone, ICANN | signed name records in the DHT | L4 |
| Web | HTTP over TLS | service 3, objects with ranges | L4 |
| Mail | SMTP, IMAP | service 20 (push), 21 (sync) | L4 |
| Chat and presence | XMPP, proprietary APIs | service 30, 31 (streams + datagrams) | L3/L4 |
| Voice and video | RTP, WebRTC | service 40, 41 on `REALTIME` datagrams | L3 |
| File transfer | FTP, BitTorrent | `OBJECT_GET` with Merkle proofs | L4 |
| Time | NTP | signed `TIME` TLV, service 50 | L4 |
| Remote shell | SSH | service 2, encrypted by default | L3 |
| Inter-domain routing | BGP, autonomous systems | DHT + relay credits | L2 |
| Content delivery | CDN | object cache on any relay | L4 |
| Registry | ICANN, RIRs, IANA | one text file in `registry/` | repo |
| Public key infrastructure | certificate authorities | own the key, own the name | L3 |

Three consequences follow from this map:

1. **Nothing to intercept.** There is no plain-text port and no CA to compel. A session
   that does not pass the key-hash check never starts.
2. **Nothing to seize.** There is no root zone and no address registry to take over.
   A name belongs to a key, and the key belongs to its holder.
3. **One handshake for everything.** The web, mail and video do not each carry their own
   TLS. The session is already encrypted when the first byte of an object arrives.

The rest of this document is the technical detail of that stack.

---

## Architecture

Four layers. Each layer has one job. A layer never reads the header of another layer
except through the interfaces below.

```
        application
            |  cff_stream_read / cff_stream_write / cff_object_get
+-----------+-------------------------------------------------------+
| L4  Content   objects, names, signed records, DHT lookups        |
+------------------------------------------------------------------+
| L3  Session   streams, reliability, congestion, encryption        |
+------------------------------------------------------------------+
| L2  Route     cffID lookup, route tags, path selection            |
+------------------------------------------------------------------+
| L1  Link      frames over a medium, MTU, neighbour discovery      |
+------------------------------------------------------------------+
            |
        medium (Ethernet / Wi-Fi / LTE / TUN / pipe)
```

The service number (the "port") lives in the L3 stream-open frame. The name lives in L4.
The route lives in L2. There is no separate DNS packet and no separate TLS handshake.

---

## Addressing

### cffID — 256 bits

```
cffID = BLAKE3-256(public_key_ed25519)     // 32 bytes
```

An address is a hash of a key pair. To own an address, you must hold the private key.
The first 8 bytes of the cffID are the **route tag**. Routers match on the tag, not on
the full address, so the routing table is small.

| Property | Value |
|----------|-------|
| Length | 32 bytes / 256 bits |
| Route tag | bytes 0..7 of the cffID |
| Text form | base32, lower case, 52 chars, no padding |
| Separator | `:` every 4 chars, optional |
| Example | `cff1qk7m4xzr9t2vn8p3h6wb5js0dgfyae4uc2lx9t7rk3mv8pq5nhzd6ft:` |

### Derived identifiers

| Name | Rule | Use |
|------|------|-----|
| Flow ID | first 8 bytes of BLAKE3(session secret, handshake transcript) | Header field for established sessions |
| Object ID | BLAKE3-256(body) | Content addressing in L4 |
| Name record ID | BLAKE3-256(owner_pubkey ‖ label) | DHT key for a name |

There is no NAT. A cffID names a host, not an interface. A host with three links has one
cffID and three paths.

---

## Packet format

All numbers are big-endian. Varints follow the QUIC rule (1–8 bytes, top bits give the
length). Every packet on the wire is one of these.

### Fixed header — 16 bytes

| Offset | Size | Field | Notes |
|--------|------|-------|-------|
| 0 | 1 | `version` | `1` in this draft |
| 1 | 1 | `type` | see table below |
| 2 | 2 | `flags` | bit 0 `ENCRYPTED`, bit 1 `TLV_PRESENT`, bit 2 `ECN`, bit 3 `FIRST_FRAGMENT`, bit 4 `LAST_FRAGMENT`, bits 5–15 reserved (must be 0) |
| 4 | 4 | `length` | bytes after the 16-byte header, including TLVs and tag |
| 8 | 8 | `flow_id` | 0 until the session exists |

### Packet types

| Value | Name | Header body | Encrypted |
|-------|------|-------------|-----------|
| `0x01` | `HELLO` | 32 B src cffID, 32 B dst cffID, 64 B handshake | no |
| `0x02` | `HELLO_ACK` | 32 B src cffID, 32 B dst cffID, 96 B handshake | no |
| `0x03` | `PATH_CHALLENGE` | 16 B nonce | yes |
| `0x04` | `PATH_REPLY` | 16 B nonce | yes |
| `0x10` | `STREAM_OPEN` | varint stream, u16 service, u16 window | yes |
| `0x11` | `STREAM_DATA` | varint stream, varint offset, data | yes |
| `0x12` | `STREAM_CLOSE` | varint stream, u8 reason | yes |
| `0x13` | `STREAM_RESET` | varint stream, u8 error | yes |
| `0x20` | `DATAGRAM` | u16 service, data | yes |
| `0x30` | `ACK` | varint count, then (varint range, varint gap) pairs | yes |
| `0x31` | `PING` | – | yes |
| `0x32` | `GOAWAY` | u8 code, varint last stream | yes |
| `0x40` | `OBJECT_GET` | varint stream, 32 B object ID | yes |
| `0x41` | `OBJECT_PUSH` | varint stream, 32 B object ID, proof | yes |
| `0x50` | `NAME_RESOLVE` | varint stream, 32 B name record ID | yes |
| `0x51` | `NAME_RECORD` | varint stream, signed record | yes |
| `0x60` | `ERROR` | u8 code, varint stream, utf8 text | yes |
| `0x7F` | `PADDING` | zeros | yes |

Types `0x01` and `0x02` are the only packets the first router can read. Everything else
has an opaque body.

### Extension TLVs

When `TLV_PRESENT` is set, the body ends with:

```
varint count
repeat count times: u1 type | varint len | bytes value
```

Unknown TLV types must be skipped. This keeps the header stable for ten years.

### Fragmenting

cffNET does not fragment in the network. A packet must fit the path MTU. L3 splits a
stream into `STREAM_DATA` frames. `FIRST_FRAGMENT` and `LAST_FRAGMENT` mark the ends of a
large object in L4. IPv4-style reassembly does not exist.

| Medium | Default MTU |
|--------|-------------|
| Minimum required | 1280 |
| Ethernet / Wi-Fi | 1400 (1500 minus tunnel headroom) |
| Loopback / pipe | 9216 |

---

## Layer 1 — Link

The link layer moves frames between two neighbours. It has three backends:

| Backend | File (planned) | Use |
|---------|----------------|-----|
| `udp` | `src/link/udp.c` | works everywhere, the default, port 7717 |
| `raw` | `src/link/raw.c` | Ethernet via `AF_PACKET`, EtherType `0x88B5` (experimental) |
| `tun` | `src/link/tun.c` | kernel `tun` device, for cffGW and for VMs |

Frame format on the medium:

```
u32 magic = 0x6366664E ("cffN")
u8  link_version = 1
u8  flags
u16 mtu
then: 0..n packets, each with the 16-byte fixed header
```

Several packets share one frame when possible (frame packing). Over UDP the magic is not
used; the UDP payload **is** a packet.

Neighbour discovery uses one multicast group per medium (`ff02::cff1` over UDP6,
`01:00:5e:cf:f0:01` over raw). A `HELLO` on that group means "I am here".

---

## Layer 2 — Route

Routing has two modes. A host uses mode A first, then learns mode B.

### Mode A — direct or relay path

1. The sender floods a `NAME_RESOLVE` for the route tag to its neighbours, with hop
   limit 4 and a 200 ms budget.
2. A neighbour that has the tag answers with its own cffID.
3. The sender opens a session to that neighbour and sends `STREAM_OPEN` with a
   `RELAY` TLV that contains the final cffID.

Relays are paid in bandwidth credits, not money by default. A relay never sees plain
text, so an untrusted relay is safe to use.

### Mode B — DHT

Every node runs Kademlia over cffNET sessions.

| Parameter | Value |
|-----------|-------|
| Key space | 256 bits |
| Bucket size k | 20 |
| Parallel lookups α | 3 |
| Iterations | 8 |
| Node record TTL | 30 min |
| Node record signed by | the node's Ed25519 key |

A DHT node record holds the node's cffID, its current paths (medium, cost, latency) and
a signature. A path hint is a claim, not a fact. L3 checks it.

### Path selection

The sender scores paths by:

```
score = (1 / (rtt_ms + 1)) * reliability - cost_weight * cost
```

It then uses the best path, keeps the second best warm, and sends a `PING` on it every
10 s (multipath). Migration is free: the cffID does not change, so a session survives a
new IP, a new Wi-Fi or a new cell tower. `PATH_CHALLENGE` proves the new path belongs to
the same peer.

### Routing table size

Because routers match on 8-byte route tags, a table of 1 M entries needs 16 MB plus
pointers. A home router holds 2 000 entries in under 100 KB.

---

## Layer 3 — Session

L3 gives you streams, reliability, congestion control and encryption. There is no
unencrypted mode.

### Handshake — Noise XX, 1 RTT

```
client                                         server
  |  HELLO: e                                     |
  |  -------------------------------------------> |
  |                                               |  s, ee, se, es
  |  <------------------------------------------- |  HELLO_ACK: e, ee, se, es, cert
  |  s, se, es                                    |
  |  STREAM_OPEN(...)  [first encrypted packet]   |
  |  -------------------------------------------> |
```

| Item | Choice |
|------|--------|
| Pattern | Noise XX (1 RTT), Noise IK for known peers (1 RTT with 0-RTT data) |
| Key exchange | X25519 |
| Signatures | Ed25519 |
| Cipher | ChaCha20-Poly1305 (AEAD, 16-byte tag) |
| Hash / KDF | BLAKE3 |
| Nonce | 96-bit, strictly increasing per key, never reused |
| Key update | every 2^30 packets or 1 hour, triggered by `KEY_UPDATE` TLV |
| Certificate | self-signed, contains the public key and the list of service numbers |

The peer checks that `BLAKE3(cert.public_key) == dst_cffID`. That one check replaces the
whole CA system. If the hash does not match, the connection fails with `ERROR 0x03`.

0-RTT data is allowed for idempotent service numbers only (flagged in the record). It is
resent if the server rejects it.

### Streams

`STREAM_OPEN` carries `stream_id`, `service` (u16) and an initial window. Stream IDs are
odd from the client and even from the server, so both sides can open without a lock.
A stream closes on `STREAM_CLOSE`, or on `STREAM_RESET` for an error.

Flow control is two-level: per stream and per session, both credit-based with 16-bit
windows and `MAX_DATA` TLVs. A zero window is never a deadlock; the receiver must send
`MAX_DATA` within 2 RTO.

### Congestion control

The default controller is a BBRv3-style model-based controller.

| Value | Default |
|-------|---------|
| Initial cwnd | 10 × MTU |
| Minimum cwnd | 4 × MTU |
| Loss detection | packet threshold 3, time threshold 9/8 × max(srtt, 1 ms) |
| RTT smoothing | EWMA, α = 1/8 |
| ECN | on when the path supports it, L4S marking for low-latency streams |
| Pacing | 2.5 × cwnd per RTT, token bucket in 1 ms ticks |

A stream can ask for a different controller with a `CC` TLV (`cubic`, `bbr`, `static` for
real-time media). Unknown controllers fall back to the default.

### Datagrams

`DATAGRAM` packets carry unreliable, unordered data. A real-time stream uses them and
sets the `ECN` flag for L4S queueing. Payload size must keep the packet under the path
MTU. There is no retransmission and no ordering, exactly like UDP, but encrypted and
congestion-safe.

---

## Layer 4 — Content

L4 has three jobs: content addressing, names and record storage.

### Content addressing

```
cff://b3:<base32 blake3-256 of body>
```

An `OBJECT_GET` returns the object and every chunk's hash. The receiver checks each
chunk. A chunk that fails its hash is dropped and requested again from another peer.
Objects are Merkle trees, so one bad chunk does not poison the file.

| Item | Value |
|------|-------|
| Hash | BLAKE3-256 |
| Chunk size | 16 KiB (tree leaves) |
| Proof | Merkle path from leaf to root, included in `OBJECT_PUSH` |
| Cache | LRU, configurable, default 256 MiB |
| Range requests | `RANGE` TLV with varint offset and length |

### Names

No root servers. A name is a signed record stored in the DHT under
`BLAKE3(owner_pubkey ‖ label)`.

```
Name record (canonical CBOR):
  owner      : 32 B ed25519 public key
  label      : utf8, 1..64 bytes, NFC normalised, no dot
  seq        : u64, must increase
  not_after  : u64, unix seconds
  services   : map service number -> { hint: [path hint], idempotent: bool }
  objects    : map label -> 32 B object ID
  sig        : 64 B Ed25519 over all fields above
```

Resolution:

1. Client sends `NAME_RESOLVE` to the DHT for the record ID.
2. Any node returns the record, or `NOT_FOUND` with the closest 3 node IDs it knows.
3. Client checks `sig`, then `seq` and `not_after`.
4. A record with a higher `seq` replaces a lower one. An old record cannot be replayed
   because keys are per owner and every record is signed with a fresh sequence number.

Text form: `cff://alice/files/report.pdf`. The first label is the name, the rest address
objects inside it. If the record is missing, resolution fails. There is no wildcard and no
"search domain". This removes the whole class of DNS spoofing and cache-poisoning bugs.

---

## Services

A service is a program that listens on a u16 number. Service numbers replace TCP and UDP
ports. They live in one registry file, `registry/services.tsv`, which is a plain text
file in this repository — not a body that hands out numbers.

### Core registry

| Number | Name | Runs on | Does the job of |
|--------|------|---------|-----------------|
| 1 | `echo` | stream | ping / test |
| 2 | `shell` | stream | SSH |
| 3 | `web` | stream + objects | HTTP, HTTPS |
| 4 | `dht` | stream | BGP (internal) |
| 5 | `relay` | stream | carrier routing |
| 6 | `files` | stream + objects | FTP, BitTorrent |
| 7 | `metrics` | datagram | SNMP, NetFlow |
| 20 | `mail` | stream + objects | SMTP |
| 21 | `mail-sync` | stream | IMAP, POP3 |
| 30 | `chat` | stream + datagram | XMPP, messaging apps |
| 31 | `presence` | datagram | status, typing signals |
| 40 | `voice` | `REALTIME` datagram | RTP audio |
| 41 | `video` | `REALTIME` datagram | RTP video, WebRTC |
| 50 | `time` | datagram | NTP (signed reply) |
| 51 | `directory` | stream | WHOIS, search index |
| 52 | `notify` | stream | push messages |
| 1000–2000 | — | — | private network range |

Each service is a separate daemon built on `libcff`. The core stack does not contain the
web, mail or video logic. It only carries them. This is the same split as today's
internet, but the services share one transport and one encryption layer.

### How three of them work

**Web (3).** A page is an object with an ID. `OBJECT_GET` returns it with a Merkle proof.
An HTTP-style header block is the first object in the stream: method, path, header
fields. There is no TLS handshake inside the stream, because the session is already
encrypted. Range requests map to the `RANGE` TLV.

**Mail (20).** Mail is store-and-forward object delivery. The sender pushes a signed
object (headers + body + attachments) to the recipient's `mail` service. If the recipient
is offline, the object waits in the DHT cache of the closest node for up to 7 days. The
recipient pulls with `mail-sync`. The sender signs with the same key as the cffID, so
sender identity is proven by the same check as the session.

**Voice and video (40, 41).** Media uses `DATAGRAM` with the `REALTIME` class. A stream is
opened once, then each media frame is one datagram with a sequence number and a 64-bit
timestamp in the TLV. The stack does no retransmission. Loss is handled by the codec. One
session can carry a call, a screen share and a file transfer at the same time, because
they are separate streams over the same encrypted session.

### What is missing on purpose

- No public DNS root. A name is a key, not a lease from an authority.
- No public CA list. There is nothing to pay and nothing to revoke.
- No broadcast domain. A host is a cffID, so one host cannot flood a whole subnet with
  ARP.
- No IP address registry. Blocks are not allocated, so blocks cannot be exhausted.

---

## Security model

| Threat | Defence |
|--------|---------|
| Eavesdrop | ChaCha20-Poly1305 on every packet after `HELLO` |
| Impersonate a name | cffID must equal the hash of the peer's key |
| Forge a record | Ed25519 signature on every name record, monotonic `seq` |
| Replay a record | `seq` + `not_after`; replay of a packet fails the AEAD nonce check |
| Steal a session | Keys are per session and per direction; rekey every 2^30 packets |
| Poison the routing table | A path hint is a claim. `PATH_CHALLENGE` must answer before use |
| Amplify an attack | `HELLO` needs a 32-byte cookie after 3 unanswered attempts |
| DoS by huge packet | `length` is checked before allocation; max 9216 bytes |
| Downgrade | Version and negotiation are inside the authenticated transcript |
| Side channel | Constant-time compare everywhere, no early exit on tag mismatch |

What cffNET does not hide: who talks to whom, packet sizes and timing. Padding (`0x7F`)
is available but off by default, because it costs bandwidth.

L3 keys never leave RAM in plain text. The long-term Ed25519 keys live in a file with
mode 0600, or in a hardware token through the `sign` callback in `cff_io`.

---

## Quality of service

Three traffic classes, marked in the TLV, not in the IP header:

| Class | Service example | Scheduler |
|-------|-----------------|-----------|
| `REALTIME` | voice, game state | priority + L4S, drop oldest |
| `INTERACTIVE` | shell, small objects | weighted fair queue, weight 4 |
| `BULK` | large objects | weighted fair queue, weight 1 |

A router must forward `REALTIME` before `BULK` when the queue is full. A router that
cannot honour a class must return `ERROR 0x08 QOS_UNAVAILABLE` once per session, not per
packet.

---

## Operations

An internet also needs an operating side: how a new host joins, how the network is
watched, and how a bad host is pushed out. These are the planned answers.

### Joining the network

1. Generate an Ed25519 key pair. The cffID is the hash of the public key.
2. Start `cffnode` with one or more **bootstrap nodes** (a static list of cffIDs shipped
   in `registry/bootstrap.tsv`).
3. The node does a DHT lookup for its own route tag to fill its routing table.
4. The node publishes its own name record, if it has a name.

A bootstrap node is a phone book entry, not an authority. It can be any node. If it is
removed, the network does not break; a new node only loses one entry point.

### Watching the network

`metrics` (service 7) answers with session count, bytes, RTT percentiles, loss, queue
depth and path cost. A community drops a list of nodes it trusts, kept in a signed record.
There is no global monitoring body.

### Removing a bad host

Blocking works at the cffID, not at the IP address. A host cannot get a new address to
escape a block, because its address is its key. A block list is a signed record that a
router can subscribe to. Relays may refuse to carry a blocked cffID. The block is local;
no one can enforce a global ban, and the design does not pretend otherwise.

### Upgrades

The version byte is the first field in every packet. A network can run two versions at
the same time on the same link. Each node advertises the versions it speaks in its DHT
record. A service can move to a new version without a flag day.

---

## cffGW — gateway to TCP/IP

The gateway makes cffNET useful on day one.

```
  cffNET host  <-- cffNET -->  cffGW  <-- TCP/IP -->  old host
```

Mapping:

| cffNET | TCP/IP |
|--------|--------|
| stream | one TCP connection |
| `DATAGRAM` | one UDP datagram |
| name record `A`/`AAAA`-style hint | DNS `A`, `AAAA` record |
| `OBJECT_GET` | HTTP/1.1 GET, HTTP/2 with ALPN `cff` |

`cffGW` keeps a translation table and a DNS forwarder. Limits are explicit: no multipath,
no migration, and the TLS hop ends at the gateway unless the `SNI_PROXY` TLV is present.
The gateway is a bridge, not part of the core. It is a separate binary (`cffgw`) and it
must be able to run with no privileges except `CAP_NET_RAW`.

---

## API

C11 header `include/cff/cff.h`. Non-blocking by default, with an optional event loop.

```c
/* node lifecycle */
cff_node   *cff_node_new(const cff_node_cfg *cfg);
int         cff_node_start(cff_node *n);          /* binds the link, starts L2/L3 */
void        cff_node_stop(cff_node *n);
void        cff_node_free(cff_node *n);

/* outbound */
int         cff_dial(cff_node *n, const cff_id *dst, uint16_t service, cff_stream **out);
int         cff_stream_write(cff_stream *s, const void *buf, size_t len, uint64_t off);
int         cff_stream_read(cff_stream *s, void *buf, size_t cap, size_t *got);
int         cff_stream_close(cff_stream *s);
int         cff_send_dgram(cff_node *n, const cff_id *dst, uint16_t service,
                           const void *buf, size_t len);

/* inbound */
typedef void (*cff_on_stream)(cff_node *, cff_stream *, void *user);
int         cff_listen(cff_node *n, uint16_t service, cff_on_stream cb, void *user);

/* content and names */
int         cff_object_get(cff_node *n, const cff_objid *id, cff_stream **out);
int         cff_name_resolve(cff_node *n, const char *text, cff_record **out);
int         cff_name_publish(cff_node *n, const cff_record *rec);

/* errors */
const char *cff_strerror(int code);
```

Error codes are negative and stable: `CFF_ERR_TIMEOUT`, `CFF_ERR_ID_MISMATCH`,
`CFF_ERR_NO_ROUTE`, `CFF_ERR_BAD_SIG`, `CFF_ERR_CLOSED`, `CFF_ERR_NO_BUFFER`.

CLI tools (planned): `cffping`, `cffget`, `cffname`, `cffnode`. All accept a cffID or a
`cff://` name.

---

## Repository layout

```
include/cff/           public headers: cff.h, cff_id.h, cff_record.h
src/core/              packet parse and build, varint, TLV, buffers, ring queue
src/crypto/            BLAKE3, X25519, Ed25519, ChaCha20-Poly1305, Noise XX/IK
src/link/              udp.c, raw.c, tun.c, discovery.c, pmtu.c
src/route/             table.c, path.c, dht.c, relay.c
src/session/           handshake.c, stream.c, ack.c, cc_bbr.c, cc_cubic.c, pace.c
src/content/           object.c, merkle.c, store.c, name.c, record.c
src/gw/                tcp_bridge.c, dns_bridge.c, http_bridge.c
services/              web.c, mail.c, chat.c, voice.c, video.c, files.c, ...
tools/                 cffping.c, cffget.c, cffname.c, cffnode.c
registry/              services.tsv, errors.tsv, bootstrap.tsv
tests/                 unit/, fuzz/, sim/, interop/
docs/                  spec detail, wire examples, threat model
```

Rules:

- The core (`src/core`, `src/crypto`) has no external dependency and no `malloc` in the
  packet path. The caller passes the buffer.
- Each layer has one header in `include/cff/`. No header may include another layer's
  private header.
- Every parser is fuzz-tested. Every frame builder has a round-trip test.

---

## Build

Planned, see [Status](#cffnet--the-internet-reinvented). The tree has no source yet, so
these commands will fail today.

```sh
make            # builds libcff.a and the tools, needs cc, ar, make
make test       # unit + round-trip tests
make fuzz       # libFuzzer targets, needs clang
make install    # PREFIX=/usr/local by default
```

Dependencies: C11 compiler, `make`. Optional: `clang` for fuzzing, Linux headers for the
`raw` and `tun` backends. No TLS library, no libsodium, no OpenSSL — the crypto lives in
`src/crypto` on purpose, so the stack is auditable in one place.

Flags: `-std=c11 -O2 -Wall -Wextra -Werror -fno-strict-aliasing`. Sanitizers with
`SANITIZE=address,undefined`.

---

## Testing

| Suite | What it proves |
|-------|----------------|
| `tests/unit` | varint, TLV, header round trip, Merkle proofs, record validation |
| `tests/fuzz` | no crash, no OOB read, bounded memory on random packets |
| `tests/sim` | 10 000 nodes in a simulated network: convergence, loss, reorder, MTU |
| `tests/interop` | cffGW against a real TCP client and a real DNS client |

A `tests/sim` run must show: DHT lookup success > 99 % at 20 % node churn, and session
survival after a path change in 100 % of runs.

---

## Compatibility and versioning

- One version byte. It must be read before anything else, so it can never be negotiated
  away.
- Unknown flags: drop the packet. Unknown TLVs: skip them. Unknown packet types: send
  `ERROR 0x01 UNSUPPORTED`, rate-limited to 1 per second per peer.
- A new field that old nodes must ignore goes in a TLV, never in the fixed header.
- `docs/wire.md` holds test vectors in hex. A change to a test vector is a spec change.
- The number in `cffNET/MAJOR.MINOR` follows the spec, not the code.

---

## Roadmap

| Stage | Content | Exit test |
|-------|---------|-----------|
| S0 spec | this document, wire examples, test vectors | two people implement a packet parser from it, no questions |
| S1 core | `core`, `crypto`, `udp` link, `HELLO`/`HELLO_ACK` | handshake with ID check passes over loopback |
| S2 session | streams, ACK, BBR, flow control | a file transfers at line rate over a lossy link |
| S3 route | table, DHT, relay, multipath | 1 000 simulated nodes converge in 8 iterations |
| S4 content | objects, Merkle, names | `cffget` fetches a signed 1 GiB object |
| S5 services | `web`, `mail`, `chat`, `files`, `time` daemons | a page loads, two people exchange mail, a chat opens |
| S6 media | `voice`, `video` on `REALTIME` datagrams | a 10-minute call with 1 % loss stays usable |
| S7 link backends | `raw`, `tun`, PMTU, discovery | two hosts on one switch talk with no UDP |
| S8 gateway | cffGW tcp/dns/http bridge | a browser loads a page on a cffNET host |
| S9 hardening | fuzz clean 72 h, audit, QoS, padding | external audit report, no high findings |

Current position: **S0**.

---

## Contributing

- Read `docs/wire.md` before you touch a header. A wire change needs a spec review first.
- One commit, one idea. Say why in the message.
- Every new parser needs a fuzz target. Every new frame builder needs a round-trip test.
- Do not add a dependency to `src/core` or `src/crypto` without a discussion in an issue.
- Style: C11, 4 spaces, `snake_case`, 100 columns, braces on the same line.

---

## Why this is not "just another protocol"

IP separates identity from the host, then needs DNS to name it, TLS to trust it and NAT
to break it. cffNET puts all of that in one number: a hash of a key. That one choice
removes the CA system, the root zone, NAT, and most of the attack surface that has cost
the internet forty years of patches. The cost is a new stack. This repository is that
stack.

BSD 2-Clause. See `LICENSE`.
