# Secret Chat

A private, end-to-end encrypted chat you host yourself. Friends join a room with a shared passphrase from any phone or laptop browser. Messages and photos are encrypted **in the browser**, so the server only relays scrambled data it cannot read.

Built with **Rust** (`tokio` + `axum`), **WebSockets**, and the browser's **Web Crypto API**.

> Add a screenshot or demo GIF here: `docs/demo.gif`

## Features

- End-to-end encryption (AES-256-GCM). The key never leaves your device.
- No accounts, no phone numbers. Same passphrase = same private room.
- Invite link with the passphrase built in (kept in the URL fragment, which browsers never send to the server)
- Replies, typing indicator, emoji picker, photo sharing (encrypted like text)
- Encrypted chat history that survives restarts, with a "Clear" button
- Works on phones, with a Discord-style dark theme
- Auto-reconnect and message de-duplication
- One small Rust binary with the web page built in

## Architecture

```mermaid
flowchart LR
    A["Phone A browser<br/>holds the key"] <-->|WSS| T["Cloudflare tunnel<br/>HTTPS"]
    B["Phone B browser<br/>holds the key"] <-->|WSS| T
    T <-->|WS| S

    subgraph S["Rust server (axum + tokio)"]
        direction TB
        R1["GET /<br/>serves the web page"]
        R2["GET /ws<br/>relays ciphertext"]
        R3["Rooms in RAM<br/>broadcast channel + recent history"]
        R4[("data/room.log<br/>encrypted history")]
        R2 --> R3
        R3 --> R4
    end
```

Browsers hold the key and see plaintext. The tunnel and the server only ever see scrambled data.

```
 Phone A ──┐                                   ┌─ GET /     (serves index.html)
           ├── HTTPS/WSS ── Cloudflare ── Rust ┤─ GET /ws   (relay by room id)
 Phone B ──┘     tunnel                server   └─ rooms in RAM ── data/<room>.log
```

### How a message travels

```mermaid
sequenceDiagram
    participant A as Browser A
    participant S as Rust server
    participant B as Browser B
    Note over A,B: Both derive the same key + room id from the passphrase
    A->>A: encrypt message (AES-GCM, random IV)
    A->>S: "m" + base64 ciphertext
    S->>S: store ciphertext in history (RAM + log file)
    S-->>A: broadcast to room
    S-->>B: broadcast to room
    B->>B: decrypt with the key and show
```

### Key derivation

The passphrase goes through PBKDF2 (SHA-256, 250,000 rounds) and produces 512 bits:

| Part | Used for | Sent to the server? |
| --- | --- | --- |
| First 32 bytes | AES-256-GCM encryption key | Never |
| Last 32 bytes | Room id | Yes (cannot be reversed into the key) |

### Wire format

The client sends one text frame: a kind character followed by base64 ciphertext.

| Kind | Meaning | Stored? |
| --- | --- | --- |
| `m` | Message (text, reply, photo) | Yes |
| `e` | Ephemeral event (join, leave, typing) | No |
| `c` | Clear the room's saved history | Deletes it |

The server validates the kind and that the body is plain base64, then forwards it. All meaning (reply, photo, typing, names) is inside the encrypted payload, so the server cannot tell what a message is.

## Tech stack

| Layer | Technology |
| --- | --- |
| Server | Rust, `tokio` (async runtime), `axum` (HTTP + WebSocket) |
| Front end | HTML, CSS, vanilla JavaScript (one file) |
| Encryption | Web Crypto API: PBKDF2, AES-256-GCM |
| Transport | WebSockets over HTTPS (via a tunnel) |
| Storage | Append-only log file per room (ciphertext only) |

## Project structure

```
secret-chat/
├── Cargo.toml
├── README.md
└── src/
    ├── main.rs       # server: routes, rooms, relay, saving history
    └── index.html    # front end: UI, encryption, WebSocket client
```

The `data/` folder is created at run time and holds encrypted history. It is ignored by git.

## Run it

Requirements: [Rust](https://rustup.rs). On Windows you also need the Visual Studio C++ Build Tools.

```bash
cargo run --release
```

Open <http://localhost:8080>, enter a name and a passphrase (10+ characters), and join. Open a second tab with the same passphrase to chat with yourself.

### Chat with friends over the internet

Encryption in the browser needs HTTPS (or `localhost`), so use a tunnel. This is free and needs no router setup:

```bash
cloudflared tunnel --url http://localhost:8080
```

It prints an `https://...trycloudflare.com` link. Open it on any phone and use the same passphrase, or tap **Invite** in the chat to copy a link with the passphrase included. Your computer and both terminals must stay on while people chat.

## Configuration

| Setting | Default | Meaning |
| --- | --- | --- |
| `PORT` | `8080` | Port the server listens on |
| `SC_PERSIST` | on | Set `SC_PERSIST=0` to keep nothing on disk |
| `DATA_DIR` | `data` | Folder for encrypted history logs |

Built-in limits: 400 KB per message, 500 messages or 16 MB of history per room, 200 rooms at once.

## Security notes and limitations

This is a learning project. It has **not been security-audited**, so do not use it for anything truly sensitive.

- **Weak passphrases can be guessed offline** by anyone who learns a room id. Use long, random passphrases (the "Random" button makes one). A fixed salt makes this slightly easier.
- **The server delivers the JavaScript.** A malicious server could ship code that steals the passphrase. Installed, audited apps avoid this.
- **No forward secrecy.** If the passphrase leaks, saved and past messages can be read.
- **Anyone with the passphrase can read the history and impersonate any name.**
- **Metadata is visible** to the server and tunnel: IP addresses, timing, message sizes.
- Photos are shrunk to JPEG, so animated GIFs become still images.

Safety measures included: messages are inserted with `textContent` (no raw HTML), links are limited to `http(s)`, image data is checked to be pure base64, room ids are validated as 64 hex characters (they become file names), and the page is served with a Content Security Policy.

## Roadmap ideas

- Per-user keys with a proper key exchange (Signal-style Double Ratchet)
- A random salt per room
- Rate limiting and room clean-up after inactivity
- Database storage (SQLite or Postgres) and multi-server support with Redis pub/sub
- Automated tests for `publish()` and the encryption round trip
- Docker image for easy deployment

## What I learned

Async Rust with `tokio` and `axum`, sharing state safely with `Arc<Mutex<...>>`, WebSocket lifecycles (split sink and stream, broadcast channels, cleanup), browser cryptography (PBKDF2, AES-GCM), defending against XSS, and designing a protocol where the server stays deliberately "dumb".

## License

MIT, or choose your own.
