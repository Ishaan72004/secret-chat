//! Secret Chat relay server.
//!
//! The server never sees plaintext. Browsers derive an AES-GCM key and a room id
//! from a shared passphrase and only send ciphertext. This process just forwards
//! opaque blobs between sockets that joined the same room id.
//!
//! Chat memory: encrypted messages are also appended to `data/<room-id>.log`, so
//! history survives restarts. The files contain ciphertext only.
//!   SC_PERSIST=0  -> keep nothing on disk
//!   DATA_DIR=...  -> where the .log files live (default ./data)

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::{header, StatusCode},
    response::{Html, IntoResponse},
    routing::get,
    Router,
};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::{HashMap, VecDeque},
    fs,
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
};
use tokio::sync::broadcast;

const MAX_FRAME: usize = 400 * 1024; // bytes per message (room for a compressed image)
const HISTORY: usize = 500; // encrypted messages remembered per room
const HISTORY_BYTES: usize = 16 * 1024 * 1024; // ...but never more than 16 MB per room
const MAX_ROOMS: usize = 200;

struct Room {
    tx: broadcast::Sender<String>,
    history: VecDeque<String>, // base64 ciphertext bodies, oldest first
    bytes: usize,              // total size of `history`
    lines: usize,              // lines currently in the room's log file
    file_bytes: usize,         // size of the room's log file
    users: usize,
}
type Rooms = Arc<Mutex<HashMap<String, Room>>>;

fn persist_enabled() -> bool {
    static P: OnceLock<bool> = OnceLock::new();
    *P.get_or_init(|| std::env::var("SC_PERSIST").map(|v| v != "0").unwrap_or(true))
}

fn data_dir() -> &'static PathBuf {
    static D: OnceLock<PathBuf> = OnceLock::new();
    D.get_or_init(|| PathBuf::from(std::env::var("DATA_DIR").unwrap_or_else(|_| "data".into())))
}

fn room_path(id: &str) -> PathBuf {
    data_dir().join(format!("{id}.log")) // id is validated as 64 hex chars
}

fn valid_body(b: &str) -> bool {
    !b.is_empty()
        && b.len() <= MAX_FRAME
        && b.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=')
}

fn load_history(id: &str) -> (VecDeque<String>, usize, usize) {
    let mut h = VecDeque::new();
    let (mut lines, mut file_bytes, mut bytes) = (0, 0, 0);
    if persist_enabled() {
        if let Ok(text) = fs::read_to_string(room_path(id)) {
            for line in text.lines() {
                lines += 1;
                file_bytes += line.len() + 1;
                if valid_body(line) {
                    bytes += line.len();
                    h.push_back(line.to_string());
                    while h.len() > HISTORY || bytes > HISTORY_BYTES {
                        match h.pop_front() {
                            Some(old) => bytes -= old.len(),
                            None => break,
                        }
                    }
                }
            }
        }
    }
    (h, lines, file_bytes)
}

fn persist_append(id: &str, body: &str) {
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(room_path(id)) {
        let _ = writeln!(f, "{body}");
    }
}

fn persist_rewrite(id: &str, history: &VecDeque<String>) {
    let path = room_path(id);
    let tmp = path.with_extension("tmp");
    let mut text = String::new();
    for b in history {
        text.push_str(b);
        text.push('\n');
    }
    if fs::write(&tmp, text).is_ok() {
        let _ = fs::rename(&tmp, &path);
    }
}

fn msg_json(body: &str) -> String {
    format!(r#"{{"t":"msg","d":"{body}"}}"#)
}

fn count_json(n: usize) -> String {
    format!(r#"{{"t":"count","n":{n}}}"#)
}

async fn index() -> impl IntoResponse {
    (
        [
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
                 connect-src 'self' ws: wss:; img-src data:; base-uri 'none'; form-action 'none'",
            ),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Html(include_str!("index.html")),
    )
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    Query(q): Query<HashMap<String, String>>,
    State(rooms): State<Rooms>,
) -> impl IntoResponse {
    let room = match q.get("room") {
        Some(r) if r.len() == 64 && r.bytes().all(|b| b.is_ascii_hexdigit()) => {
            r.to_ascii_lowercase()
        }
        _ => return (StatusCode::BAD_REQUEST, "bad room").into_response(),
    };
    ws.max_message_size(MAX_FRAME)
        .on_upgrade(move |socket| client(socket, room, rooms))
        .into_response()
}

/// Frame from a client: 1 char kind + base64 body.
///   'm' = message (remembered), 'e' = ephemeral (join/leave), 'c' = clear saved history
fn publish(rooms: &Rooms, id: &str, frame: &str) {
    if frame.len() < 2 || frame.len() > MAX_FRAME || !frame.is_ascii() {
        return;
    }
    let kind = frame.as_bytes()[0];
    let body = &frame[1..];
    if !valid_body(body) {
        return;
    }
    let mut map = rooms.lock().unwrap();
    if let Some(room) = map.get_mut(id) {
        match kind {
            b'm' => {
                room.bytes += body.len();
                room.history.push_back(body.to_string());
                while room.history.len() > HISTORY || room.bytes > HISTORY_BYTES {
                    match room.history.pop_front() {
                        Some(old) => room.bytes -= old.len(),
                        None => break,
                    }
                }
                if persist_enabled() {
                    persist_append(id, body);
                    room.lines += 1;
                    room.file_bytes += body.len() + 1;
                    if room.lines > HISTORY * 2 || room.file_bytes > HISTORY_BYTES * 2 {
                        persist_rewrite(id, &room.history); // compact the log
                        room.lines = room.history.len();
                        room.file_bytes = room.bytes + room.history.len();
                    }
                }
                let _ = room.tx.send(msg_json(body));
            }
            b'e' => {
                let _ = room.tx.send(msg_json(body));
            }
            b'c' => {
                room.history.clear();
                room.bytes = 0;
                room.lines = 0;
                room.file_bytes = 0;
                let _ = fs::remove_file(room_path(id));
                let _ = room.tx.send(r#"{"t":"clear"}"#.to_string());
            }
            _ => {}
        }
    }
}

fn leave(rooms: &Rooms, id: &str) {
    let mut map = rooms.lock().unwrap();
    let empty = match map.get_mut(id) {
        Some(room) => {
            room.users -= 1;
            if room.users == 0 {
                true
            } else {
                let _ = room.tx.send(count_json(room.users));
                false
            }
        }
        None => false,
    };
    if empty {
        map.remove(id); // dropped from RAM; the encrypted log stays on disk
    }
}

async fn client(socket: WebSocket, room_id: String, rooms: Rooms) {
    let joined = {
        let mut map = rooms.lock().unwrap();
        if !map.contains_key(&room_id) && map.len() >= MAX_ROOMS {
            None
        } else {
            let room = map.entry(room_id.clone()).or_insert_with(|| {
                let (history, lines, file_bytes) = load_history(&room_id);
                let bytes: usize = history.iter().map(|b| b.len()).sum();
                Room {
                    tx: broadcast::channel(256).0,
                    history,
                    bytes,
                    lines,
                    file_bytes,
                    users: 0,
                }
            });
            room.users += 1;
            let rx = room.tx.subscribe();
            let _ = room.tx.send(count_json(room.users));
            Some((rx, room.history.iter().cloned().collect::<Vec<String>>()))
        }
    };
    let Some((mut rx, history)) = joined else {
        return;
    };

    let (mut sink, mut stream) = socket.split();

    let n = history.len();
    for body in history {
        if sink.send(Message::Text(msg_json(&body))).await.is_err() {
            leave(&rooms, &room_id);
            return;
        }
    }
    if sink
        .send(Message::Text(format!(r#"{{"t":"ready","n":{n}}}"#)))
        .await
        .is_err()
    {
        leave(&rooms, &room_id);
        return;
    }

    let mut send_task = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(m) => {
                    if sink.send(Message::Text(m)).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    });

    let rooms2 = rooms.clone();
    let id2 = room_id.clone();
    let mut recv_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = stream.next().await {
            match msg {
                Message::Text(t) => publish(&rooms2, &id2, &t),
                Message::Close(_) => break,
                _ => {}
            }
        }
    });

    tokio::select! {
        _ = &mut send_task => recv_task.abort(),
        _ = &mut recv_task => send_task.abort(),
    }
    leave(&rooms, &room_id);
}

#[tokio::main]
async fn main() {
    if persist_enabled() {
        fs::create_dir_all(data_dir()).expect("cannot create data directory");
    }
    let rooms: Rooms = Default::default();
    let app = Router::new()
        .route("/", get(index))
        .route("/ws", get(ws_handler))
        .with_state(rooms);

    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".into());
    let addr = format!("0.0.0.0:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    println!("Secret Chat running on http://localhost:{port}");
    if persist_enabled() {
        println!("Chat memory: encrypted history saved in ./{}", data_dir().display());
    } else {
        println!("Chat memory is off (SC_PERSIST=0).");
    }
    axum::serve(listener, app).await.unwrap();
}
