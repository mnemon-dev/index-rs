use std::borrow::Cow;
use std::fs;
use std::path::Path;
use std::time::Duration;

use chrono::DateTime;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use serde_json::Value;

use crate::branches::{branches, Assignment, BranchNode};
use crate::envelopes::user_request;
use crate::formats::{go_ext, safe_base};
use crate::native_paths::claw_id;
use crate::read_engine::{
    bounded_read, decode_bytes, trim_go_space_bytes, Scan, MAX_SNAPSHOT_BYTES,
};
use crate::session::{
    emit, event_time, field, format_utc_rfc3339_nano, list, list_opt, role_of, stamp, stamp_str,
    str_at, val_at, visible, ReplyPhase,
};
use crate::sqlite_open::open_sqlite_read_only;

#[derive(Clone, Default)]
struct DbCell(Vec<u8>);

impl DbCell {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn as_str(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.0)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub(crate) fn format_go_float64_g(fl: f64) -> String {
    if fl.is_nan() {
        return "NaN".to_string();
    }
    if fl.is_infinite() {
        return if fl.is_sign_negative() {
            "-Inf".to_string()
        } else {
            "+Inf".to_string()
        };
    }
    if fl == 0.0 {
        return if fl.is_sign_negative() {
            "-0".to_string()
        } else {
            "0".to_string()
        };
    }
    let sci = format!("{:e}", fl);
    if let Some((mant, exp_str)) = sci.split_once('e') {
        if let Ok(exp) = exp_str.parse::<i32>() {
            if exp < -4 || exp >= 6 {
                let sign = if exp < 0 { '-' } else { '+' };
                let abs_exp = exp.unsigned_abs();
                return format!("{mant}e{sign}{abs_exp:02}");
            }
        }
    }
    format!("{fl}")
}

fn value_ref_to_bytes(vr: ValueRef<'_>) -> Vec<u8> {
    match vr {
        ValueRef::Null => Vec::new(),
        ValueRef::Integer(n) => n.to_string().into_bytes(),
        ValueRef::Real(fl) => format_go_float64_g(fl).into_bytes(),
        ValueRef::Text(b) | ValueRef::Blob(b) => b.to_vec(),
    }
}

struct ReaderDB<'a, 'conn> {
    s: &'a mut Scan,
    tx: &'a Transaction<'conn>,
}

fn compressed_json(data: &[u8]) -> anyhow::Result<Value> {
    let mut dec = zstd::stream::read::Decoder::new(data)?;
    dec.window_log_max(28)?;
    let raw = bounded_read(dec, MAX_SNAPSHOT_BYTES)?;
    decode_bytes(&raw)
}

impl Scan {
    pub(crate) fn database(&mut self) -> anyhow::Result<()> {
        let snap = open_sqlite_read_only(&self.path)?;
        let res = (|| -> anyhow::Result<()> {
            let raw_query = if snap.immutable {
                "mode=ro&immutable=1"
            } else {
                "mode=ro"
            };
            let uri = fileidentity::uri(&snap.path.to_string_lossy(), raw_query);
            let mut conn = Connection::open_with_flags(
                &uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            let _ = conn.busy_timeout(Duration::from_millis(3000));
            let _ = conn.execute_batch("PRAGMA query_only = 1; PRAGMA trusted_schema = 0;");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
            {
                let mut d = ReaderDB { s: self, tx: &tx };
                d.read()?;
            }
            drop(tx);
            drop(conn);
            snap.check()?;
            Ok(())
        })();
        snap.close();
        res
    }
}

impl<'a, 'conn> ReaderDB<'a, 'conn> {
    fn has(&self, table: &str) -> bool {
        self.tx
            .query_row(
                "SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1",
                [table],
                |r| r.get::<_, i32>(0),
            )
            .is_ok()
    }

    fn column(&self, table: &str, name: &str) -> bool {
        self.tx
            .query_row(
                "SELECT 1 FROM pragma_table_info(?1) WHERE name=?2",
                [table, name],
                |r| r.get::<_, i32>(0),
            )
            .is_ok()
    }

    fn rows<F>(&mut self, query: &str, mut f: F) -> anyhow::Result<()>
    where
        F: FnMut(&mut Scan, &[DbCell]) -> anyhow::Result<()>,
    {
        let mut stmt = self.tx.prepare(query)?;
        let col_count = stmt.column_count();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let mut cells = Vec::with_capacity(col_count);
            for i in 0..col_count {
                let bytes = value_ref_to_bytes(row.get_ref(i)?);
                if bytes.len() > MAX_SNAPSHOT_BYTES {
                    anyhow::bail!("oversize database field");
                }
                cells.push(DbCell(bytes));
            }
            f(self.s, &cells)?;
        }
        Ok(())
    }

    fn read(&mut self) -> anyhow::Result<()> {
        let format_id = self.s.format.id.clone();
        match format_id.as_str() {
            "opencode" | "kilo" | "mimocode" | "icodemate" | "zcode" => self.open_code(),
            "goose" | "crush" | "augure-desktop" | "hermes" | "shelley" | "omnigent" => {
                self.messages()
            }
            "antigravity" | "antigravity-cli" => {
                let base = Path::new(&self.s.path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                if base == "conversation_summaries.db" {
                    if !self.column("conversation_summaries", "parent_conversation_id") {
                        return Ok(());
                    }
                    return self.rows(
                        "SELECT conversation_id,parent_conversation_id FROM conversation_summaries WHERE parent_conversation_id IS NOT NULL",
                        |s, v| {
                            s.spawn_parents.insert(
                                v[0].as_str().into_owned(),
                                v[1].as_str().into_owned(),
                            );
                            Ok(())
                        },
                    );
                }
                self.antigravity()
            }
            "cursor-ide" => self.cursor(),
            "devin" => self.devin(),
            "openclaw" | "qclaw" => {
                let blob = if self.column("transcript_events", "event_zstd") {
                    "event_zstd"
                } else {
                    "NULL"
                };
                let q = format!(
                    "SELECT session_id,event_json,{blob} FROM transcript_events ORDER BY session_id,seq"
                );
                self.rows(&q, |s, v| {
                    let x = if !v[1].is_empty() {
                        decode_bytes(v[1].as_bytes())?
                    } else {
                        compressed_json(v[2].as_bytes())?
                    };
                    if str_at(&x, &["type"]) == "message" {
                        let m = field(&x, "message").unwrap_or(&Value::Null);
                        let cid = claw_id(&s.path, &v[0].as_str());
                        let idx = s.stream_idx(&cid);
                        emit(
                            s.tr_mut(idx),
                            &x,
                            m,
                            &str_at(m, &["role"]),
                            &str_at(&x, &["id"]),
                            field(m, "content"),
                        );
                    }
                    Ok(())
                })
            }
            "windsurf" | "trae" | "traework" => {
                let key = if format_id == "trae" || format_id == "traework" {
                    "memento/icube-ai-agent-storage"
                } else {
                    "workbench.panel.aichat.view.aichat.chatdata"
                };
                let data_opt: Option<Vec<u8>> = match self.tx.query_row(
                    "SELECT value FROM ItemTable WHERE key=?1",
                    [key],
                    |row| Ok(value_ref_to_bytes(row.get_ref(0)?)),
                ) {
                    Ok(b) => Some(b),
                    Err(rusqlite::Error::QueryReturnedNoRows) => None,
                    Err(e) => return Err(e.into()),
                };
                let Some(data) = data_opt else {
                    return Ok(());
                };
                let v = decode_bytes(&data)?;
                if format_id == "windsurf" {
                    return self.s.ide(&v);
                }
                for conv in list_opt(field(&v, "list")) {
                    let idx = self.s.stream_idx(&str_at(conv, &["sessionId"]));
                    let t = self.s.tr_mut(idx);
                    for entry in list_opt(field(conv, "messages")) {
                        let mut body = field(entry, "content");
                        if visible(body).is_empty() {
                            body = field(entry, "agentTaskContent.content");
                        }
                        emit(
                            t,
                            entry,
                            entry,
                            &str_at(entry, &["role"]),
                            &str_at(entry, &["id", "turnIndex"]),
                            body,
                        );
                    }
                }
                Ok(())
            }
            "piebald" => self.piebald(),
            "freebuff-desktop" => self.freebuff_desktop(),
            "alma" => self.alma(),
            "forge" | "kiro" | "zed" => self.container(),
            "warp" => self.rows(
                "SELECT conversation_id,exchange_id,input,start_ts,output_status FROM ai_queries ORDER BY conversation_id,start_ts,id",
                |s, v| {
                    let x = decode_bytes(v[2].as_bytes())?;
                    let idx = s.stream_idx(&v[0].as_str());
                    let t = s.tr_mut(idx);
                    let ex_id = v[1].as_str();
                    let ts = stamp_str(&v[3].as_str());
                    for entry in list_opt(Some(&x)) {
                        let body = str_at(entry, &["Query.text"]);
                        if !body.is_empty() {
                            t.say(&ex_id, "user", &body, &ts);
                        }
                    }
                    if v[4].as_str().trim_matches('"') == "Completed" {
                        t.commit();
                    }
                    Ok(())
                },
            ),
            _ => anyhow::bail!("unsupported SQLite schema for {}", format_id),
        }
    }

    fn messages(&mut self) -> anyhow::Result<()> {
        let id = self.s.format.id.clone();
        let mut lineage = "";
        if id == "goose" && self.column("sessions", "parent_session_id") {
            lineage = "SELECT id,parent_session_id FROM sessions WHERE parent_session_id IS NOT NULL";
        }
        if id == "omnigent" && self.column("conversations", "parent_conversation_id") {
            lineage = "SELECT workspace_id||':'||id,workspace_id||':'||parent_conversation_id FROM conversations WHERE parent_conversation_id IS NOT NULL";
        }
        if !lineage.is_empty() {
            self.rows(lineage, |s, v| {
                let idx = s.stream_idx(&v[0].as_str());
                s.tr_mut(idx).link(&v[1].as_str(), "subagent");
                Ok(())
            })?;
        }
        if id == "hermes" || id == "augure-desktop" {
            let finish = if self.column("messages", "finish_reason") {
                "finish_reason"
            } else {
                "NULL"
            };
            let calls = if self.column("messages", "tool_calls") {
                "tool_calls"
            } else {
                "NULL"
            };
            let q = format!(
                "SELECT session_id,id,role,timestamp,content,{finish},{calls} FROM messages ORDER BY session_id,timestamp,id"
            );
            return self.rows(&q, |s, v| {
                let role_raw = v[2].as_str();
                let role = role_of(&role_raw);
                if role.is_empty() {
                    return Ok(());
                }
                let mut body = v[4].as_str().into_owned();
                if trim_go_space_bytes(v[4].as_bytes()).starts_with(b"[") {
                    if let Ok(parsed) = decode_bytes(v[4].as_bytes()) {
                        let parts = list_opt(Some(&parsed));
                        if !parts.is_empty() && !str_at(&parts[0], &["type"]).is_empty() {
                            body = visible(Some(&parsed));
                        }
                    }
                }
                let f_str = v[5].as_str();
                let c_str = v[6].as_str();
                let is_final = (f_str.is_empty() || f_str == "stop" || f_str == "end_turn")
                    && (c_str.is_empty() || c_str == "null" || c_str == "[]");
                let idx = s.stream_idx(&v[0].as_str());
                s.tr_mut(idx).public(
                    &v[1].as_str(),
                    role,
                    &body,
                    &stamp_str(&v[3].as_str()),
                    is_final,
                );
                Ok(())
            });
        }

        let q = match id.as_str() {
            "goose" => "SELECT session_id,id,role,created_timestamp,content_json FROM messages WHERE CASE WHEN json_valid(metadata_json) THEN coalesce(json_extract(metadata_json,'$.userVisible'),1) ELSE (metadata_json IS NULL OR metadata_json='') END ORDER BY session_id,created_timestamp,id",
            "crush" => "SELECT session_id,id,role,created_at,parts FROM messages WHERE coalesce(is_summary_message,0)=0 ORDER BY session_id,created_at,id",
            "shelley" => "SELECT conversation_id,message_id,type,created_at,llm_data FROM messages WHERE coalesce(excluded_from_context,0)=0 ORDER BY conversation_id,sequence_id",
            "omnigent" => "SELECT workspace_id||':'||conversation_id,id,'',NULL,data FROM conversation_items WHERE type=1 AND status=1 ORDER BY workspace_id,conversation_id,position",
            _ => "",
        };
        self.rows(q, |s, v| {
            let role_raw = v[2].as_str();
            let mut role = role_of(&role_raw);
            if role.is_empty() && id != "omnigent" {
                return Ok(());
            }
            let x = decode_bytes(v[4].as_bytes())?;
            let body = match id.as_str() {
                "crush" => {
                    let mut a = Vec::new();
                    for p in list_opt(Some(&x)) {
                        if str_at(p, &["type"]) == "text" {
                            a.push(str_at(p, &["data.text"]));
                        }
                    }
                    a.join("\n")
                }
                "shelley" => {
                    let mut a = Vec::new();
                    for p in list_opt(field(&x, "Content")) {
                        if str_at(p, &["Type"]) == "2" {
                            a.push(str_at(p, &["Text"]));
                        }
                    }
                    a.join("\n")
                }
                "omnigent" => {
                    role = role_of(&str_at(&x, &["role"]));
                    visible(field(&x, "content"))
                }
                _ => visible(Some(&x)),
            };
            let idx = s.stream_idx(&v[0].as_str());
            s.tr_mut(idx).public(
                &v[1].as_str(),
                role,
                &body,
                &stamp_str(&v[3].as_str()),
                true,
            );
            Ok(())
        })
    }

    fn open_code(&mut self) -> anyhow::Result<()> {
        if self.column("session", "id") {
            self.rows("SELECT id FROM session", |s, v| {
                let idx = s.stream_idx(&v[0].as_str());
                s.tr_mut(idx).identified = true;
                Ok(())
            })?;
        }
        if self.has("session_message") {
            return self.rows(
                "SELECT session_id,id,type,time_created,data FROM session_message ORDER BY session_id,seq",
                |s, v| {
                    let x = decode_bytes(v[4].as_bytes())?;
                    let typ = v[2].as_str();
                    if typ == "assistant"
                        && field(&x, "time.completed").is_none_or(|c| c.is_null())
                    {
                        return Ok(());
                    }
                    let idx = s.stream_idx(&v[0].as_str());
                    s.tr_mut(idx).public(
                        &v[1].as_str(),
                        role_of(&typ),
                        &visible(val_at(&x, &["content", "text"])),
                        &stamp_str(&v[3].as_str()),
                        str_at(&x, &["finish"]) != "tool-calls",
                    );
                    Ok(())
                },
            );
        }
        self.rows(
            "SELECT m.session_id,m.id,json_extract(m.data,'$.role'),m.time_created,group_concat(json_extract(p.data,'$.text'),char(10) ORDER BY p.time_created,p.id) \
             FROM message m JOIN part p ON p.message_id=m.id AND p.session_id=m.session_id \
             WHERE json_extract(p.data,'$.type')='text' AND coalesce(json_extract(p.data,'$.synthetic'),0)=0 AND coalesce(json_extract(p.data,'$.ignored'),0)=0 \
             GROUP BY m.session_id,m.id ORDER BY m.session_id,m.time_created,m.id",
            |s, v| {
                let idx = s.stream_idx(&v[0].as_str());
                s.tr_mut(idx).public(
                    &v[1].as_str(),
                    role_of(&v[2].as_str()),
                    &v[4].as_str(),
                    &stamp_str(&v[3].as_str()),
                    true,
                );
                Ok(())
            },
        )
    }

    fn container(&mut self) -> anyhow::Result<()> {
        let id = self.s.format.id.clone();
        let q = match id.as_str() {
            "kiro" => "SELECT conversation_id,value,'json' FROM conversations_v2 ORDER BY conversation_id",
            "zed" => "SELECT id,data,data_type FROM threads ORDER BY id",
            "forge" => "SELECT conversation_id,context,'json' FROM conversations ORDER BY conversation_id",
            _ => "",
        };
        self.rows(q, |s, v| {
            let x = if v[2].as_str() == "zstd" {
                compressed_json(v[1].as_bytes())?
            } else {
                decode_bytes(v[1].as_bytes())?
            };
            let idx = s.stream_idx(&v[0].as_str());
            let t = s.tr_mut(idx);
            for e in list_opt(val_at(&x, &["messages", "history"])) {
                match id.as_str() {
                    "forge" => {
                        let m = field(e, "message.text").unwrap_or(&Value::Null);
                        emit(
                            t,
                            m,
                            m,
                            &str_at(m, &["role"]),
                            &str_at(m, &["id"]),
                            val_at(m, &["raw_content.Text", "content"]),
                        );
                    }
                    "kiro" => {
                        t.say(
                            "",
                            "user",
                            &str_at(e, &["user.content.Prompt.prompt"]),
                            &stamp(field(e, "user.timestamp")),
                        );
                        t.public(
                            &str_at(e, &["assistant.Response.message_id"]),
                            "assistant",
                            &str_at(e, &["assistant.Response.content"]),
                            &stamp(field(e, "request_metadata.stream_end_timestamp_ms")),
                            true,
                        );
                    }
                    "zed" => {
                        for role in ["User", "Agent"] {
                            let mut a = Vec::new();
                            for p in list_opt(field(e, &format!("{role}.content"))) {
                                let txt = str_at(p, &["Text"]);
                                if !txt.is_empty() {
                                    a.push(txt);
                                }
                            }
                            t.public(
                                &str_at(e, &[&format!("{role}.id")]),
                                role_of(role),
                                &a.join("\n"),
                                "",
                                true,
                            );
                        }
                    }
                    _ => {}
                }
            }
            Ok(())
        })
    }

    fn cursor(&mut self) -> anyhow::Result<()> {
        // Go modernc.org/sqlite builds with SQLITE_LIKE_DOESNT_MATCH_BLOBS, so BLOB keys are excluded.
        let mut stmt = self.tx.prepare(
            "SELECT key,value FROM cursorDiskKV WHERE typeof(key) != 'blob' AND key LIKE 'composerData:%' ORDER BY key",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let key_bytes = value_ref_to_bytes(row.get_ref(0)?);
            if key_bytes.len() > MAX_SNAPSHOT_BYTES {
                anyhow::bail!("oversize database field");
            }
            let key = String::from_utf8_lossy(&key_bytes);
            let raw = value_ref_to_bytes(row.get_ref(1)?);
            if raw.len() > MAX_SNAPSHOT_BYTES {
                anyhow::bail!("oversize database field");
            }
            let x = decode_bytes(&raw)?;
            let sid = key.strip_prefix("composerData:").unwrap_or(&key);
            let idx = self.s.stream_idx(sid);
            for b in list_opt(field(&x, "conversation")) {
                emit_cursor_bubble(self.s.tr_mut(idx), b, &str_at(b, &["bubbleId"]));
            }
            for h in list_opt(field(&x, "fullConversationHeadersOnly")) {
                let bid = str_at(h, &["bubbleId"]);
                let bkey = format!("bubbleId:{sid}:{bid}");
                let bubble_raw: Option<Vec<u8>> = match self.tx.query_row(
                    "SELECT value FROM cursorDiskKV WHERE key=?1",
                    [bkey],
                    |r| Ok(value_ref_to_bytes(r.get_ref(0)?)),
                ) {
                    Ok(v) => Some(v),
                    Err(rusqlite::Error::QueryReturnedNoRows) => None,
                    Err(e) => return Err(e.into()),
                };
                if let Some(br) = bubble_raw {
                    if br.len() > MAX_SNAPSHOT_BYTES {
                        anyhow::bail!("oversize database field");
                    }
                    let obj = decode_bytes(&br)?;
                    emit_cursor_bubble(self.s.tr_mut(idx), &obj, &bid);
                }
            }
        }
        Ok(())
    }

    fn devin(&mut self) -> anyhow::Result<()> {
        let query = if self.column("sessions", "main_chain_id") {
            "WITH RECURSIVE active(sid,node) AS ( \
                SELECT id,main_chain_id FROM sessions WHERE main_chain_id IS NOT NULL \
                UNION SELECT a.sid,m.parent_node_id FROM active a JOIN message_nodes m ON m.session_id=a.sid AND m.node_id=a.node WHERE m.parent_node_id IS NOT NULL \
             ) SELECT m.session_id,m.node_id,m.chat_message,m.created_at,(s.main_chain_id IS NULL OR a.node IS NOT NULL) \
               FROM message_nodes m JOIN sessions s ON s.id=m.session_id LEFT JOIN active a ON a.sid=m.session_id AND a.node=m.node_id ORDER BY m.session_id,m.created_at,m.row_id"
        } else {
            "SELECT m.session_id,m.node_id,m.chat_message,m.created_at,1 FROM message_nodes m ORDER BY m.session_id,m.created_at,m.row_id"
        };
        self.rows(query, |s, v| {
            let mut x = decode_bytes(v[2].as_bytes())?;
            let sid = v[0].as_str();
            if safe_base(&sid) && !s.root.is_empty() {
                let dir = Path::new(&s.path)
                    .parent()
                    .unwrap_or_else(|| Path::new("."));
                let file = dir.join("transcripts").join(format!("{sid}.json"));
                let cleaned = fileidentity::clean_native(&file.to_string_lossy());
                if Path::new(&cleaned).starts_with(Path::new(&s.root))
                    && fs::symlink_metadata(&cleaned).is_ok_and(|m| m.file_type().is_file())
                {
                    return Ok(());
                }
            }
            let idx = s.stream_idx(&sid);
            let role = role_of(&str_at(&x, &["role", "source"]));
            if v[4].as_str() == "0" {
                s.tr_mut(idx).retract(&v[1].as_str(), role);
                return Ok(());
            }
            if event_time(&x).is_empty() {
                if let Some(map) = x.as_object_mut() {
                    map.insert(
                        "timestamp".to_string(),
                        Value::String(v[3].as_str().into_owned()),
                    );
                }
            }
            emit(
                s.tr_mut(idx),
                &x,
                &x,
                role,
                &v[1].as_str(),
                val_at(&x, &["content", "message"]),
            );
            Ok(())
        })
    }

    fn antigravity(&mut self) -> anyhow::Result<()> {
        let base = fileidentity::base_native(&self.s.path);
        let ext = go_ext(&base);
        let sid = if !ext.is_empty() {
            base.strip_suffix(ext).unwrap_or(&base)
        } else {
            base.as_str()
        }
        .to_string();
        let idx = self.s.stream_idx(&sid);
        {
            let t = self.s.tr_mut(idx);
            t.identified = true;
            t.decoded = true;
            if !t.messages.is_empty() {
                return Ok(());
            }
        }
        let query = if self.column("steps", "metadata") {
            "SELECT s.idx,s.step_type,s.step_payload,s.metadata,n.metadata \
             FROM steps s LEFT JOIN steps n ON s.step_type=15 AND n.idx=s.idx+1 AND n.step_type=132 \
             WHERE s.step_type IN (14,15) ORDER BY s.idx"
        } else {
            "SELECT idx,step_type,step_payload,NULL,NULL FROM steps WHERE step_type IN (14,15) ORDER BY idx"
        };
        self.rows(query, |s, v| {
            let b = v[2].as_bytes();
            let step_kind = v[1].as_str();
            let (role, mut text) = match step_kind.as_ref() {
                "14" => ("user", proto_bytes(b, &[19, 3, 1])),
                "15" => ("assistant", proto_bytes(b, &[20, 1])),
                _ => return Ok(()),
            };
            if text.is_empty() {
                text = proto_bytes(b, &[17]);
            }
            if let Some(txt_str) = readable_utf8(text) {
                let metadata = v[3].as_bytes();
                let mut phase = ReplyPhase::Unmarked;
                if role == "assistant" && antigravity_tool_step(b, metadata, v[4].as_bytes()) {
                    phase = ReplyPhase::Intermediate;
                }
                let created_at = antigravity_created_at(metadata, b);
                let t = s.tr_mut(idx);
                t.say_phase(
                    &v[0].as_str(),
                    role,
                    &user_request(txt_str),
                    &created_at,
                    phase,
                );
                if role == "assistant" && !t.explicit {
                    t.commit();
                }
            }
            Ok(())
        })
    }

    fn piebald(&mut self) -> anyhow::Result<()> {
        let mut cur_chat = String::new();
        let mut graph: Vec<BranchNode> = Vec::new();
        let mut batch_rows: Vec<Vec<DbCell>> = Vec::new();

        let flush =
            |s: &mut Scan, chat: &str, graph: &[BranchNode], rows: &[Vec<DbCell>]| -> anyhow::Result<()> {
                if rows.is_empty() {
                    return Ok(());
                }
                let plan = match branches(chat, graph, false)? {
                    Some(p) => p,
                    None => (0..rows.len())
                        .map(|i| Assignment {
                            idx: i,
                            owner: chat.to_string(),
                            parent: String::new(),
                        })
                        .collect(),
                };
                for a in plan {
                    let v = &rows[a.idx];
                    let idx = s.stream_idx(&a.owner);
                    let t = s.tr_mut(idx);
                    t.identified = true;
                    t.link(&a.parent, "fork");
                    if v[5].as_str() == "completed" && (graph[a.idx].enabled || a.owner != chat) {
                        t.public(
                            &v[1].as_str(),
                            role_of(&v[4].as_str()),
                            &v[7].as_str(),
                            &stamp_str(&v[6].as_str()),
                            true,
                        );
                    }
                }
                Ok(())
            };

        let q = "SELECT m.parent_chat_id,m.id,m.parent_message_id,m.enabled,m.role,m.status,m.created_at, \
                 (SELECT group_concat(n.content,char(10) ORDER BY p.part_index,c.node_index) \
                  FROM message_parts p JOIN message_part_text t ON t.message_part_id=p.id \
                  JOIN message_content_nodes c ON c.parent_text_part_id=p.id \
                  JOIN message_node_text n ON n.node_id=c.id \
                  WHERE p.parent_chat_message_id=m.id AND coalesce(t.is_thinking,0)=0 AND c.node_type='text') \
                 FROM messages m JOIN chats h ON h.id=m.parent_chat_id \
                 WHERE coalesce(h.is_deleted,0)=0 ORDER BY m.parent_chat_id,m.created_at,m.id";
        self.rows(q, |s, v| {
            let c0 = v[0].as_str();
            if c0 != cur_chat {
                flush(s, &cur_chat, &graph, &batch_rows)?;
                cur_chat = c0.into_owned();
                graph.clear();
                batch_rows.clear();
            }
            graph.push(BranchNode {
                key: v[1].as_str().into_owned(),
                parent: v[2].as_str().into_owned(),
                user: false,
                channel: false,
                enabled: v[3].as_str() == "1",
            });
            batch_rows.push(v.to_vec());
            Ok(())
        })?;
        flush(self.s, &cur_chat, &graph, &batch_rows)
    }

    fn freebuff_desktop(&mut self) -> anyhow::Result<()> {
        if !self.has("threads") || !self.has("messages") {
            return Ok(());
        }
        self.rows("SELECT id,COALESCE(project_path,'') FROM threads", |s, v| {
            let idx = s.stream_idx(&v[0].as_str());
            let t = s.tr_mut(idx);
            t.identified = true;
            if !v[1].is_empty() && t.cwd.is_empty() {
                t.cwd = v[1].as_str().into_owned();
            }
            Ok(())
        })?;
        self.rows(
            "SELECT thread_id,seq,role,parts_json,ts FROM messages ORDER BY thread_id,seq",
            |s, v| {
                let role_raw = v[2].as_str();
                let role = role_of(&role_raw);
                if role.is_empty() {
                    return Ok(());
                }
                let parts = decode_bytes(v[3].as_bytes())?;
                let mut texts = Vec::new();
                for item in list_opt(Some(&parts)) {
                    let kind = str_at(item, &["kind", "type"]).to_ascii_lowercase();
                    if matches!(
                        kind.as_str(),
                        "" | "text" | "user_text" | "assistant_text" | "markdown"
                    ) {
                        let body = str_at(item, &["text", "content"]).trim().to_string();
                        if !body.is_empty() {
                            texts.push(body);
                        }
                    }
                }
                let body = texts.join("\n");
                if !body.is_empty() {
                    let idx = s.stream_idx(&v[0].as_str());
                    s.tr_mut(idx).public(
                        &v[1].as_str(),
                        role,
                        &body,
                        &stamp_str(&v[4].as_str()),
                        true,
                    );
                }
                Ok(())
            },
        )
    }

    fn alma(&mut self) -> anyhow::Result<()> {
        let table = if self.has("chat_messages") {
            "chat_messages"
        } else if self.has("messages") {
            "messages"
        } else {
            return Ok(());
        };
        let pick = |cands: &[&'static str]| -> &'static str {
            for &c in cands {
                if self.column(table, c) {
                    return c;
                }
            }
            ""
        };
        let thread_col = pick(&["thread_id", "session_id", "conversation_id", "chat_id"]);
        let mut id_col = pick(&["id", "message_id", "rowid"]);
        let role_col = pick(&["role", "sender"]);
        let body_col = pick(&["message", "content", "parts", "data"]);
        let ts_col = pick(&["created_at", "timestamp", "ts", "updated_at"]);
        if thread_col.is_empty() || body_col.is_empty() {
            return Ok(());
        }
        if id_col.is_empty() {
            id_col = "rowid";
        }
        let role_expr = if role_col.is_empty() { "''" } else { role_col };
        let (ts_expr, order_col) = if ts_col.is_empty() {
            ("''", id_col.to_string())
        } else {
            (ts_col, format!("{ts_col},{id_col}"))
        };
        let query = format!(
            "SELECT {thread_col},{id_col},{role_expr},{ts_expr},{body_col} FROM {table} ORDER BY {thread_col},{order_col}"
        );
        self.rows(&query, |s, v| {
            let role_raw = v[2].as_str();
            let mut role = role_of(&role_raw);
            let raw_bytes = trim_go_space_bytes(v[4].as_bytes());
            if raw_bytes.is_empty() {
                return Ok(());
            }
            let mut body = String::from_utf8_lossy(raw_bytes).into_owned();
            if raw_bytes.starts_with(b"{") || raw_bytes.starts_with(b"[") {
                if let Ok(parsed) = decode_bytes(raw_bytes) {
                    if parsed.is_object() {
                        if role.is_empty() {
                            role = role_of(&str_at(&parsed, &["role", "sender"]));
                        }
                        let parts = list_opt(val_at(&parsed, &["parts", "content"]));
                        if !parts.is_empty() {
                            let mut texts = Vec::new();
                            for p in parts {
                                let typ = str_at(p, &["type", "kind"]).to_ascii_lowercase();
                                if typ.is_empty() || typ == "text" {
                                    let txt = str_at(p, &["text", "content"]).trim().to_string();
                                    if !txt.is_empty() {
                                        texts.push(txt);
                                    }
                                }
                            }
                            body = texts.join("\n");
                        } else {
                            body = visible(val_at(&parsed, &["content", "text", "message"]));
                        }
                    } else if let Some(arr) = list(&parsed) {
                        if !arr.is_empty() {
                            let mut texts = Vec::new();
                            for p in arr {
                                let typ = str_at(p, &["type", "kind"]).to_ascii_lowercase();
                                if typ.is_empty() || typ == "text" {
                                    let txt = str_at(p, &["text", "content"]).trim().to_string();
                                    if !txt.is_empty() {
                                        texts.push(txt);
                                    }
                                }
                            }
                            body = texts.join("\n");
                        }
                    }
                }
            }
            if role.is_empty() || body.trim().is_empty() {
                return Ok(());
            }
            let idx = s.stream_idx(&v[0].as_str());
            s.tr_mut(idx).public(
                &v[1].as_str(),
                role,
                &body,
                &stamp_str(&v[3].as_str()),
                true,
            );
            Ok(())
        })
    }
}

fn emit_cursor_bubble(t: &mut crate::session::Transcript, o: &Value, id: &str) {
    let role = match str_at(o, &["type"]).as_str() {
        "1" => "user",
        "2" => "assistant",
        _ => "",
    };
    let is_final = field(o, "toolFormerData").is_none_or(|v| v.is_null());
    t.public(id, role, &str_at(o, &["text"]), &event_time(o), is_final);
}

fn consume_varint(b: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for (i, &byte) in b.iter().enumerate().take(10) {
        if i == 9 && byte > 1 {
            return None;
        }
        val |= ((byte & 0x7f) as u64) << (i * 7);
        if byte < 0x80 {
            return Some((val, i + 1));
        }
    }
    None
}

fn consume_tag(b: &[u8]) -> Option<(u32, u8, usize)> {
    let (v, n) = consume_varint(b)?;
    let num = v >> 3;
    let typ = (v & 7) as u8;
    if !(1..=536_870_911).contains(&num) || typ > 5 {
        return None;
    }
    Some((num as u32, typ, n))
}

fn consume_field_value(num: u32, typ: u8, b: &[u8], depth: usize) -> Option<usize> {
    match typ {
        0 => consume_varint(b).map(|(_, n)| n),
        1 => (b.len() >= 8).then_some(8),
        2 => {
            let (len, n) = consume_varint(b)?;
            let len = usize::try_from(len).ok()?;
            let total = n.checked_add(len)?;
            (b.len() >= total).then_some(total)
        }
        3 => {
            if depth > 64 {
                return None;
            }
            let mut offset = 0usize;
            while offset < b.len() {
                let (fnum, ftyp, tn) = consume_tag(&b[offset..])?;
                offset += tn;
                if ftyp == 4 {
                    return (fnum == num).then_some(offset);
                }
                let vn = consume_field_value(fnum, ftyp, &b[offset..], depth + 1)?;
                offset += vn;
            }
            None
        }
        4 => None,
        5 => (b.len() >= 4).then_some(4),
        _ => None,
    }
}

fn consume_bytes(b: &[u8]) -> Option<&[u8]> {
    let (len, n) = consume_varint(b)?;
    let len = usize::try_from(len).ok()?;
    b.get(n..n.checked_add(len)?)
}

pub(crate) fn proto_bytes<'a>(mut b: &'a [u8], route: &[u32]) -> &'a [u8] {
    for &wanted in route {
        let mut hit: &'a [u8] = &[];
        while !b.is_empty() {
            let Some((num, typ, n)) = consume_tag(b) else {
                return &[];
            };
            b = &b[n..];
            let Some(m) = consume_field_value(num, typ, b, 0) else {
                return &[];
            };
            if num == wanted && typ == 2 {
                hit = consume_bytes(b).unwrap_or(&[]);
                break;
            }
            b = &b[m..];
        }
        b = hit;
    }
    b
}

fn readable_utf8(b: &[u8]) -> Option<&str> {
    if b.is_empty() {
        return None;
    }
    if b.iter()
        .any(|&c| c < 32 && c != b'\n' && c != b'\r' && c != b'\t')
    {
        return None;
    }
    std::str::from_utf8(b).ok()
}

fn antigravity_tool_step(payload: &[u8], metadata: &[u8], next: &[u8]) -> bool {
    if !proto_bytes(payload, &[20, 7]).is_empty() {
        return true;
    }
    if next.is_empty() {
        return false;
    }
    let eff_meta = if metadata.is_empty() {
        proto_bytes(payload, &[5])
    } else {
        metadata
    };
    let turn = proto_bytes(eff_meta, &[12]);
    !turn.is_empty()
        && turn == proto_bytes(next, &[12])
        && !proto_bytes(next, &[4, 1]).is_empty()
        && !proto_bytes(next, &[4, 2]).is_empty()
}

pub(crate) fn antigravity_created_at(metadata: &[u8], payload: &[u8]) -> String {
    let embedded = proto_bytes(payload, &[5]);
    let eff_meta = if metadata.is_empty() {
        embedded
    } else {
        metadata
    };
    let at = antigravity_timestamp(proto_bytes(eff_meta, &[1]));
    if !embedded.is_empty() && at != antigravity_timestamp(proto_bytes(embedded, &[1])) {
        return String::new();
    }
    at
}

pub(crate) fn antigravity_timestamp(mut b: &[u8]) -> String {
    let mut sec = 0u64;
    let mut nanos = 0u64;
    let mut seen = [false; 3];
    while !b.is_empty() {
        let Some((num, typ, n)) = consume_tag(b) else {
            return String::new();
        };
        if typ != 0 || !(1..=2).contains(&num) || seen[num as usize] {
            return String::new();
        }
        seen[num as usize] = true;
        let Some((value, m)) = consume_varint(&b[n..]) else {
            return String::new();
        };
        if num == 1 {
            sec = value;
        } else {
            nanos = value;
        }
        b = &b[n + m..];
    }
    if sec == 0 || sec > 253_402_300_799 || nanos >= 1_000_000_000 {
        return String::new();
    }
    DateTime::from_timestamp(sec as i64, nanos as u32)
        .map(format_utc_rfc3339_nano)
        .unwrap_or_default()
}
