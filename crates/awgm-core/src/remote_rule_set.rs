use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use awgm_outbound::OutboundRegistry;
use awgm_outbound::direct::DirectOutbound;
use awgm_proto::OutboundRef;
use awgm_proto::cache_file::CacheFile;
use awgm_proto::config::{Config, HttpClientRef, RuleSetConfig};
use awgm_router::RuleSetData;
use awgm_router::ruleset::RuleSets;
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;

const BUCKET: &str = "rule_set";
const MAX_BODY: usize = 64 << 20;
const FETCH_TIMEOUT: Duration = Duration::from_secs(120);
const START_CONCURRENCY: usize = 5;

struct Remote {
    index: usize,
    tag: String,
    url: String,
    url_hash: [u8; 32],
    format: String,
    interval: Duration,
    initial_path: Option<String>,
    via: OutboundRef,
    etag: Option<String>,
    last_updated: Option<SystemTime>,
}

struct Saved {
    last_updated: SystemTime,
    etag: Option<String>,
    url_hash: [u8; 32],
    content: Vec<u8>,
}

fn encode(s: &Saved) -> Vec<u8> {
    let secs = s
        .last_updated
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let etag = s.etag.as_deref().unwrap_or("").as_bytes();
    let mut out = Vec::with_capacity(8 + 2 + etag.len() + 32 + s.content.len());
    out.extend_from_slice(&secs.to_be_bytes());
    out.extend_from_slice(&(etag.len().min(u16::MAX as usize) as u16).to_be_bytes());
    out.extend_from_slice(&etag[..etag.len().min(u16::MAX as usize)]);
    out.extend_from_slice(&s.url_hash);
    out.extend_from_slice(&s.content);
    out
}

fn decode(b: &[u8]) -> Option<Saved> {
    let secs = u64::from_be_bytes(b.get(..8)?.try_into().ok()?);
    let n = u16::from_be_bytes(b.get(8..10)?.try_into().ok()?) as usize;
    let etag = std::str::from_utf8(b.get(10..10 + n)?).ok()?;
    let url_hash = b.get(10 + n..42 + n)?.try_into().ok()?;
    Some(Saved {
        last_updated: UNIX_EPOCH + Duration::from_secs(secs),
        etag: (!etag.is_empty()).then(|| etag.to_string()),
        url_hash,
        content: b[42 + n..].to_vec(),
    })
}

fn default_format(url: &str) -> &'static str {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    if path.ends_with(".srs") {
        "binary"
    } else if path.ends_with(".json") {
        "source"
    } else {
        ""
    }
}

fn detour_for(cfg: &Config, rs: &RuleSetConfig) -> Result<Option<String>> {
    let from_client = |tag: &str| -> Result<Option<String>> {
        cfg.http_clients
            .iter()
            .find(|c| c.tag == tag)
            .map(|c| c.detour.clone())
            .ok_or_else(|| anyhow!("http_client not found: {tag}"))
    };
    match (&rs.http_client, rs.download_detour.as_deref()) {
        (Some(_), Some(d)) if !d.is_empty() => {
            bail!("http_client is conflict with deprecated download_detour field")
        }
        (Some(HttpClientRef::Tag(t)), _) => from_client(t),
        (Some(HttpClientRef::Inline(c)), _) => Ok(c.detour.clone()),
        (None, Some(d)) if !d.is_empty() => Ok(Some(d.to_string())),
        _ => {
            let route = cfg.route.as_ref();
            if let Some(t) = route.and_then(|r| r.default_http_client.as_deref()) {
                return from_client(t);
            }
            if let Some(c) = cfg.http_clients.first() {
                return Ok(c.detour.clone());
            }
            Ok(route
                .and_then(|r| r.final_outbound.clone())
                .or_else(|| cfg.outbounds.first().map(|o| o.tag.clone()))
                .or_else(|| Some(String::new())))
        }
    }
}

fn resolve_via(
    cfg: &Config,
    outbounds: &OutboundRegistry,
    detour: Option<String>,
) -> Result<OutboundRef> {
    match detour.filter(|d| !d.is_empty()) {
        Some(tag) => outbounds
            .get(&tag)
            .ok_or_else(|| anyhow!("outbound detour not found: {tag}")),
        None => {
            let route = cfg.route.as_ref();
            let default_interface = route.and_then(|r| r.default_bind_interface());
            let opts = awgm_outbound::direct::DialOptions {
                routing_mark: route.and_then(|r| r.default_mark),
                bind_interface: awgm_outbound::registry::bind_for(&None, &default_interface),
                ..Default::default()
            };
            Ok(Arc::new(DirectOutbound::new(String::new(), opts)))
        }
    }
}

fn remotes(cfg: &Config, outbounds: &OutboundRegistry) -> Result<Vec<Remote>> {
    let Some(route) = cfg.route.as_ref() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (index, rs) in route.rule_set.iter().enumerate() {
        if rs.source_type != "remote" {
            continue;
        }
        let wrap = |e: anyhow::Error| e.context(format!("initialize rule-set[{index}]"));
        let url = rs.url.clone().unwrap_or_default().replace("{}", &rs.tag);
        let format = if rs.format.is_empty() {
            default_format(&url).to_string()
        } else {
            rs.format.clone()
        };
        let interval = match rs.update_interval.as_deref().filter(|s| !s.is_empty()) {
            Some(s) => awgm_proto::duration::parse_go_duration_strict(s, "update_interval")?,
            None => Duration::ZERO,
        };
        let via = detour_for(cfg, rs)
            .and_then(|d| resolve_via(cfg, outbounds, d))
            .map_err(wrap)?;
        out.push(Remote {
            index,
            tag: rs.tag.clone(),
            url_hash: Sha256::digest(url.as_bytes()).into(),
            url,
            format,
            interval: if interval.is_zero() {
                Duration::from_secs(24 * 3600)
            } else {
                interval
            },
            initial_path: rs
                .initial_path
                .as_deref()
                .filter(|p| !p.is_empty())
                .map(|p| p.replace("{}", &rs.tag)),
            via,
            etag: None,
            last_updated: None,
        });
    }
    Ok(out)
}

impl Remote {
    fn load(&self, sets: &RuleSets, bytes: &[u8]) -> Result<()> {
        sets.replace(
            &self.tag,
            RuleSetData::from_bytes(&self.tag, &self.format, bytes)?,
        );
        Ok(())
    }

    async fn fetch(&mut self, sets: &RuleSets, cache: Option<&CacheFile>) -> Result<()> {
        let got = tokio::time::timeout(
            FETCH_TIMEOUT,
            awgm_outbound::download::get(
                self.via.as_ref(),
                &self.url,
                self.etag.as_deref(),
                MAX_BODY,
            ),
        )
        .await
        .map_err(|_| anyhow!("timed out"))??;
        match got.status {
            200 => {}
            304 => {
                let now = SystemTime::now();
                self.last_updated = Some(now);
                if let Some(c) = cache
                    && let Some(mut saved) = c.get(BUCKET, &self.tag).as_deref().and_then(decode)
                {
                    saved.last_updated = now;
                    saved.url_hash = self.url_hash;
                    if let Err(e) = c.put(BUCKET, &self.tag, &encode(&saved)) {
                        log::error!("save rule-set updated time: {e}");
                    }
                }
                log::info!("update rule-set {}: not modified", self.tag);
                return Ok(());
            }
            code => bail!("unexpected status: {code}"),
        }
        self.load(sets, &got.body)?;
        if got.etag.is_some() {
            self.etag = got.etag;
        }
        let now = SystemTime::now();
        self.last_updated = Some(now);
        if let Some(c) = cache {
            let saved = Saved {
                last_updated: now,
                etag: self.etag.clone(),
                url_hash: self.url_hash,
                content: got.body,
            };
            if let Err(e) = c.put(BUCKET, &self.tag, &encode(&saved)) {
                log::error!("save rule-set cache: {e}");
            }
        }
        log::info!("updated rule-set {}", self.tag);
        Ok(())
    }

    async fn start(&mut self, sets: &RuleSets, cache: Option<&CacheFile>) -> Result<()> {
        if let Some(saved) = cache
            .and_then(|c| c.get(BUCKET, &self.tag))
            .as_deref()
            .and_then(decode)
        {
            if saved.url_hash != self.url_hash {
                log::info!("cached rule-set was downloaded from another URL, will refetch");
            } else if let Err(e) = self.load(sets, &saved.content) {
                log::warn!("restore cached rule-set, will refetch: {e:#}");
            } else {
                self.last_updated = Some(saved.last_updated);
                self.etag = saved.etag;
                return Ok(());
            }
        }
        if let Some(path) = &self.initial_path {
            match std::fs::read(path)
                .map_err(anyhow::Error::from)
                .and_then(|b| self.load(sets, &b))
            {
                Ok(()) => return Ok(()),
                Err(e) => log::warn!("load initial rule-set from {path}: {e:#}"),
            }
        }
        self.fetch(sets, cache)
            .await
            .with_context(|| format!("initial rule-set: {}", self.tag))
    }
}

pub async fn start(
    cfg: &Config,
    sets: Arc<RuleSets>,
    outbounds: &OutboundRegistry,
) -> Result<Option<JoinHandle<()>>> {
    let list = remotes(cfg, outbounds)?;
    if list.is_empty() {
        return Ok(None);
    }
    let cache = cfg
        .experimental
        .as_ref()
        .and_then(|e| e.cache_file.as_ref())
        .filter(|c| c.enabled)
        .map(|c| {
            Arc::new(CacheFile::new(
                c.path
                    .clone()
                    .filter(|p| !p.is_empty())
                    .unwrap_or_else(|| "cache.db".into()),
            ))
        });
    let gate = Arc::new(tokio::sync::Semaphore::new(START_CONCURRENCY));
    let mut starting = tokio::task::JoinSet::new();
    for mut r in list {
        let (sets, cache, gate) = (Arc::clone(&sets), cache.clone(), Arc::clone(&gate));
        starting.spawn(async move {
            let _permit = gate.acquire_owned().await;
            let res = r.start(&sets, cache.as_deref()).await;
            (r, res)
        });
    }
    let mut ready = Vec::new();
    while let Some(joined) = starting.join_next().await {
        let (r, res) = joined.context("rule-set start task")?;
        res.with_context(|| format!("initialize rule-set[{}]", r.index))?;
        ready.push(r);
    }
    ready.sort_by_key(|r| r.index);
    Ok(Some(tokio::spawn(update_loop(ready, sets, cache))))
}

async fn update_loop(mut list: Vec<Remote>, sets: Arc<RuleSets>, cache: Option<Arc<CacheFile>>) {
    let mut next: Vec<SystemTime> = list
        .iter()
        .map(|r| r.last_updated.unwrap_or(UNIX_EPOCH) + r.interval)
        .collect();
    loop {
        let wait = next
            .iter()
            .min()
            .and_then(|t| t.duration_since(SystemTime::now()).ok())
            .unwrap_or(Duration::ZERO);
        tokio::time::sleep(wait).await;
        let now = SystemTime::now();
        for (r, at) in list.iter_mut().zip(next.iter_mut()) {
            if now < *at {
                continue;
            }
            if let Err(e) = r.fetch(&sets, cache.as_deref()).await {
                log::error!("fetch rule-set {}: {e:#}", r.tag);
            }
            *at = now + r.interval;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const SET: &[u8] = br#"{"version":2,"rules":[{"domain_suffix":["example.org"]}]}"#;

    async fn serve(replies: Vec<Vec<u8>>) -> (u16, JoinHandle<Vec<String>>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut seen = Vec::new();
            for reply in replies {
                let (mut s, _) = l.accept().await.unwrap();
                let mut req = vec![0u8; 4096];
                let n = s.read(&mut req).await.unwrap();
                seen.push(String::from_utf8_lossy(&req[..n]).into_owned());
                s.write_all(&reply).await.unwrap();
            }
            seen
        });
        (port, task)
    }

    fn ok_reply(etag: &str) -> Vec<u8> {
        let mut r = format!(
            "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\n\r\n",
            SET.len()
        )
        .into_bytes();
        r.extend_from_slice(SET);
        r
    }

    fn closed_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn tmp(name: &str) -> String {
        let p = std::env::temp_dir().join(format!("awgm-rrs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p.to_string_lossy().into_owned()
    }

    fn config(port: u16, file: &str, cache: Option<&str>, initial: Option<&str>) -> Config {
        let mut v = serde_json::json!({
            "outbounds": [{"type": "direct", "tag": "d"}],
            "route": {"rule_set": [{
                "type": "remote", "tag": "geo",
                "url": format!("http://127.0.0.1:{port}/{file}"),
                "download_detour": "d"
            }]}
        });
        if let Some(p) = cache {
            v["experimental"] = serde_json::json!({"cache_file": {"enabled": true, "path": p}});
        }
        if let Some(p) = initial {
            v["route"]["rule_set"][0]["initial_path"] = p.into();
        }
        serde_json::from_value(v).unwrap()
    }

    async fn run(cfg: &Config) -> Result<Arc<RuleSets>> {
        let sets = Arc::new(RuleSets::default());
        let reg = OutboundRegistry::from_config(cfg).unwrap();
        if let Some(h) = start(cfg, Arc::clone(&sets), &reg).await? {
            h.abort();
        }
        Ok(sets)
    }

    fn matches(sets: &RuleSets) -> bool {
        sets.snapshot()
            .get("geo")
            .is_some_and(|d| d.matches_domain("a.example.org"))
    }

    #[tokio::test]
    async fn a_remote_set_comes_from_the_network_then_from_the_cache() {
        let cache = tmp("cache");
        let (port, task) = serve(vec![ok_reply("\"e1\"")]).await;
        let sets = run(&config(port, "geo.json", Some(&cache), None))
            .await
            .unwrap();
        assert!(matches(&sets));
        assert_eq!(task.await.unwrap().len(), 1);

        let sets = run(&config(port, "geo.json", Some(&cache), None))
            .await
            .unwrap();
        assert!(matches(&sets));

        let e = run(&config(port, "other.json", Some(&cache), None))
            .await
            .err()
            .unwrap();
        assert!(
            format!("{e:#}").starts_with("initialize rule-set[0]: initial rule-set: geo: "),
            "{e:#}"
        );
        let _ = std::fs::remove_file(&cache);
    }

    #[tokio::test]
    async fn the_initial_path_stands_in_when_nothing_is_cached() {
        let initial = tmp("initial");
        std::fs::write(&initial, SET).unwrap();
        let sets = run(&config(closed_port(), "geo.json", None, Some(&initial)))
            .await
            .unwrap();
        assert!(matches(&sets));
        let _ = std::fs::remove_file(&initial);
    }

    #[tokio::test]
    async fn an_unreachable_set_without_cache_fails_the_start() {
        let e = run(&config(closed_port(), "geo.json", None, None))
            .await
            .err()
            .unwrap();
        assert!(
            format!("{e:#}").starts_with("initialize rule-set[0]: initial rule-set: geo: "),
            "{e:#}"
        );
    }

    #[tokio::test]
    async fn a_refresh_sends_the_etag_and_keeps_the_set_on_not_modified() {
        let cache = tmp("etag");
        let (port, task) = serve(vec![
            ok_reply("\"e1\""),
            b"HTTP/1.1 304 Not Modified\r\n\r\n".to_vec(),
        ])
        .await;
        let cfg = config(port, "geo.json", Some(&cache), None);
        let reg = OutboundRegistry::from_config(&cfg).unwrap();
        let sets = RuleSets::default();
        let c = CacheFile::new(&cache);
        let mut r = remotes(&cfg, &reg).unwrap().remove(0);
        r.start(&sets, Some(&c)).await.unwrap();
        let first = decode(&c.get(BUCKET, "geo").unwrap()).unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        r.fetch(&sets, Some(&c)).await.unwrap();
        assert!(matches(&sets));
        let seen = task.await.unwrap();
        assert!(!seen[0].contains("If-None-Match"));
        assert!(
            seen[1].contains("\r\nIf-None-Match: \"e1\"\r\n"),
            "{}",
            seen[1]
        );
        let second = decode(&c.get(BUCKET, "geo").unwrap()).unwrap();
        assert!(second.last_updated > first.last_updated);
        assert_eq!(second.content, SET);
        let _ = std::fs::remove_file(&cache);
    }

    #[test]
    fn the_download_detour_follows_the_reference_order() {
        let cfg = |route: serde_json::Value, rs: serde_json::Value| -> (Config, RuleSetConfig) {
            let c: Config = serde_json::from_value(serde_json::json!({
                "outbounds": [{"type": "direct", "tag": "first"}],
                "http_clients": [{"tag": "c1", "detour": "via-c1"}, {"tag": "c2", "detour": "via-c2"}],
                "route": route
            }))
            .unwrap();
            let mut rs_cfg =
                serde_json::json!({"type": "remote", "tag": "t", "url": "http://x/y.srs"});
            rs_cfg
                .as_object_mut()
                .unwrap()
                .extend(rs.as_object().unwrap().clone());
            (c, serde_json::from_value(rs_cfg).unwrap())
        };
        let pick = |route, rs| {
            let (c, r) = cfg(route, rs);
            detour_for(&c, &r).map_err(|e| e.to_string())
        };
        assert_eq!(
            pick(
                serde_json::json!({}),
                serde_json::json!({"http_client": "c2"})
            ),
            Ok(Some("via-c2".into()))
        );
        assert_eq!(
            pick(
                serde_json::json!({}),
                serde_json::json!({"http_client": {"detour": "inl"}})
            ),
            Ok(Some("inl".into()))
        );
        assert_eq!(
            pick(
                serde_json::json!({}),
                serde_json::json!({"download_detour": "dd"})
            ),
            Ok(Some("dd".into()))
        );
        assert_eq!(
            pick(
                serde_json::json!({}),
                serde_json::json!({"http_client": "c1", "download_detour": "dd"})
            ),
            Err("http_client is conflict with deprecated download_detour field".into())
        );
        assert_eq!(
            pick(
                serde_json::json!({}),
                serde_json::json!({"http_client": "nope"})
            ),
            Err("http_client not found: nope".into())
        );
        assert_eq!(
            pick(
                serde_json::json!({"default_http_client": "c2"}),
                serde_json::json!({})
            ),
            Ok(Some("via-c2".into()))
        );
        assert_eq!(
            pick(serde_json::json!({}), serde_json::json!({})),
            Ok(Some("via-c1".into()))
        );
    }

    #[test]
    fn saved_entries_round_trip_and_reject_cut_bytes() {
        let s = Saved {
            last_updated: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            etag: Some("\"x\"".into()),
            url_hash: [7; 32],
            content: b"body".to_vec(),
        };
        let b = encode(&s);
        let d = decode(&b).unwrap();
        assert_eq!(
            (
                d.last_updated,
                d.etag.as_deref(),
                d.url_hash,
                &d.content[..]
            ),
            (s.last_updated, Some("\"x\""), [7; 32], &b"body"[..])
        );
        assert!(decode(&b[..40]).is_none());
        assert!(
            decode(&encode(&Saved { etag: None, ..s }))
                .unwrap()
                .etag
                .is_none()
        );
    }
}
