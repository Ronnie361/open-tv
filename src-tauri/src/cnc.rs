use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    log, media_type,
    sql::{self, set_channel_group_id},
    types::{Channel, ChannelHttpHeaders, ChannelPreserve, Source},
    utils::{check_channel_drop, get_user_agent_from_source},
};

#[derive(Debug, Deserialize)]
struct StremioManifest {
    #[serde(default)]
    catalogs: Vec<StremioCatalog>,
}

#[derive(Debug, Deserialize)]
struct StremioCatalog {
    #[serde(rename = "type")]
    catalog_type: String,
    id: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct StremioCatalogResponse {
    #[serde(default)]
    metas: Vec<StremioMeta>,
}

#[derive(Debug, Deserialize)]
struct StremioMeta {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    poster: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DecodedCncChannel {
    pub name: String,
    pub url: String,
    pub group: Option<String>,
    pub image: Option<String>,
    pub headers: Option<ChannelHttpHeaders>,
}

pub fn normalize_manifest_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Manifest URL is empty");
    }

    let with_scheme = if trimmed.len() >= 10 && trimmed[..10].eq_ignore_ascii_case("stremio://") {
        format!("https://{}", &trimmed[10..])
    } else if (trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://"))
        || (trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://"))
    {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };

    let (base_part, suffix) = match with_scheme.find(|c| c == '?' || c == '#') {
        Some(idx) => (&with_scheme[..idx], &with_scheme[idx..]),
        None => (with_scheme.as_str(), ""),
    };

    let clean_base = base_part.trim_end_matches('/');
    let manifest_base = if clean_base.ends_with("/manifest.json") {
        clean_base.to_string()
    } else {
        format!("{clean_base}/manifest.json")
    };

    Ok(format!("{manifest_base}{suffix}"))
}

pub fn derive_addon_base(manifest_url: &str) -> String {
    let without_query = manifest_url
        .split(|c| c == '?' || c == '#')
        .next()
        .unwrap_or(manifest_url)
        .trim_end_matches('/');

    without_query
        .strip_suffix("/manifest.json")
        .unwrap_or(without_query)
        .trim_end_matches('/')
        .to_string()
}

fn decode_flexible_base64(input: &str) -> Result<Vec<u8>> {
    let normalized: String = input
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let trimmed = normalized.trim_end_matches('=');
    STANDARD_NO_PAD
        .decode(trimmed)
        .context("Failed to decode base64 CNC payload")
}

fn non_empty_str(val: Option<&Value>) -> Option<String> {
    val.and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn header_lookup_ci(headers_map: &serde_json::Map<String, Value>, target: &str) -> Option<String> {
    headers_map
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .and_then(|(_, v)| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn extract_clearkey(spec: &serde_json::Map<String, Value>) -> Option<String> {
    if let Some(key) = non_empty_str(spec.get("key")) {
        return Some(key);
    }
    if let Some(Value::Object(drm_keys)) = spec.get("drmKeys") {
        for (_, v) in drm_keys {
            if let Some(k) = non_empty_str(Some(v)) {
                return Some(k);
            }
        }
    }
    None
}

fn spec_priority(spec: &serde_json::Map<String, Value>) -> u8 {
    let has_license = non_empty_str(spec.get("licenseUrl")).is_some();
    let has_clearkey = extract_clearkey(spec).is_some();
    match (has_license, has_clearkey) {
        (false, false) => 0, // Plain HLS / DASH / direct stream
        (_, true) => 1,      // ClearKey stream playable via mpv decryption_key
        (true, false) => 2,  // Widevine or other DRM license
    }
}

pub fn decode_cnc_payload(
    meta_id: &str,
    fallback_name: Option<&str>,
    fallback_poster: Option<&str>,
    fallback_group: Option<&str>,
) -> Option<DecodedCncChannel> {
    let encoded = meta_id.strip_prefix("cnc:")?;
    let bytes = decode_flexible_base64(encoded).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (_, json_payload) = decoded.split_once("::")?;
    let parsed: Value = serde_json::from_str(json_payload).ok()?;

    let specs: Vec<&serde_json::Map<String, Value>> = match &parsed {
        Value::Object(map) => vec![map],
        Value::Array(items) => items.iter().filter_map(Value::as_object).collect(),
        _ => return None,
    };

    let best_spec = specs
        .into_iter()
        .filter(|s| non_empty_str(s.get("url")).is_some())
        .min_by_key(|s| spec_priority(s))?;

    let url = non_empty_str(best_spec.get("url"))?;
    let name = fallback_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| non_empty_str(best_spec.get("title")))
        .unwrap_or_else(|| "Unknown Channel".to_string());

    let image = fallback_poster
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| non_empty_str(best_spec.get("poster")));

    let group = non_empty_str(best_spec.get("nation")).or_else(|| {
        fallback_group
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    });

    let headers_map = best_spec.get("headers").and_then(Value::as_object);

    let user_agent = non_empty_str(best_spec.get("userAgent"))
        .or_else(|| headers_map.and_then(|m| header_lookup_ci(m, "user-agent")));
    let referrer = headers_map.and_then(|m| {
        header_lookup_ci(m, "referer").or_else(|| header_lookup_ci(m, "referrer"))
    });
    let http_origin = headers_map.and_then(|m| header_lookup_ci(m, "origin"));
    let cookie = non_empty_str(best_spec.get("cookie"))
        .or_else(|| headers_map.and_then(|m| header_lookup_ci(m, "cookie")));
    let clearkey = extract_clearkey(best_spec);

    let candidate_headers = ChannelHttpHeaders {
        referrer,
        user_agent,
        http_origin,
        cookie,
        clearkey,
        ..Default::default()
    };

    let headers = if sql::channel_headers_empty(&candidate_headers) {
        None
    } else {
        Some(candidate_headers)
    };

    Some(DecodedCncChannel {
        name,
        url,
        group,
        image,
        headers,
    })
}

pub async fn get_cnc_manifest(mut source: Source, wipe: bool) -> Result<()> {
    let raw_url = source.url.clone().context("Manifest URL is missing")?;
    let manifest_url = normalize_manifest_url(&raw_url)?;
    let addon_base = derive_addon_base(&manifest_url);
    source.url = Some(manifest_url.clone());

    let user_agent = get_user_agent_from_source(&source)?;
    let client = reqwest::Client::builder()
        .user_agent(user_agent)
        .danger_accept_invalid_certs(true)
        .build()?;

    let manifest_resp = client
        .get(&manifest_url)
        .send()
        .await
        .map_err(|e| e.without_url())
        .context("Failed to fetch CNC manifest")?;
    if !manifest_resp.status().is_success() {
        bail!(
            "Failed to fetch CNC manifest, status: {}",
            manifest_resp.status()
        );
    }

    let manifest: StremioManifest = manifest_resp
        .json()
        .await
        .context("Failed to parse CNC manifest JSON")?;

    let tv_catalogs: Vec<StremioCatalog> = manifest
        .catalogs
        .into_iter()
        .filter(|c| c.catalog_type.eq_ignore_ascii_case("tv"))
        .collect();

    if tv_catalogs.is_empty() {
        bail!("No TV catalogs found in the CNC manifest");
    }

    let mut decoded_channels: Vec<DecodedCncChannel> = Vec::new();
    let mut seen: HashSet<(Option<String>, String, String)> = HashSet::new();

    for catalog in tv_catalogs {
        let catalog_url = format!("{addon_base}/catalog/tv/{}.json", catalog.id);
        let resp = match client.get(&catalog_url).send().await {
            Ok(r) => r,
            Err(e) => {
                log::log(format!(
                    "Failed to fetch CNC catalog '{}': {}",
                    catalog.id,
                    e.without_url()
                ));
                continue;
            }
        };

        if !resp.status().is_success() {
            log::log(format!(
                "CNC catalog '{}' returned status {}",
                catalog.id,
                resp.status()
            ));
            continue;
        }

        let parsed: StremioCatalogResponse = match resp.json().await {
            Ok(p) => p,
            Err(e) => {
                log::log(format!("Failed to parse CNC catalog '{}': {e}", catalog.id));
                continue;
            }
        };

        for meta in parsed.metas {
            if let Some(ch) = decode_cnc_payload(
                &meta.id,
                meta.name.as_deref(),
                meta.poster.as_deref(),
                catalog.name.as_deref(),
            ) {
                let key = (ch.group.clone(), ch.name.clone(), ch.url.clone());
                if seen.insert(key) {
                    decoded_channels.push(ch);
                }
            }
        }
    }

    if decoded_channels.is_empty() {
        bail!("No playable channels were found in the CNC manifest");
    }

    let mut conn = sql::get_conn()?;
    let mut channel_preserve: Vec<ChannelPreserve> = Vec::new();
    let mut counts_before: HashMap<u8, usize> = HashMap::new();
    let tx = conn.transaction()?;

    if wipe {
        let source_id = source.id.context("no source id")?;
        counts_before = sql::count_channels_by_media_type(&tx, source_id)?;
        channel_preserve = sql::get_preserve(&tx, source_id).unwrap_or_default();
        sql::wipe(&tx, source_id)?;
    } else {
        source.id = Some(sql::create_or_find_source_by_name(&tx, &source)?);
    }

    let source_id = source.id.context("no source id")?;
    let mut groups: HashMap<String, i64> = HashMap::new();

    for item in decoded_channels {
        let mut channel = Channel {
            id: None,
            name: item.name,
            url: Some(item.url),
            group: item.group,
            image: item.image,
            media_type: media_type::LIVESTREAM,
            source_id: Some(source_id),
            series_id: None,
            group_id: None,
            favorite: false,
            stream_id: None,
            tv_archive: None,
            season_id: None,
            episode_num: None,
            hidden: None,
        };

        set_channel_group_id(&mut groups, &mut channel, &tx, &source_id).unwrap_or_else(|e| {
            log::log(format!(
                "Failed to set group id for channel: {}, Error: {:?}",
                channel.name, e
            ))
        });

        sql::insert_channel(&tx, channel)?;
        if let Some(mut headers) = item.headers {
            headers.channel_id = Some(tx.last_insert_rowid());
            sql::insert_channel_headers(&tx, headers)?;
        }
    }

    let counts_after = sql::count_channels_by_media_type(&tx, source_id)?;
    if counts_after.is_empty() {
        bail!("No channels were inserted from the CNC manifest");
    }
    if wipe {
        check_channel_drop(&counts_before, &counts_after)?;
        sql::restore_preserve(&tx, source_id, channel_preserve)?;
    }

    sql::analyze(&tx)?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    #[test]
    fn normalizes_stremio_and_bare_urls() {
        assert_eq!(
            normalize_manifest_url("stremio://example.com/addon/manifest.json").unwrap(),
            "https://example.com/addon/manifest.json"
        );
        assert_eq!(
            normalize_manifest_url("https://example.com/addon/").unwrap(),
            "https://example.com/addon/manifest.json"
        );
        assert_eq!(
            normalize_manifest_url("example.com/addon").unwrap(),
            "https://example.com/addon/manifest.json"
        );
        assert_eq!(
            derive_addon_base("https://example.com/addon/manifest.json?foo=1"),
            "https://example.com/addon"
        );
    }

    #[test]
    fn decodes_url_safe_unpadded_object_payload() {
        let payload = r#"provider::{"url":"https://stream.example/live.m3u8","title":"News HD","nation":"Bengali","userAgent":"CustomUA/1.0","cookie":"sid=abc","headers":{"Referer":"https://ref.example","Origin":"https://orig.example"},"drmKeys":{"1111":"22223333444455556666777788889999"}}"#;
        let id = format!("cnc:{}", URL_SAFE_NO_PAD.encode(payload));

        let ch = decode_cnc_payload(&id, Some("News HD"), Some("https://img/logo.png"), Some("TV"))
            .expect("should decode");

        assert_eq!(ch.name, "News HD");
        assert_eq!(ch.url, "https://stream.example/live.m3u8");
        assert_eq!(ch.group.as_deref(), Some("Bengali"));
        assert_eq!(ch.image.as_deref(), Some("https://img/logo.png"));

        let headers = ch.headers.expect("headers should be present");
        assert_eq!(headers.user_agent.as_deref(), Some("CustomUA/1.0"));
        assert_eq!(headers.referrer.as_deref(), Some("https://ref.example"));
        assert_eq!(headers.http_origin.as_deref(), Some("https://orig.example"));
        assert_eq!(headers.cookie.as_deref(), Some("sid=abc"));
        assert_eq!(
            headers.clearkey.as_deref(),
            Some("22223333444455556666777788889999")
        );
    }

    #[test]
    fn prefers_non_widevine_stream_from_array() {
        let payload = r#"prov::[{"url":"https://wv.example/stream.mpd","licenseUrl":"https://lic.example"},{"url":"https://hls.example/stream.m3u8","headers":{"Cookie":"k=v"}}]"#;
        let id = format!("cnc:{}", STANDARD_NO_PAD.encode(payload));

        let ch = decode_cnc_payload(&id, Some("Sports 1"), None, Some("Sports"))
            .expect("should decode");

        assert_eq!(ch.url, "https://hls.example/stream.m3u8");
        assert_eq!(ch.group.as_deref(), Some("Sports"));
        assert_eq!(
            ch.headers.as_ref().and_then(|h| h.cookie.as_deref()),
            Some("k=v")
        );
    }
}
