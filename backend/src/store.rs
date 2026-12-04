use crate::models::AppConfig;
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct ConfigStore {
    path: PathBuf,
}

impl ConfigStore {
    pub fn new(data_dir: &Path) -> Self {
        let _ = fs::create_dir_all(data_dir);
        Self {
            path: data_dir.join("config.json"),
        }
    }

    /// 读取配置，同时返回需要告知用户的警告。
    /// - 文件不存在：全新安装，默认配置，无警告；
    /// - 文件存在但读取/解析失败：**先把原文件备份为 `config.json.corrupt`**(只留一份)，再回退默认配置并给出警告。
    ///   以前这里是 `unwrap_or_default()` 静默回退，之后任何一次保存都会把原文件覆盖掉，
    ///   用户的节点 / 订阅 / 密码就这样无声无息地丢了(还会回到「首次设置」状态，局域网里任何设备都能抢先设密码)。
    pub fn load_checked(&self) -> (AppConfig, Option<String>) {
        let raw = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return (AppConfig::default(), None)
            }
            Err(e) => {
                return (
                    AppConfig::default(),
                    Some(format!("读取配置文件 {} 失败: {e}，已使用默认配置", self.path.display())),
                )
            }
        };
        let text = String::from_utf8_lossy(&raw);
        // Windows 记事本保存的 JSON 会带 UTF-8 BOM，serde_json 不认
        let text = text.trim_start_matches('\u{feff}');
        match serde_json::from_str::<AppConfig>(text) {
            Ok(cfg) => (cfg, None),
            Err(e) => {
                let backup = self.path.with_extension("json.corrupt");
                let saved = match fs::copy(&self.path, &backup) {
                    Ok(_) => format!("原文件已备份为 {}", backup.display()),
                    Err(ce) => format!("备份原文件失败: {ce}"),
                };
                (
                    AppConfig::default(),
                    Some(format!(
                        "配置文件 {} 无法解析({e})，{saved}。已回退为默认配置：请重新设置密码并导入节点(或手工修复备份后改回 config.json)",
                        self.path.display()
                    )),
                )
            }
        }
    }

    /// Atomic persistence: write temp -> fsync -> atomic rename (safe on sync UBIFS)
    pub fn save(&self, cfg: &mut AppConfig) -> Result<(), String> {
        cfg.revision = cfg.revision.wrapping_add(1);
        let json = serde_json::to_vec_pretty(cfg)
            .map_err(|e| format!("Failed to serialize config: {e}"))?;

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create config dir: {e}"))?;
        }

        let tmp_path = self.path.with_extension("json.tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| format!("Failed to open temp config: {e}"))?;
            f.write_all(&json)
                .map_err(|e| format!("Failed to write temp config: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("Failed to fsync temp config: {e}"))?;
        }

        fs::rename(&tmp_path, &self.path)
            .map_err(|e| format!("Failed to atomic rename config: {e}"))?;
        Ok(())
    }
}

/// 新密码的迭代轮数。旧版本用 12000 轮，仍可验证(哈希串里记录了轮数)；新设置 / 修改的密码用 60000 轮，
/// 在 Cortex-A53 上单次校验约几十毫秒，既拖慢暴力破解，又不影响正常登录。
const HASH_ROUNDS: u32 = 60_000;

/// Compact salted iterative SHA-256 password hashing (zero C deps, fast on Cortex-A53)
pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let salt_hex = hex::encode(salt);
    let digest = derive_key(&salt, password.as_bytes(), HASH_ROUNDS);
    format!("sx2${}${}${}", HASH_ROUNDS, salt_hex, hex::encode(digest))
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "sx2" {
        return false;
    }
    let rounds: u32 = match parts[1].parse() {
        Ok(r) if r > 0 && r <= 200_000 => r,
        _ => return false,
    };
    let salt = match hex::decode(parts[2]) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let expected = match hex::decode(parts[3]) {
        Ok(d) => d,
        Err(_) => return false,
    };
    let actual = derive_key(&salt, password.as_bytes(), rounds);
    constant_time_eq(&actual, &expected)
}

fn derive_key(salt: &[u8], pass: &[u8], rounds: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(pass);
    let mut cur: [u8; 32] = hasher.finalize().into();
    for i in 0..rounds {
        let mut h = Sha256::new();
        h.update(cur);
        h.update(salt);
        h.update(i.to_le_bytes());
        cur = h.finalize().into();
    }
    cur
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn generate_session_token() -> String {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Masks sensitive credentials in JSON values unless `reveal` is explicitly true
pub fn mask_json_secrets(val: &mut Value) {
    const SECRET_KEYS: &[&str] = &[
        "id",
        "auth",
        "password",
        "publicKey",
        "privateKey",
        "obfsPassword",
        "credential",
    ];
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if SECRET_KEYS.iter().any(|sk| sk.eq_ignore_ascii_case(k)) {
                    if let Value::String(s) = v {
                        if s.len() > 6 {
                            let prefix: String = s.chars().take(3).collect();
                            let suffix: String = s
                                .chars()
                                .rev()
                                .take(2)
                                .collect::<Vec<_>>()
                                .into_iter()
                                .rev()
                                .collect();
                            *s = format!("{prefix}***{suffix}");
                        } else if !s.is_empty() {
                            *s = "******".to_string();
                        }
                    }
                } else {
                    mask_json_secrets(v);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                mask_json_secrets(item);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn scratch_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sx_store_{}_{}_{}",
            std::process::id(),
            name,
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn password_roundtrip_and_old_hashes_still_verify() {
        let h = hash_password("correct horse");
        assert!(h.starts_with("sx2$60000$"), "{h}");
        assert!(verify_password("correct horse", &h));
        assert!(!verify_password("wrong", &h));
        assert!(!verify_password("", &h));

        // 旧版(12000 轮)生成的哈希必须仍能登录，否则升级后用户会被锁在门外
        let salt = [7u8; 16];
        let old = format!(
            "sx2$12000${}${}",
            hex::encode(salt),
            hex::encode(derive_key(&salt, b"legacy", 12_000))
        );
        assert!(verify_password("legacy", &old));
        assert!(!verify_password("legacy2", &old));
    }

    #[test]
    fn malformed_hashes_are_rejected_without_panicking() {
        for bad in [
            "",
            "x",
            "sx2$$$",
            "sx2$abc$00$00",
            "sx2$999999999$00$00",
            "sx1$1$00$00",
            "sx2$12000$zz$zz",
        ] {
            assert!(!verify_password("pw", bad), "{bad}");
        }
    }

    #[test]
    fn corrupt_config_is_backed_up_not_silently_discarded() {
        let dir = scratch_dir("corrupt");
        let store = ConfigStore::new(&dir);
        fs::write(dir.join("config.json"), b"{ this is not json").unwrap();
        let (cfg, warn) = store.load_checked();
        assert!(cfg.password_hash.is_none() && cfg.nodes.is_empty());
        let warn = warn.expect("损坏的配置必须给出警告");
        assert!(warn.contains("config.json.corrupt"), "{warn}");
        assert_eq!(
            fs::read(dir.join("config.json.corrupt")).unwrap(),
            b"{ this is not json"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_config_is_a_clean_first_run() {
        let dir = scratch_dir("fresh");
        let (cfg, warn) = ConfigStore::new(&dir).load_checked();
        assert!(warn.is_none());
        assert!(cfg.password_hash.is_none());
        assert!(!dir.join("config.json.corrupt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_config_without_new_fields_loads_with_defaults_and_keeps_unknown_fields() {
        let dir = scratch_dir("legacy");
        // 旧版本写的配置：没有 mixed_allow_lan / speedtest_* 等字段，还夹带未来版本才有的字段
        let raw = r#"{"schema_version":2,"revision":7,"password_hash":"sx2$12000$aa$bb","proxy_enabled":true,
            "nodes":[{"id":"n1","name":"a","protocol":"vless","address":"1.2.3.4","port":443,"credential":"u","future_field":123}],
            "some_future_setting":true}"#;
        fs::write(dir.join("config.json"), raw).unwrap();
        let (cfg, warn) = ConfigStore::new(&dir).load_checked();
        assert!(warn.is_none(), "{warn:?}");
        assert_eq!(cfg.revision, 7);
        assert!(cfg.proxy_enabled);
        assert!(!cfg.mixed_allow_lan, "新增的安全开关缺省必须是关闭");
        assert_eq!(cfg.speedtest_concurrency, 6);
        assert_eq!(cfg.nodes.len(), 1);
        assert_eq!(
            cfg.nodes[0].extra.get("future_field"),
            Some(&serde_json::json!(123)),
            "节点里的未知字段要原样保留，回滚到旧版本也不丢"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn utf8_bom_is_tolerated() {
        let dir = scratch_dir("bom");
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(br#"{"revision":42}"#);
        fs::write(dir.join("config.json"), bytes).unwrap();
        let (cfg, warn) = ConfigStore::new(&dir).load_checked();
        assert!(warn.is_none(), "{warn:?}");
        assert_eq!(cfg.revision, 42);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_is_atomic_and_roundtrips() {
        let dir = scratch_dir("save");
        let store = ConfigStore::new(&dir);
        let mut cfg = AppConfig::default();
        cfg.password_hash = Some(hash_password("abcdef"));
        store.save(&mut cfg).unwrap();
        assert!(!dir.join("config.json.tmp").exists(), "临时文件不应残留");
        let (loaded, warn) = store.load_checked();
        assert!(warn.is_none());
        assert_eq!(loaded.revision, cfg.revision);
        assert_eq!(loaded.password_hash, cfg.password_hash);
        let _ = fs::remove_dir_all(&dir);
    }
}
