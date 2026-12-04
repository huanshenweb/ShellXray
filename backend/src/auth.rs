//! 登录防暴力破解与会话管理。
//!
//! 面板能上传并以 root 身份运行 Xray 二进制，登录口令等价于路由器的 root 权限，
//! 所以必须限制「猜密码」的速度：同一来源 IP 连续失败 5 次后进入冷却，
//! 之后每多失败一次冷却时间翻倍(上限 15 分钟)；登录成功立即清零。
//!
//! 所有时间都通过参数 `now` 传入，便于在单元测试里「快进」。

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// 会话有效期，与 Cookie 的 Max-Age 保持一致
pub const SESSION_TTL: Duration = Duration::from_secs(7 * 86400);
/// 同时存在的会话数上限(超出时淘汰最旧的)，避免会话表在路由器内存里无限增长
const MAX_SESSIONS: usize = 64;

/// 允许免费失败的次数
const FREE_ATTEMPTS: u32 = 5;
const BASE_LOCK_SECS: u64 = 30;
const MAX_LOCK_SECS: u64 = 900;
/// 最多同时追踪的来源 IP 数
const MAX_TRACKED_IPS: usize = 256;
/// 一个 IP 超过这么久没有活动就忘掉它的失败记录
const FORGET_AFTER: Duration = Duration::from_secs(3600);

/// 连续失败 `fails` 次之后应冷却多少秒(0 = 不限制)
pub fn lock_secs_for(fails: u32) -> u64 {
    if fails < FREE_ATTEMPTS {
        return 0;
    }
    let exp = (fails - FREE_ATTEMPTS).min(10);
    (BASE_LOCK_SECS << exp).min(MAX_LOCK_SECS)
}

#[derive(Debug)]
struct Entry {
    fails: u32,
    locked_until: Option<Instant>,
    last: Instant,
}

#[derive(Debug, Default)]
pub struct LoginGuard {
    entries: HashMap<IpAddr, Entry>,
}

impl LoginGuard {
    /// 校验密码之前先问一句：返回 `Err(剩余冷却秒数)` 表示该来源仍在冷却期，应直接拒绝
    pub fn check(&mut self, ip: IpAddr, now: Instant) -> Result<(), u64> {
        self.prune(now);
        if let Some(until) = self.entries.get(&ip).and_then(|e| e.locked_until) {
            if until > now {
                return Err(until.saturating_duration_since(now).as_secs().max(1));
            }
        }
        Ok(())
    }

    pub fn record_failure(&mut self, ip: IpAddr, now: Instant) {
        self.prune(now);
        if self.entries.len() >= MAX_TRACKED_IPS && !self.entries.contains_key(&ip) {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last)
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.entries.remove(&k);
            }
        }
        let e = self.entries.entry(ip).or_insert(Entry {
            fails: 0,
            locked_until: None,
            last: now,
        });
        e.fails = e.fails.saturating_add(1);
        e.last = now;
        let lock = lock_secs_for(e.fails);
        e.locked_until = (lock > 0).then(|| now + Duration::from_secs(lock));
    }

    pub fn record_success(&mut self, ip: IpAddr) {
        self.entries.remove(&ip);
    }

    /// 清理过期记录：仍在冷却中的、或最近有过活动的保留
    fn prune(&mut self, now: Instant) {
        self.entries.retain(|_, e| {
            e.locked_until.map_or(false, |u| u > now)
                || now.saturating_duration_since(e.last) < FORGET_AFTER
        });
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.entries.len()
    }
}

#[derive(Debug, Default)]
pub struct SessionStore {
    map: HashMap<String, Instant>,
}

impl SessionStore {
    pub fn create(&mut self, token: String, now: Instant) {
        self.map
            .retain(|_, t| now.saturating_duration_since(*t) < SESSION_TTL);
        while self.map.len() >= MAX_SESSIONS {
            let oldest = self
                .map
                .iter()
                .min_by_key(|(_, t)| **t)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.map.remove(&k);
                }
                None => break,
            }
        }
        self.map.insert(token, now);
    }

    pub fn is_valid(&mut self, token: &str, now: Instant) -> bool {
        match self.map.get(token) {
            Some(t) if now.saturating_duration_since(*t) < SESSION_TTL => true,
            Some(_) => {
                self.map.remove(token);
                false
            }
            None => false,
        }
    }

    pub fn remove(&mut self, token: &str) {
        self.map.remove(token);
    }

    /// 修改密码后让其余所有会话失效(只保留当前这个)
    pub fn retain_only(&mut self, keep: &str) {
        self.map.retain(|k, _| k == keep);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 168, 31, last])
    }

    #[test]
    fn lock_duration_doubles_and_is_capped() {
        let seq: Vec<u64> = (0..12).map(lock_secs_for).collect();
        assert_eq!(&seq[..5], &[0, 0, 0, 0, 0]);
        assert_eq!(&seq[5..10], &[30, 60, 120, 240, 480]);
        assert_eq!(seq[10], 900);
        assert_eq!(lock_secs_for(u32::MAX), 900);
    }

    #[test]
    fn five_failures_lock_the_source_and_success_resets() {
        let mut g = LoginGuard::default();
        let t0 = Instant::now();
        for _ in 0..4 {
            assert!(g.check(ip(5), t0).is_ok());
            g.record_failure(ip(5), t0);
        }
        // 前 4 次失败不冷却
        assert!(g.check(ip(5), t0).is_ok());
        g.record_failure(ip(5), t0);
        // 第 5 次失败后进入 30 秒冷却
        let wait = g.check(ip(5), t0).unwrap_err();
        assert!((29..=30).contains(&wait), "wait={wait}");
        // 别的设备不受影响
        assert!(g.check(ip(6), t0).is_ok());
        // 冷却期过后可以再试；再失败一次冷却翻倍
        let t1 = t0 + Duration::from_secs(31);
        assert!(g.check(ip(5), t1).is_ok());
        g.record_failure(ip(5), t1);
        let wait = g.check(ip(5), t1).unwrap_err();
        assert!((59..=60).contains(&wait), "wait={wait}");
        // 登录成功后清零
        let t2 = t1 + Duration::from_secs(61);
        assert!(g.check(ip(5), t2).is_ok());
        g.record_success(ip(5));
        g.record_failure(ip(5), t2);
        assert!(g.check(ip(5), t2).is_ok(), "清零后又从头计数");
    }

    #[test]
    fn stale_entries_are_forgotten_and_table_is_bounded() {
        let mut g = LoginGuard::default();
        let t0 = Instant::now();
        g.record_failure(ip(1), t0);
        assert_eq!(g.tracked(), 1);
        // 一小时没活动就忘掉
        let _ = g.check(ip(2), t0 + FORGET_AFTER + Duration::from_secs(1));
        assert_eq!(g.tracked(), 0);

        // 来源 IP 表有上限
        for i in 0..(MAX_TRACKED_IPS + 50) {
            let addr = IpAddr::from([10, 0, (i / 250) as u8, (i % 250) as u8 + 1]);
            g.record_failure(addr, t0 + Duration::from_millis(i as u64));
        }
        assert!(g.tracked() <= MAX_TRACKED_IPS);
    }

    #[test]
    fn sessions_expire_are_bounded_and_can_be_revoked() {
        let mut s = SessionStore::default();
        let t0 = Instant::now();
        s.create("a".into(), t0);
        assert!(s.is_valid("a", t0 + Duration::from_secs(10)));
        assert!(!s.is_valid("nope", t0));
        // 过期
        assert!(!s.is_valid("a", t0 + SESSION_TTL + Duration::from_secs(1)));
        assert_eq!(s.len(), 0, "过期的会话要被清掉");

        // 数量上限：最旧的先被淘汰
        for i in 0..(MAX_SESSIONS + 10) {
            s.create(format!("t{i}"), t0 + Duration::from_secs(i as u64));
        }
        assert_eq!(s.len(), MAX_SESSIONS);
        let now = t0 + Duration::from_secs(1000);
        assert!(!s.is_valid("t0", now), "最旧的应已被淘汰");
        assert!(s.is_valid(&format!("t{}", MAX_SESSIONS + 9), now));

        // 登出 / 改密码后其余会话失效
        s.remove(&format!("t{}", MAX_SESSIONS + 9));
        assert!(!s.is_valid(&format!("t{}", MAX_SESSIONS + 9), now));
        s.retain_only("t20");
        assert_eq!(s.len(), 1);
        assert!(s.is_valid("t20", now));
    }
}
