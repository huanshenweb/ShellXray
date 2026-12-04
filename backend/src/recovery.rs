//! 核心「期望运行但没在运行」时的自愈节奏(纯逻辑，便于测试)。
//!
//! 触发场景：开机后恢复代理、Xray 被 OOM 杀掉 / 崩溃、改设置失败回滚后需要把核心拉回原状态。
//! 节奏：立即 → 5 秒后 → 15 秒后；三次都起不来就放弃，保持直连并把开关置为「关闭」，
//! 绝不无限重启(配置本身有问题时，反复重启只会让路由器一直抖动)。
//!
//! 「起来几秒就崩」的崩溃循环同样要拦住：失败计数不是「拉起成功就清零」，
//! 而是核心**连续稳定运行 `STABLE_SECS` 秒**之后才清零。

use std::time::{Duration, Instant};

/// 第 n 次尝试距上一次尝试至少要隔多久(第一次立即)
const BACKOFF_SECS: [u64; 3] = [0, 5, 15];

/// 核心连续稳定运行多久，才认为「确实恢复了」并清零失败计数
const STABLE_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// 还在退避等待中
    Wait,
    /// 现在发起第 n 次尝试
    Attempt(u32),
    /// 次数用尽，放弃
    GiveUp,
}

#[derive(Debug, Default)]
pub struct RecoveryTracker {
    attempts: u32,
    last_attempt: Option<Instant>,
    /// 核心本轮「连续在运行」的起点；一旦发现不在运行就清空
    stable_since: Option<Instant>,
}

impl RecoveryTracker {
    pub const MAX_ATTEMPTS: u32 = BACKOFF_SECS.len() as u32;

    pub fn next_step(&self, now: Instant) -> Step {
        let idx = self.attempts as usize;
        if idx >= BACKOFF_SECS.len() {
            return Step::GiveUp;
        }
        let wait = Duration::from_secs(BACKOFF_SECS[idx]);
        match self.last_attempt {
            Some(t) if now.saturating_duration_since(t) < wait => Step::Wait,
            _ => Step::Attempt(self.attempts + 1),
        }
    }

    pub fn record_attempt(&mut self, now: Instant) {
        self.attempts += 1;
        self.last_attempt = Some(now);
        self.stable_since = None;
    }

    /// 巡检时核心在运行：连续稳定满 `STABLE_SECS` 才清零失败计数
    pub fn mark_running(&mut self, now: Instant) {
        if self.attempts == 0 {
            self.stable_since = None;
            return;
        }
        match self.stable_since {
            None => self.stable_since = Some(now),
            Some(t) if now.saturating_duration_since(t) >= Duration::from_secs(STABLE_SECS) => {
                self.reset()
            }
            Some(_) => {}
        }
    }

    /// 巡检时核心不在运行：稳定计时作废(失败计数保留，用于判断是不是崩溃循环)
    pub fn mark_not_running(&mut self) {
        self.stable_since = None;
    }

    /// 用户主动关闭代理等「重新开始」的场景：全部清零
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    #[cfg(test)]
    pub fn attempts(&self) -> u32 {
        self.attempts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_attempt_is_immediate_then_backs_off_then_gives_up() {
        let t0 = Instant::now();
        let mut r = RecoveryTracker::default();

        assert_eq!(r.next_step(t0), Step::Attempt(1));
        r.record_attempt(t0);

        // 第 2 次要等 5 秒
        assert_eq!(r.next_step(t0), Step::Wait);
        assert_eq!(r.next_step(t0 + Duration::from_secs(4)), Step::Wait);
        let t1 = t0 + Duration::from_secs(5);
        assert_eq!(r.next_step(t1), Step::Attempt(2));
        r.record_attempt(t1);

        // 第 3 次要再等 15 秒
        assert_eq!(r.next_step(t1 + Duration::from_secs(14)), Step::Wait);
        let t2 = t1 + Duration::from_secs(15);
        assert_eq!(r.next_step(t2), Step::Attempt(3));
        r.record_attempt(t2);

        // 三次用尽：立刻放弃，不再多等
        assert_eq!(r.next_step(t2), Step::GiveUp);
        assert_eq!(r.attempts(), RecoveryTracker::MAX_ATTEMPTS);
    }

    #[test]
    fn reset_starts_over() {
        let t0 = Instant::now();
        let mut r = RecoveryTracker::default();
        r.record_attempt(t0);
        r.record_attempt(t0);
        r.reset();
        assert_eq!(r.attempts(), 0);
        assert_eq!(r.next_step(t0), Step::Attempt(1));
    }

    #[test]
    fn counter_only_clears_after_stable_period() {
        let t0 = Instant::now();
        let mut r = RecoveryTracker::default();
        r.record_attempt(t0);

        // 刚拉起来不算恢复：计数保留
        r.mark_running(t0 + Duration::from_secs(1));
        assert_eq!(r.attempts(), 1);
        // 稳定 59 秒仍不清零
        r.mark_running(t0 + Duration::from_secs(1 + 59));
        assert_eq!(r.attempts(), 1);
        // 满 60 秒才清零
        r.mark_running(t0 + Duration::from_secs(1 + 60));
        assert_eq!(r.attempts(), 0);
    }

    #[test]
    fn crash_loop_is_not_reset_by_short_lived_runs() {
        // 每次都只活 10 秒就崩：绝不能被当成「已恢复」而无限重启
        let t0 = Instant::now();
        let mut r = RecoveryTracker::default();
        let mut now = t0;
        let mut attempts_made = 0;
        for _ in 0..20 {
            match r.next_step(now) {
                Step::Attempt(_) => {
                    r.record_attempt(now);
                    attempts_made += 1;
                    // 拉起后活 10 秒(期间每秒巡检一次)，然后崩溃
                    for s in 1..=10 {
                        r.mark_running(now + Duration::from_secs(s));
                    }
                    r.mark_not_running();
                    now += Duration::from_secs(10);
                }
                Step::Wait => now += Duration::from_secs(1),
                Step::GiveUp => break,
            }
        }
        assert_eq!(attempts_made, RecoveryTracker::MAX_ATTEMPTS);
        assert_eq!(r.next_step(now), Step::GiveUp);
    }

    #[test]
    fn crash_during_stable_window_restarts_the_timer() {
        let t0 = Instant::now();
        let mut r = RecoveryTracker::default();
        r.record_attempt(t0);
        r.mark_running(t0 + Duration::from_secs(1));
        // 稳定到第 50 秒时又掉线，计时作废
        r.mark_not_running();
        r.mark_running(t0 + Duration::from_secs(51));
        r.mark_running(t0 + Duration::from_secs(51 + 59));
        assert_eq!(r.attempts(), 1, "掉线后要重新累计，不能沿用旧的起点");
        r.mark_running(t0 + Duration::from_secs(51 + 60));
        assert_eq!(r.attempts(), 0);
    }
}
