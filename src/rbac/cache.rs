use super::{
    model::RuleSet,
    source::{RulesSource, RulesSourceError, RulesUpdate},
};
use crate::refresh::spawn_every;
use arc_swap::ArcSwapOption;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

/// Снимок правил и ETag, с которым он был получен.
///
/// Правила и ETag лежат раздельно: горячий путь (`get`, вызов на каждый
/// запрос) читает только правила и не платит за клонирование обёртки с ETag.
/// Пара остаётся согласованной, потому что писать в неё может только
/// `refresh`, и только держа `refresh_lock`.
#[derive(Default)]
pub struct RulesCache {
    rules: ArcSwapOption<RuleSet>,
    etag: ArcSwapOption<String>,
    refresh_lock: tokio::sync::Mutex<()>,
}

impl RulesCache {
    pub async fn load<S: RulesSource>(source: &S) -> Result<Self, RulesSourceError> {
        let cache = Self::default();
        refresh(&cache, source).await?;
        Ok(cache)
    }

    pub fn get(&self) -> Option<Arc<RuleSet>> {
        self.rules.load_full()
    }

    pub fn is_loaded(&self) -> bool {
        self.rules.load().is_some()
    }

    pub fn etag(&self) -> Option<String> {
        self.etag.load_full().map(|etag| (*etag).clone())
    }

    /// Только для тестов: в рантайме снимок ставит `refresh` вместе с ETag.
    /// Публичный `set` без версии означал бы, что следующий рефреш пойдёт
    /// без `If-None-Match` и заново скачает тело.
    #[cfg(test)]
    pub fn set(&self, rules: RuleSet) {
        self.set_versioned(rules, None);
    }

    fn set_versioned(&self, rules: RuleSet, etag: Option<String>) {
        self.rules.store(Some(Arc::new(rules)));
        self.etag.store(etag.map(Arc::new));
    }
}

pub async fn refresh<S: RulesSource>(
    cache: &RulesCache,
    source: &S,
) -> Result<(), RulesSourceError> {
    let _guard = cache.refresh_lock.lock().await;

    let started = std::time::Instant::now();
    let current_etag = cache.etag();

    let update = source
        .load(current_etag.as_deref())
        .await
        .inspect_err(|e| {
            warn!(
                error = %e,
                had_snapshot = cache.is_loaded(),
                "rules refresh failed, keeping previous snapshot"
            );
        })?;

    match update {
        RulesUpdate::NotModified => {
            if !cache.is_loaded() {
                return Err(RulesSourceError::NotModifiedWithoutSnapshot);
            }

            if current_etag.is_none() {
                warn!("rules source returned 304 for an unconditional request");
            }

            info!(
                elapsed_ms = started.elapsed().as_millis() as u64,
                "rules unchanged"
            );
        }

        RulesUpdate::Modified { rules, etag } => {
            // 200 означает «вот тело»: применяем его всегда, даже если ETag
            // совпал с прежним. ETag экономит только загрузку тела, а
            // сравнение версий на нашей стороне превращалось в режим, где
            // источник с неизменным ETag никогда не обновлял бы правила.
            let roles = rules.roles.len();
            let endpoints: usize = rules.roles.values().map(Vec::len).sum();
            let public_endpoints = rules.public.len();
            let etag_received = etag.is_some();

            cache.set_versioned(rules, etag);

            info!(
                roles,
                endpoints,
                public_endpoints,
                etag_received,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "rules refreshed"
            );
        }
    }

    Ok(())
}

pub fn spawn_refresh_loop<S>(
    cache: Arc<RulesCache>,
    source: Arc<S>,
    period: Duration,
) -> tokio::task::JoinHandle<()>
where
    S: RulesSource + Send + Sync + 'static,
{
    spawn_every("rules", period, move || {
        let cache = Arc::clone(&cache);
        let source = Arc::clone(&source);

        async move {
            let _ = refresh(&cache, &*source).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::super::model::Endpoint;
    use super::*;
    use axum::http::Method;
    use std::collections::{HashMap, VecDeque};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // ---------- хелперы ----------

    fn rules(role: &str, method: &str, path: &str) -> RuleSet {
        let endpoint = Endpoint::new(method, path).unwrap();

        let mut roles = HashMap::new();
        roles.insert(role.to_string(), vec![endpoint]);

        RuleSet {
            roles,
            public: vec![],
        }
    }

    fn allowed(rs: &RuleSet, role: &str, method: &Method, path: &str) -> bool {
        rs.is_allowed(&[role.to_string()], method, path)
    }

    fn error(message: &str) -> RulesSourceError {
        RulesSourceError::Http(message.to_string())
    }

    fn modified(rules: RuleSet, etag: &str) -> RulesUpdate {
        RulesUpdate::Modified {
            rules,
            etag: Some(etag.to_string()),
        }
    }

    /// Источник без `ETag`: тело есть, валидатора нет.
    fn modified_without_etag(rules: RuleSet) -> RulesUpdate {
        RulesUpdate::Modified { rules, etag: None }
    }

    // ---------- FakeSource ----------

    struct FakeSource {
        queue: Arc<Mutex<VecDeque<Result<RulesUpdate, RulesSourceError>>>>,
        calls: Arc<AtomicUsize>,
        notify: Arc<tokio::sync::Notify>,
        request_etags: Arc<Mutex<Vec<Option<String>>>>,
    }

    impl FakeSource {
        fn new(items: Vec<Result<RulesUpdate, RulesSourceError>>) -> Self {
            Self {
                queue: Arc::new(Mutex::new(VecDeque::from(items))),
                calls: Arc::new(AtomicUsize::new(0)),
                notify: Arc::new(tokio::sync::Notify::new()),
                request_etags: Arc::new(Mutex::new(Vec::new())),
            }
        }

        async fn wait_for_calls(&self, expected: usize) {
            loop {
                let notified = self.notify.notified();

                if self.calls.load(Ordering::SeqCst) >= expected {
                    return;
                }

                notified.await;
            }
        }
    }

    impl Clone for FakeSource {
        fn clone(&self) -> Self {
            Self {
                queue: Arc::clone(&self.queue),
                calls: Arc::clone(&self.calls),
                notify: Arc::clone(&self.notify),
                request_etags: Arc::clone(&self.request_etags),
            }
        }
    }

    impl RulesSource for FakeSource {
        async fn load(&self, etag: Option<&str>) -> Result<RulesUpdate, RulesSourceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.notify.notify_one();

            self.request_etags
                .lock()
                .unwrap()
                .push(etag.map(str::to_owned));

            self.queue
                .lock()
                .unwrap()
                .pop_front()
                .expect("FakeSource: очередь результатов пуста")
        }
    }

    // ---------- RulesCache ----------

    #[test]
    fn new_cache_is_empty() {
        let cache = RulesCache::default();

        assert!(!cache.is_loaded());
        assert!(cache.get().is_none());
    }

    #[test]
    fn default_cache_is_empty() {
        let cache = RulesCache::default();

        assert!(!cache.is_loaded());
        assert!(cache.get().is_none());
    }

    #[test]
    fn set_makes_cache_loaded() {
        let cache = RulesCache::default();
        cache.set(rules("user", "GET", "/a"));

        assert!(cache.is_loaded());

        let snapshot = cache.get().expect("после set должен быть снимок");

        assert!(allowed(&snapshot, "user", &Method::GET, "/a"));
        assert!(!allowed(&snapshot, "user", &Method::GET, "/b"));
    }

    #[test]
    fn get_returns_same_allocation() {
        let cache = RulesCache::default();
        cache.set(rules("user", "GET", "/a"));

        let first = cache.get().unwrap();
        let second = cache.get().unwrap();

        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn set_replaces_snapshot_and_old_holders_keep_old() {
        let cache = RulesCache::default();

        cache.set(rules("user", "GET", "/old"));
        let old = cache.get().unwrap();

        cache.set(rules("user", "GET", "/new"));
        let new = cache.get().unwrap();

        assert!(!Arc::ptr_eq(&old, &new));

        assert!(allowed(&old, "user", &Method::GET, "/old"));
        assert!(!allowed(&old, "user", &Method::GET, "/new"));

        assert!(allowed(&new, "user", &Method::GET, "/new"));
        assert!(!allowed(&new, "user", &Method::GET, "/old"));
    }

    #[test]
    fn concurrent_readers_see_consistent_snapshots() {
        let cache = Arc::new(RulesCache::default());
        cache.set(rules("user", "GET", "/a"));

        let readers: Vec<_> = (0..4)
            .map(|_| {
                let cache = Arc::clone(&cache);

                std::thread::spawn(move || {
                    for _ in 0..1_000 {
                        let snapshot = cache.get().expect("снимок загружен");

                        let a = allowed(&snapshot, "user", &Method::GET, "/a");
                        let b = allowed(&snapshot, "user", &Method::GET, "/b");

                        assert_ne!(a, b);
                    }
                })
            })
            .collect();

        for i in 0..200 {
            let path = if i % 2 == 0 { "/b" } else { "/a" };
            cache.set(rules("user", "GET", path));
        }

        for reader in readers {
            reader.join().unwrap();
        }
    }

    // ---------- refresh ----------

    #[tokio::test]
    async fn refresh_does_not_replace_snapshot_when_not_modified() {
        let cache = RulesCache::default();

        let source = FakeSource::new(vec![
            Ok(modified(rules("user", "GET", "/v1"), "\"v1\"")),
            Ok(RulesUpdate::NotModified),
        ]);

        refresh(&cache, &source).await.unwrap();

        let before = cache.get().unwrap();

        refresh(&cache, &source).await.unwrap();

        let after = cache.get().unwrap();

        assert!(Arc::ptr_eq(&before, &after));

        assert_eq!(
            *source.request_etags.lock().unwrap(),
            vec![None, Some("\"v1\"".into())]
        );
    }

    #[tokio::test]
    async fn refresh_applies_body_when_etag_is_unchanged() {
        let cache = RulesCache::default();

        let source = FakeSource::new(vec![
            Ok(modified(rules("user", "GET", "/v1"), "\"v1\"")),
            Ok(modified(rules("user", "GET", "/different"), "\"v1\"")),
        ]);

        refresh(&cache, &source).await.unwrap();

        let before = cache.get().unwrap();

        refresh(&cache, &source).await.unwrap();

        let after = cache.get().unwrap();

        // 200 — это всегда новое тело, даже если ETag не поменялся:
        // доверять ETag вместо тела нельзя, источник может его не обновлять.
        assert!(!Arc::ptr_eq(&before, &after));
        assert!(allowed(&after, "user", &Method::GET, "/different"));
        assert!(!allowed(&after, "user", &Method::GET, "/v1"));
    }

    #[tokio::test]
    async fn refresh_applies_rules_from_source_without_etag() {
        let cache = RulesCache::default();

        let source = FakeSource::new(vec![
            Ok(modified_without_etag(rules("user", "GET", "/v1"))),
            Ok(modified_without_etag(rules("user", "GET", "/v2"))),
        ]);

        refresh(&cache, &source).await.unwrap();

        assert!(allowed(&cache.get().unwrap(), "user", &Method::GET, "/v1"));
        assert_eq!(cache.etag(), None);

        refresh(&cache, &source).await.unwrap();

        assert!(allowed(&cache.get().unwrap(), "user", &Method::GET, "/v2"));
        assert_eq!(cache.etag(), None);

        // Без ETag условный GET невозможен: оба раза запрос полный.
        assert_eq!(*source.request_etags.lock().unwrap(), vec![None, None]);
    }

    #[tokio::test]
    async fn refresh_publishes_rules_on_success() {
        let cache = RulesCache::default();

        let source = FakeSource::new(vec![Ok(modified(rules("user", "GET", "/a"), "\"v1\""))]);

        assert!(refresh(&cache, &source).await.is_ok());

        assert!(cache.is_loaded());

        let snapshot = cache.get().unwrap();
        assert!(allowed(&snapshot, "user", &Method::GET, "/a"));
        assert_eq!(cache.etag().as_deref(), Some("\"v1\""));
    }

    #[tokio::test]
    async fn refresh_error_on_empty_cache_keeps_it_empty() {
        let cache = RulesCache::default();
        let source = FakeSource::new(vec![Err(error("boom"))]);

        let err = refresh(&cache, &source).await.unwrap_err();

        assert_eq!(err.to_string(), "boom");
        assert!(!cache.is_loaded());
        assert!(cache.get().is_none());
    }

    #[tokio::test]
    async fn refresh_error_keeps_previous_snapshot() {
        let cache = RulesCache::default();
        cache.set(rules("user", "GET", "/old"));

        let before = cache.get().unwrap();

        let source = FakeSource::new(vec![Err(error("boom"))]);

        let err = refresh(&cache, &source).await.unwrap_err();

        assert_eq!(err.to_string(), "boom");

        let after = cache.get().unwrap();

        assert!(Arc::ptr_eq(&before, &after));
        assert!(allowed(&after, "user", &Method::GET, "/old"));
    }

    #[tokio::test]
    async fn refresh_keeps_etag_after_error() {
        let cache = RulesCache::default();

        let source = FakeSource::new(vec![
            Ok(modified(rules("user", "GET", "/v1"), "\"v1\"")),
            Err(error("boom")),
            Ok(RulesUpdate::NotModified),
        ]);

        refresh(&cache, &source).await.unwrap();
        assert!(refresh(&cache, &source).await.is_err());

        // Ошибка не должна сбрасывать ETag: следующий тик обязан
        // спросить источник условно, тем же валидатором.
        assert_eq!(cache.etag().as_deref(), Some("\"v1\""));

        refresh(&cache, &source).await.unwrap();

        assert_eq!(
            *source.request_etags.lock().unwrap(),
            vec![None, Some("\"v1\"".into()), Some("\"v1\"".into())]
        );
    }

    #[tokio::test]
    async fn set_resets_etag() {
        let cache = RulesCache::default();

        let source = FakeSource::new(vec![Ok(modified(rules("user", "GET", "/v1"), "\"v1\""))]);

        refresh(&cache, &source).await.unwrap();
        assert!(cache.etag().is_some());

        cache.set(rules("user", "GET", "/manual"));

        // Снимок, положенный снаружи, не связан с версией источника:
        // следующий рефреш обязан быть полным.
        assert_eq!(cache.etag(), None);
        assert!(allowed(
            &cache.get().unwrap(),
            "user",
            &Method::GET,
            "/manual"
        ));
    }

    #[tokio::test]
    async fn refresh_replaces_previous_snapshot() {
        let cache = RulesCache::default();

        let source = FakeSource::new(vec![
            Ok(modified(rules("user", "GET", "/v1"), "\"v1\"")),
            Ok(modified(rules("user", "GET", "/v2"), "\"v2\"")),
        ]);

        refresh(&cache, &source).await.unwrap();
        refresh(&cache, &source).await.unwrap();

        let snapshot = cache.get().unwrap();

        assert!(allowed(&snapshot, "user", &Method::GET, "/v2"));
        assert!(!allowed(&snapshot, "user", &Method::GET, "/v1"));
        assert_eq!(cache.etag().as_deref(), Some("\"v2\""));
    }

    #[tokio::test]
    async fn refresh_recovers_after_error() {
        let cache = RulesCache::default();

        let source = FakeSource::new(vec![
            Err(error("temporary")),
            Ok(modified(rules("user", "GET", "/a"), "\"v1\"")),
        ]);

        assert!(refresh(&cache, &source).await.is_err());
        assert!(!cache.is_loaded());

        assert!(refresh(&cache, &source).await.is_ok());
        assert!(cache.is_loaded());
    }

    #[tokio::test]
    async fn load_returns_ready_cache() {
        let source = FakeSource::new(vec![Ok(modified(rules("user", "GET", "/a"), "\"v1\""))]);

        let cache = RulesCache::load(&source).await.unwrap();

        assert!(cache.is_loaded());
        assert!(allowed(&cache.get().unwrap(), "user", &Method::GET, "/a"));
    }

    #[tokio::test]
    async fn load_returns_error_instead_of_empty_cache() {
        let source = FakeSource::new(vec![Err(error("boom"))]);

        let err = RulesCache::load(&source)
            .await
            .err()
            .expect("load should return an error");

        assert_eq!(err.to_string(), "boom");
    }

    #[tokio::test]
    async fn refresh_returns_error_when_not_modified_without_snapshot() {
        let cache = RulesCache::default();
        let source = FakeSource::new(vec![Ok(RulesUpdate::NotModified)]);

        let err = refresh(&cache, &source).await.unwrap_err();

        assert!(matches!(err, RulesSourceError::NotModifiedWithoutSnapshot));
        assert!(!cache.is_loaded());
    }

    #[tokio::test(start_paused = true)]
    async fn refresh_loop_updates_rules_and_keeps_snapshot_on_error() {
        use tokio::time::advance;

        let cache = Arc::new(RulesCache::default());
        let period = Duration::from_secs(10);

        let source = FakeSource::new(vec![
            Ok(modified(rules("user", "GET", "/v1"), "\"v1\"")),
            Ok(modified(rules("user", "GET", "/v2"), "\"v2\"")),
            Err(error("source unavailable")),
        ]);

        // Начальная загрузка: v1.
        refresh(&cache, &source).await.unwrap();

        let snapshot = cache.get().unwrap();
        assert!(allowed(&snapshot, "user", &Method::GET, "/v1"));

        let task = spawn_refresh_loop(Arc::clone(&cache), Arc::new(source.clone()), period);

        tokio::task::yield_now().await;

        // Первое обновление: v2.
        advance(period).await;
        source.wait_for_calls(2).await;

        let snapshot = cache.get().unwrap();

        assert!(allowed(&snapshot, "user", &Method::GET, "/v2"));
        assert!(!allowed(&snapshot, "user", &Method::GET, "/v1"));

        // Второе обновление завершится ошибкой.
        advance(period).await;
        source.wait_for_calls(3).await;

        let snapshot = cache.get().unwrap();

        assert!(allowed(&snapshot, "user", &Method::GET, "/v2"));
        assert!(!allowed(&snapshot, "user", &Method::GET, "/v1"));

        task.abort();
    }
}
