use std::time::Duration;
use tracing::debug;

/// Клиент для загрузки внешних документов (JWKS, rules).
///
/// Конфигурация HTTP-клиента живёт в одном месте. `reqwest::Client` внутри —
/// `Arc`, поэтому клонирование дешёвое: инстанс создаётся один раз в `main`
/// и раздаётся клонами, что даёт общий пул соединений и DNS-кэш.
#[derive(Clone)]
pub struct HttpClient {
    inner: reqwest::Client,
}

#[derive(Debug)]
pub enum ConditionalTextResponse {
    NotModified,
    Modified { body: String, etag: Option<String> },
}

/// Документы конфигурации (JWKS, правила) должны ревалидироваться у источника,
/// а не отдаваться из промежуточного кэша: иначе гейткипер может жить на
/// устаревших данных, считая, что он их обновил.
///
/// Заголовок ставится на конкретный запрос, а не в `default_headers` клиента:
/// тот же `reqwest::Client` проксирует пользовательские запросы, и туда
/// `no-cache` попадать не должен.
const REVALIDATE: &str = "no-cache";

impl HttpClient {
    pub fn new() -> Result<Self, String> {
        let inner = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("gatekeeper/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("failed to create HTTP client: {e}"))?;

        Ok(Self { inner })
    }

    pub fn inner(&self) -> &reqwest::Client {
        &self.inner
    }

    /// Загружает тело ответа как текст.
    ///
    /// `label` попадает в логи и ошибки. URL в текст ошибки не включается,
    /// потому что в query могут быть секреты.
    pub async fn get_text(&self, label: &str, url: &str) -> Result<String, String> {
        let response = self
            .inner
            .get(url)
            .header(reqwest::header::CACHE_CONTROL, REVALIDATE)
            .send()
            .await
            .map_err(http_err(label, "request"))?
            .error_for_status()
            .map_err(http_err(label, "status"))?;

        let status = response.status();

        let body = response.text().await.map_err(http_err(label, "body"))?;

        debug!(
            %status,
            bytes = body.len(),
            source = label,
            "http document fetched"
        );

        Ok(body)
    }

    /// Загружает тело ответа с поддержкой условного GET через ETag.
    pub async fn get_text_conditional(
        &self,
        label: &str,
        url: &str,
        etag: Option<&str>,
    ) -> Result<ConditionalTextResponse, String> {
        let mut request = self
            .inner
            .get(url)
            .header(reqwest::header::CACHE_CONTROL, REVALIDATE);

        if let Some(etag) = etag {
            request = request.header(reqwest::header::IF_NONE_MATCH, etag);
        }

        let response = request.send().await.map_err(http_err(label, "request"))?;

        let status = response.status();

        if status == reqwest::StatusCode::NOT_MODIFIED {
            debug!(
                %status,
                source = label,
                "http document not modified"
            );

            return Ok(ConditionalTextResponse::NotModified);
        }

        let response = response
            .error_for_status()
            .map_err(http_err(label, "status"))?;

        let etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);

        let body = response.text().await.map_err(http_err(label, "body"))?;

        debug!(
            %status,
            bytes = body.len(),
            source = label,
            "http document fetched"
        );

        Ok(ConditionalTextResponse::Modified { body, etag })
    }
}

fn http_err<'a>(label: &'a str, stage: &'static str) -> impl Fn(reqwest::Error) -> String + 'a {
    move |error| format!("{label} {stage} failed: {}", error.without_url())
}
