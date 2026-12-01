#![doc = include_str!("../readme.md")]
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, KeyInit};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use hkdf::Hkdf;
use http::{StatusCode, Uri, header};
use p256::ecdsa::signature::Signer;
use p256::elliptic_curve::Generate;
use p256::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

pub use http;

/// The largest payload [`Client::request`] accepts: what fits in the 4096
/// byte record every push service must accept, after the 86 byte header,
/// the padding delimiter and the 16 byte tag.
pub const MAX_PAYLOAD: usize = 4096 - HEADER_LEN - 1 - 16;

const HEADER_LEN: usize = 16 + 4 + 1 + 65; // salt, record size, key length, key
const JWT_VALIDITY: Duration = Duration::from_secs(12 * 3600);

/// Errors from this crate.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("invalid VAPID key")]
    InvalidKey,
    #[error("invalid VAPID subscriber {0:?}: must be an https: URL or a mailto: address")]
    InvalidSubscriber(String),
    #[error("invalid subscription: {0}")]
    InvalidSubscription(&'static str),
    #[error("invalid topic {0:?}: must be up to 32 characters of [A-Za-z0-9_-]")]
    InvalidTopic(String),
    #[error("payload of {0} bytes is larger than the limit of {MAX_PAYLOAD}")]
    PayloadTooLarge(usize),
    #[error("message cannot be decrypted")]
    Decrypt,
    #[error("push service answered {status}{}", colon(.message))]
    Rejected { status: StatusCode, message: String },
}

fn colon(s: &str) -> String {
    if s.is_empty() {
        String::new()
    } else {
        format!(": {s}")
    }
}

impl Error {
    /// Whether the subscription will never work again and should be
    /// forgotten: the push service says it is gone (404 or 410), or it is
    /// malformed.
    pub fn is_permanent(&self) -> bool {
        match self {
            Error::InvalidSubscription(_) => true,
            Error::Rejected { status, .. } => {
                matches!(*status, StatusCode::NOT_FOUND | StatusCode::GONE)
            }
            _ => false,
        }
    }
}

/// Decodes any base64: standard or URL safe, with or without padding.
fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let s: String = s
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    B64URL.decode(s).ok()
}

/// The application server's key pair (RFC 8292). Generate it once and keep
/// it: subscriptions are tied to its public key.
///
/// ```
/// let key = webpush::VapidKey::generate();
/// let loaded: webpush::VapidKey = key.to_base64().parse()?;
/// assert_eq!(loaded.public_key(), key.public_key());
/// # Ok::<(), webpush::Error>(())
/// ```
#[derive(Debug, Clone)]
pub struct VapidKey {
    secret: SecretKey,
    public: String,
}

impl VapidKey {
    pub fn generate() -> VapidKey {
        VapidKey::new(SecretKey::generate())
    }

    fn new(secret: SecretKey) -> VapidKey {
        let public = B64URL.encode(secret.public_key().to_sec1_bytes());
        VapidKey { secret, public }
    }

    /// The private key, as unpadded URL safe base64. Keep it secret.
    pub fn to_base64(&self) -> String {
        B64URL.encode(self.secret.to_bytes())
    }

    /// The public key, for the browser's `pushManager.subscribe` as the
    /// `applicationServerKey`.
    pub fn public_key(&self) -> &str {
        &self.public
    }
}

/// Parses [`VapidKey::to_base64`], or any other base64 flavor.
impl FromStr for VapidKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<VapidKey, Error> {
        decode_base64(s.trim())
            .and_then(|b| SecretKey::from_slice(&b).ok())
            .map(VapidKey::new)
            .ok_or(Error::InvalidKey)
    }
}

/// A browser's push subscription, as `PushSubscription.toJSON()` gives it.
/// The endpoint is a capability URL, so keep it out of logs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Subscription {
    pub endpoint: String,
    pub keys: Keys,
}

/// The base64 keys of a [`Subscription`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Keys {
    pub p256dh: String,
    pub auth: String,
}

/// A decoded subscription.
struct Target {
    endpoint: Uri,
    ua_public: PublicKey,
    auth: [u8; 16],
}

impl Subscription {
    /// Checks a subscription received from a browser. [`Client::request`]
    /// does the same, but also allows `http` endpoints, for testing.
    pub fn validate(&self) -> Result<(), Error> {
        if self.target()?.endpoint.scheme_str() != Some("https") {
            return Err(Error::InvalidSubscription("endpoint is not https"));
        }
        Ok(())
    }

    fn target(&self) -> Result<Target, Error> {
        let endpoint = Uri::try_from(&self.endpoint)
            .ok()
            .filter(|u| matches!(u.scheme_str(), Some("https" | "http")) && u.host().is_some())
            .ok_or(Error::InvalidSubscription("endpoint is not an http URL"))?;
        let ua_public = decode_base64(&self.keys.p256dh)
            .and_then(|b| PublicKey::from_sec1_bytes(&b).ok())
            .ok_or(Error::InvalidSubscription(
                "p256dh is not a P-256 public key",
            ))?;
        let auth = decode_base64(&self.keys.auth)
            .and_then(|b| b.try_into().ok())
            .ok_or(Error::InvalidSubscription("auth is not 16 bytes"))?;
        Ok(Target {
            endpoint,
            ua_public,
            auth,
        })
    }
}

/// The content encryption key and nonce (RFC 8291, section 3.4).
fn derive_keys(
    secret: &SecretKey,
    peer: &PublicKey,
    auth: &[u8],
    ua_public: &[u8],
    as_public: &[u8],
    salt: &[u8],
) -> ([u8; 16], [u8; 12]) {
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    let info = [b"WebPush: info\0", ua_public, as_public].concat();
    let mut ikm = [0u8; 32];
    Hkdf::<Sha256>::new(Some(auth), shared.raw_secret_bytes())
        .expand(&info, &mut ikm)
        .unwrap();
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let (mut cek, mut nonce) = ([0u8; 16], [0u8; 12]);
    hk.expand(b"Content-Encoding: aes128gcm\0", &mut cek)
        .unwrap();
    hk.expand(b"Content-Encoding: nonce\0", &mut nonce).unwrap();
    (cek, nonce)
}

/// Encrypts payload as a single record aes128gcm body.
fn encrypt(t: &Target, payload: &[u8], as_secret: &SecretKey, salt: [u8; 16]) -> Vec<u8> {
    let as_public = as_secret.public_key().to_sec1_bytes();
    let ua_public = t.ua_public.to_sec1_bytes();
    let (cek, nonce) = derive_keys(
        as_secret,
        &t.ua_public,
        &t.auth,
        &ua_public,
        &as_public,
        &salt,
    );
    let plain = [payload, &[2]].concat(); // the last record's delimiter, no padding
    let sealed = Aes128Gcm::new(&cek.into())
        .encrypt(&nonce.into(), plain.as_slice())
        .unwrap();
    let record_size = 4096u32.to_be_bytes();
    let key_len = [as_public.len() as u8];
    [&salt[..], &record_size, &key_len, &as_public, &sealed].concat()
}

/// The browser's side of a subscription, for tests: it makes subscriptions
/// and decrypts what is sent to them.
///
/// ```
/// let browser = webpush::UserAgent::generate();
/// let sub = browser.subscription("https://push.example/abc");
/// assert!(sub.validate().is_ok());
/// ```
#[derive(Debug, Clone)]
pub struct UserAgent {
    secret: SecretKey,
    auth: [u8; 16],
}

impl UserAgent {
    pub fn generate() -> UserAgent {
        UserAgent {
            secret: SecretKey::generate(),
            auth: <[u8; 16]>::generate(),
        }
    }

    pub fn subscription(&self, endpoint: impl Into<String>) -> Subscription {
        Subscription {
            endpoint: endpoint.into(),
            keys: Keys {
                p256dh: B64URL.encode(self.secret.public_key().to_sec1_bytes()),
                auth: B64URL.encode(self.auth),
            },
        }
    }

    /// Decrypts a single record aes128gcm body.
    pub fn decrypt(&self, body: &[u8]) -> Result<Vec<u8>, Error> {
        let (header, sealed) = body.split_at_checked(HEADER_LEN).ok_or(Error::Decrypt)?;
        let (salt, as_public) = (&header[..16], &header[21..]);
        if header[20] != 65 || sealed.len() > 4096 {
            return Err(Error::Decrypt);
        }
        let as_key = PublicKey::from_sec1_bytes(as_public).map_err(|_| Error::Decrypt)?;
        let ua_public = self.secret.public_key().to_sec1_bytes();
        let (cek, nonce) = derive_keys(
            &self.secret,
            &as_key,
            &self.auth,
            &ua_public,
            as_public,
            salt,
        );
        let mut plain = Aes128Gcm::new(&cek.into())
            .decrypt(&nonce.into(), sealed)
            .map_err(|_| Error::Decrypt)?;
        // The payload is followed by the delimiter 2 and any zero padding.
        match plain.iter().rposition(|&b| b != 0) {
            Some(end) if plain[end] == 2 => {
                plain.truncate(end);
                Ok(plain)
            }
            _ => Err(Error::Decrypt),
        }
    }
}

/// How urgently to deliver a message (RFC 8030, section 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Urgency {
    VeryLow,
    Low,
    Normal,
    High,
}

impl Urgency {
    fn as_str(self) -> &'static str {
        match self {
            Urgency::VeryLow => "very-low",
            Urgency::Low => "low",
            Urgency::Normal => "normal",
            Urgency::High => "high",
        }
    }
}

/// Makes push requests signed with a VAPID key, for any HTTP client to send.
#[derive(Debug, Clone)]
pub struct Client {
    key: VapidKey,
    subscriber: String,
    ttl: Duration,
    urgency: Option<Urgency>,
    topic: Option<String>,
}

impl Client {
    /// The subscriber is how the push service can contact the operator: an
    /// `https:` URL or a `mailto:` address. Apple requires one.
    pub fn new(key: VapidKey, subscriber: impl Into<String>) -> Result<Client, Error> {
        let subscriber = subscriber.into();
        if !(subscriber.starts_with("https:") || subscriber.starts_with("mailto:")) {
            return Err(Error::InvalidSubscriber(subscriber));
        }
        Ok(Client {
            key,
            subscriber,
            ttl: Duration::from_secs(28 * 24 * 3600),
            urgency: None,
            topic: None,
        })
    }

    /// How long the push service holds messages for an offline device.
    /// Defaults to four weeks.
    pub fn with_ttl(mut self, ttl: Duration) -> Client {
        self.ttl = ttl;
        self
    }

    pub fn with_urgency(mut self, urgency: Urgency) -> Client {
        self.urgency = Some(urgency);
        self
    }

    /// An undelivered message is replaced by a newer one with the same topic.
    pub fn with_topic(mut self, topic: impl Into<String>) -> Client {
        self.topic = Some(topic.into());
        self
    }

    pub fn public_key(&self) -> &str {
        self.key.public_key()
    }

    /// The encrypted, signed `POST` that delivers payload to the
    /// subscription. Send it with any HTTP client (preferably one that does
    /// not follow redirects), then pass the response to [`check_response`].
    /// The signature is valid for 12 hours, so make a new one for each
    /// attempt.
    ///
    /// Anyone who knows the endpoint URL can send to the subscription, and
    /// HTTP client errors often include it, so strip it before logging them
    /// (with reqwest, `e.without_url()`).
    pub fn request(
        &self,
        sub: &Subscription,
        payload: &[u8],
    ) -> Result<http::Request<Vec<u8>>, Error> {
        if payload.len() > MAX_PAYLOAD {
            return Err(Error::PayloadTooLarge(payload.len()));
        }
        if let Some(topic) = &self.topic
            && !valid_topic(topic)
        {
            return Err(Error::InvalidTopic(topic.clone()));
        }
        let target = sub.target()?;
        let body = encrypt(
            &target,
            payload,
            &SecretKey::generate(),
            <[u8; 16]>::generate(),
        );
        let mut req = http::Request::post(&target.endpoint)
            .header(
                header::AUTHORIZATION,
                self.authorization(&target.endpoint, SystemTime::now()),
            )
            .header(header::CONTENT_ENCODING, "aes128gcm")
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header("ttl", self.ttl.as_secs());
        if let Some(urgency) = self.urgency {
            req = req.header("urgency", urgency.as_str());
        }
        if let Some(topic) = &self.topic {
            req = req.header("topic", topic);
        }
        Ok(req.body(body).unwrap())
    }

    fn authorization(&self, endpoint: &Uri, now: SystemTime) -> String {
        let exp = (now + JWT_VALIDITY)
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let aud = match (endpoint.scheme_str(), endpoint.host(), endpoint.port_u16()) {
            (Some(s), Some(h), Some(p)) => format!("{s}://{h}:{p}"),
            (Some(s), Some(h), None) => format!("{s}://{h}"),
            _ => unreachable!("target() checked the scheme and host"),
        };
        let claims = serde_json::json!({ "aud": aud, "exp": exp, "sub": self.subscriber });
        let input = format!(
            "{}.{}",
            B64URL.encode(br#"{"typ":"JWT","alg":"ES256"}"#),
            B64URL.encode(claims.to_string()),
        );
        let sig: p256::ecdsa::Signature =
            p256::ecdsa::SigningKey::from(&self.key.secret).sign(input.as_bytes());
        format!(
            "vapid t={input}.{}, k={}",
            B64URL.encode(sig.to_bytes()),
            self.key.public
        )
    }
}

fn valid_topic(topic: &str) -> bool {
    topic.len() <= 32
        && topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Checks the push service's response to a [`Client::request`]. Anything
/// but a success status is [`Error::Rejected`], with the reason the push
/// service gave; if [`Error::is_permanent`], forget the subscription.
pub fn check_response(status: StatusCode, body: &[u8]) -> Result<(), Error> {
    if status.is_success() {
        return Ok(());
    }
    Err(Error::Rejected {
        status,
        message: error_message(body),
    })
}

/// A JSON `message` (Mozilla) or `reason` (Apple), or a plain text body
/// (Google).
fn error_message(body: &[u8]) -> String {
    #[derive(Deserialize)]
    struct Json {
        message: Option<String>,
        reason: Option<String>,
    }
    if let Ok(j) = serde_json::from_slice::<Json>(body) {
        return j.message.or(j.reason).unwrap_or_default();
    }
    match std::str::from_utf8(body).map(str::trim) {
        Ok(s) if !s.starts_with('<') => s.chars().take(1024).collect(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;

    fn b64(s: &str) -> Vec<u8> {
        decode_base64(s).unwrap()
    }

    // RFC 8291, appendix A.
    const PLAINTEXT: &str = "V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24";
    const AS_PRIVATE: &str = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw";
    const UA_PRIVATE: &str = "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94";
    const UA_PUBLIC: &str =
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4";
    const SALT: &str = "DGv6ra1nlYgDCS1FRnbzlw";
    const AUTH: &str = "BTBZMqHH6r4Tts7J_aSIgg";
    const BODY: &str = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN";

    fn rfc_user_agent() -> UserAgent {
        UserAgent {
            secret: SecretKey::from_slice(&b64(UA_PRIVATE)).unwrap(),
            auth: b64(AUTH).try_into().unwrap(),
        }
    }

    fn client() -> Client {
        Client::new(VapidKey::generate(), "mailto:a@example.com").unwrap()
    }

    #[test]
    fn rfc_example() {
        let ua = rfc_user_agent();
        let sub = ua.subscription("https://push.example/");
        assert_eq!(sub.keys.p256dh, UA_PUBLIC);
        let as_secret = SecretKey::from_slice(&b64(AS_PRIVATE)).unwrap();
        let salt = b64(SALT).try_into().unwrap();
        let body = encrypt(&sub.target().unwrap(), &b64(PLAINTEXT), &as_secret, salt);
        assert_eq!(B64URL.encode(&body), BODY);
        assert_eq!(ua.decrypt(&body).unwrap(), b64(PLAINTEXT));
    }

    #[test]
    fn decrypt_rejects_tampering() {
        let ua = rfc_user_agent();
        let body = b64(BODY);
        for i in [0, 20, 50, body.len() - 1] {
            let mut b = body.clone();
            b[i] ^= 1;
            assert!(ua.decrypt(&b).is_err(), "byte {i}");
        }
        assert!(ua.decrypt(&body[..30]).is_err());
        assert!(UserAgent::generate().decrypt(&body).is_err());
    }

    #[test]
    fn payload_size_limits() {
        let ua = UserAgent::generate();
        let sub = ua.subscription("https://x");
        for payload in [&b""[..], b"hello", &[0u8; MAX_PAYLOAD]] {
            let req = client().request(&sub, payload).unwrap();
            assert!(req.body().len() <= 4096);
            assert_eq!(ua.decrypt(req.body()).unwrap(), payload);
        }
        let err = client().request(&sub, &[0; MAX_PAYLOAD + 1]).unwrap_err();
        assert!(matches!(err, Error::PayloadTooLarge(_)));
    }

    #[test]
    fn base64_variants() {
        for s in ["-_8", "+/8", "-_8=", "+/8="] {
            assert_eq!(decode_base64(s).unwrap(), [0xfb, 0xff], "{s}");
        }
        assert!(decode_base64("!").is_none());
    }

    #[test]
    fn vapid_key_round_trips() {
        let k = VapidKey::generate();
        assert_eq!(b64(k.public_key()).len(), 65);
        let parsed: VapidKey = format!(" {}=\n", k.to_base64()).parse().unwrap();
        assert_eq!(parsed.public_key(), k.public_key());
        assert!("junk".parse::<VapidKey>().is_err());
        assert!(B64URL.encode([0; 32]).parse::<VapidKey>().is_err());
        let debug = format!("{k:?}");
        assert!(debug.contains(k.public_key()) && !debug.contains(&k.to_base64()));
    }

    #[test]
    fn subscriptions_are_validated() {
        let good = UserAgent::generate().subscription("https://push.example/x");
        assert!(good.validate().is_ok());
        let json = serde_json::to_string(&good).unwrap();
        let with_extra = json.replacen('{', r#"{"expirationTime":null,"#, 1);
        assert_eq!(
            serde_json::from_str::<Subscription>(&with_extra).unwrap(),
            good
        );

        let bad = |f: &dyn Fn(&mut Subscription)| {
            let mut s = good.clone();
            f(&mut s);
            assert!(s.validate().unwrap_err().is_permanent(), "{s:?}");
        };
        for endpoint in ["http://push.example/x", "nope", "mailto:x@example.com"] {
            bad(&|s| s.endpoint = endpoint.into());
        }
        bad(&|s| s.keys.p256dh = "a".into());
        bad(&|s| s.keys.auth = B64URL.encode([0u8; 15]));
    }

    #[test]
    fn subscriber_and_topic_are_checked() {
        let key = VapidKey::generate();
        assert!(Client::new(key.clone(), "https://example.com").is_ok());
        assert!(Client::new(key.clone(), "mailto:a@example.com").is_ok());
        let err = Client::new(key, "example.com").unwrap_err();
        assert!(matches!(err, Error::InvalidSubscriber(_)));
        assert!(valid_topic("abc-_XYZ09") && valid_topic(&"a".repeat(32)));
        assert!(!valid_topic(&"a".repeat(33)) && !valid_topic("a b") && !valid_topic("a+b"));
        let sub = UserAgent::generate().subscription("https://push.example/");
        let err = client()
            .with_topic("not valid")
            .request(&sub, b"x")
            .unwrap_err();
        assert!(matches!(err, Error::InvalidTopic(_)));
    }

    #[test]
    fn requests_are_encrypted_and_signed() {
        let client = client()
            .with_ttl(Duration::from_secs(60))
            .with_urgency(Urgency::High)
            .with_topic("t1");
        let ua = UserAgent::generate();
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let req = client
            .request(&ua.subscription("https://push.example:8443/x?y"), b"hello")
            .unwrap();

        assert_eq!(req.method(), http::Method::POST);
        assert_eq!(req.uri(), "https://push.example:8443/x?y");
        assert_eq!(ua.decrypt(req.body()).unwrap(), b"hello");
        let h = req.headers();
        assert_eq!(h["content-encoding"], "aes128gcm");
        assert_eq!(h["content-type"], "application/octet-stream");
        assert_eq!(h["ttl"], "60");
        assert_eq!(h["urgency"], "high");
        assert_eq!(h["topic"], "t1");

        // The JWT is signed by the key the browser was given.
        let auth = h["authorization"].to_str().unwrap();
        let (jwt, k) = auth
            .strip_prefix("vapid t=")
            .unwrap()
            .split_once(", k=")
            .unwrap();
        assert_eq!(k, client.public_key());
        let (signed, sig) = jwt.rsplit_once('.').unwrap();
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&b64(k)).unwrap();
        let sig = p256::ecdsa::Signature::from_slice(&b64(sig)).unwrap();
        vk.verify(signed.as_bytes(), &sig).unwrap();
        let (header, claims) = signed.split_once('.').unwrap();
        let header: serde_json::Value = serde_json::from_slice(&b64(header)).unwrap();
        assert_eq!(header["alg"], "ES256");
        let claims: serde_json::Value = serde_json::from_slice(&b64(claims)).unwrap();
        assert_eq!(claims["aud"], "https://push.example:8443");
        assert_eq!(claims["sub"], "mailto:a@example.com");
        let exp = claims["exp"].as_u64().unwrap();
        assert!((before + 12 * 3600..before + 12 * 3600 + 60).contains(&exp));

        let req = self::client()
            .request(&ua.subscription("https://push.example/"), b"x")
            .unwrap();
        assert!(!req.headers().contains_key("urgency") && !req.headers().contains_key("topic"));
    }

    #[test]
    fn responses_are_checked() {
        let check = |status, body: &str| {
            check_response(StatusCode::from_u16(status).unwrap(), body.as_bytes())
        };
        assert!(check(201, "").is_ok());
        let err = check(410, r#"{"reason":"expired"}"#).unwrap_err();
        assert!(err.is_permanent());
        assert_eq!(err.to_string(), "push service answered 410 Gone: expired");
        let err = check(429, " slow down\n").unwrap_err();
        assert!(!err.is_permanent());
        assert_eq!(
            err.to_string(),
            "push service answered 429 Too Many Requests: slow down"
        );
        let err = check(500, "<html>").unwrap_err();
        assert_eq!(
            err.to_string(),
            "push service answered 500 Internal Server Error"
        );
        assert_eq!(error_message(br#"{"message":"m","reason":"r"}"#), "m");
        assert_eq!(error_message(br#"{"other":1}"#), "");
    }
}
