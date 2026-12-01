# webpush

Sends [Web Push] notifications: [VAPID] (RFC 8292) and aes128gcm message
encryption (RFC 8291), built on [RustCrypto]. It makes a plain
`http::Request`, so any HTTP client can send it.

1. Generate a `VapidKey` once and keep it (`to_base64` / `parse`).
2. In the browser, subscribe with its `public_key` and send the subscription
   to the server:

   ```js
   const reg = await navigator.serviceWorker.ready
   const sub = await reg.pushManager.subscribe({
     userVisibleOnly: true,
     applicationServerKey: publicKey,
   })
   await fetch('/subscribe', { method: 'POST', body: JSON.stringify(sub) })
   ```

3. On the server, deserialize it into a `Subscription`, `validate` it and
   store it.
4. Send messages with a `Client`:

```rust,ignore
let client = webpush::Client::new(key, "mailto:ops@example.com")?;
let req = client.request(&sub, br#"{"title":"Hello"}"#)?;

// With reqwest, for example. Its errors include the endpoint URL, which
// lets anyone send to the subscription, so strip it before logging.
let res = http.execute(req.try_into()?).await.map_err(|e| e.without_url())?;
let status = res.status();
let body = res.bytes().await.map_err(|e| e.without_url())?;
match webpush::check_response(status, &body) {
    Err(e) if e.is_permanent() => forget(&sub), // unsubscribed or expired
    result => result?,
}
```

For tests, `UserAgent` plays the browser: it makes subscriptions and decrypts
what was sent to them.

[Web Push]: https://developer.mozilla.org/en-US/docs/Web/API/Push_API
[VAPID]: https://www.rfc-editor.org/rfc/rfc8292
[RustCrypto]: https://github.com/RustCrypto
