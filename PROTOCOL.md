# Flowplan push relay – protocol v1

The relay (the official one is `https://push.flowplan.org`, which apps and
instances use by default) is the only party that holds
Flowplan's APNs key and Firebase credentials. Instances – the operator's own
and anyone's self-hosted ones – send through it without any credentials of
their own. Content is end-to-end encrypted between instance and device: the
relay, Apple and Google only see ciphertext.

## Parties

- **App**: the Flowplan iOS/Android app (bundle `app.flowplan.mobile`).
- **Instance**: a Flowplan server (any origin, e.g. `https://app.flowplan.org`).
- **Relay**: this service.

## 1. Instance identity

Every instance has an Ed25519 key pair, created on first use and stored in its
database. The public key is published at

```
GET {instance}/.well-known/flowplan-push
→ 200 application/json
{ "version": 1, "keys": [{ "id": "<kid>", "alg": "Ed25519", "publicKey": "<base64url, 32 bytes>" }] }
```

Several keys may be listed (rotation). The relay fetches this document over
HTTPS only (http only for `localhost` in development), follows no redirects to
other origins, caches it for at most 1 hour and re-fetches on an unknown `kid`
(at most once per minute per origin). SSRF rules: no private, loopback,
link-local or reserved addresses unless the relay runs with
`ALLOW_PRIVATE_INSTANCES=true` (development/self-hosted relay only).

## 2. Registering a device (app → relay)

```
POST {relay}/v1/devices
Content-Type: application/json
{
  "platform": "ios" | "android",
  "token": "<APNs device token (hex) | FCM registration token>",
  "environment": "production" | "sandbox",      // iOS only; TestFlight/App Store = production
  "bundleId": "app.flowplan.mobile",
  "instance": "https://app.flowplan.org"        // origin only: scheme://host[:port]
}
→ 201 { "relayToken": "<opaque string>", "expiresAt": "<ISO>" }
```

- One registration per (device token, instance). Registering again returns a
  fresh relay token and invalidates the old one for that pair.
- The relay stores device tokens encrypted at rest (AES-256-GCM with
  `RELAY_STORAGE_KEY`). The relay token is an opaque random id (≥ 128 bit,
  base64url) mapped to the record; it carries no device data.
- Relay tokens expire after 180 days without use; every successful send
  extends them. The app re-registers at least every 30 days and whenever the
  APNs/FCM token changes.
- `bundleId` must be on the relay's allow list (`ALLOWED_BUNDLE_IDS`).
- Rate limit: 30 registrations per IP and hour.

```
DELETE {relay}/v1/devices/{relayToken}      → 204   (sign-out, app removed from an instance)
```

Live Activities (iOS): the app registers an activity's push token the same
way with `"platform": "ios-liveactivity"` and gets a separate relay token.

Widget push updates (iOS 26 WidgetKit, §6.11): the app registers the widget
push token it gets from WidgetKit with `"platform": "ios-widgets"` and gets
a separate relay token.

## 3. Sending (instance → relay)

```
POST {relay}/v1/send
Content-Type: application/json
Flowplan-Instance: https://app.flowplan.org
Flowplan-Signature: kid=<kid>, ts=<unix seconds>, sig=<base64url Ed25519 signature>
{ "messages": [ Message, … ] }     // 1–100 messages
```

The signature covers the UTF-8 bytes of
`"flowplan-push-v1\n" + instance + "\n" + ts + "\n" + sha256_hex(body)`.
The relay rejects `ts` older/newer than 5 minutes, unknown keys after one
re-fetch, and any message whose relay token was registered for a different
instance (→ status `forbidden`, the token is not revealed to exist).

```
Message = {
  "to": "<relayToken>",
  "type": "alert" | "background" | "liveactivity" | "widgets" | "call_end",   // widgets: §6.11, call_end: §6.13
  "payload": "<base64url ciphertext, ≤ 3000 bytes decoded>",   // alert/background
  "category": "task" | "comment" | "default" | null,            // iOS action buttons / Android actions
  "collapseId": "<≤ 64 chars>" | null,                           // replaces an earlier notification
  "badge": <0–9999> | null,
  "priority": "high" | "normal",
  "ttl": <seconds, ≤ 2419200>,
  "liveActivity": {                                             // only for type liveactivity
     "event": "update" | "end",
     "contentState": { … },        // plain JSON, ≤ 2 KB – rendered by the system, cannot be encrypted
     "staleDate": <unix> | null,
     "dismissalDate": <unix> | null
  } | null
}
→ 200 { "results": [ { "status": "ok" | "gone" | "forbidden" | "invalid" | "rate_limited" | "error", "retryAfter": <s>? } ] }
```

Results are in message order. `gone` means the device is no longer reachable
(APNs 410/BadDeviceToken, FCM UNREGISTERED): the instance deletes the device.
Rate limits per instance origin: 600 messages per minute, burst 100
(`rate_limited` with `retryAfter`). The relay never logs payloads or device
tokens.

### What reaches Apple / Google

- **iOS alert**: `aps: { alert: { title: "Flowplan", body: <localized "New notification"> }, mutable-content: 1, category, thread-id: collapseId, badge, sound: "default" }`, plus `fp: <payload>`, `apns-collapse-id`, `apns-priority`, `apns-expiration`. The Notification Service Extension decrypts `fp` and replaces title/body/userInfo. If decryption fails the placeholder stays.
- **iOS background**: `aps: { content-available: 1 }`, `fp: <payload>`, push type background, priority 5.
- **iOS liveactivity**: push type liveactivity, topic `<bundleId>.push-type.liveactivity`, `aps: { timestamp, event, content-state, stale-date, dismissal-date }`.
- **iOS widgets**: push type widgets, topic `<bundleId>.push-type.widgets`, priority 5, `apns-expiration` from `ttl`, no collapse id, `aps: { content-changed: true }` and nothing else (§6.11).
- **Android**: FCM data-only message `{ fp: <payload>, category, collapseId, badge }`, `android.priority: high|normal`, `collapse_key`, `ttl`. The app's messaging service decrypts and shows the notification itself.

## 4. End-to-end encryption

- The app creates an X25519 key pair per (installation, instance) and keeps
  the private key in the Keychain (iOS, access group shared with the
  Notification Service Extension, `kSecAttrAccessibleAfterFirstUnlock`) or the
  Android Keystore-protected storage. It sends the public key (base64url,
  32 bytes) to the instance together with the relay token when registering
  the device with the instance (instance API, not the relay).
- Encrypting (instance), per message:
  1. ephemeral X25519 key pair `e`;
  2. `shared = X25519(e.private, device.public)`;
  3. `key = HKDF-SHA256(ikm = shared, salt = e.public || device.public, info = "flowplan-push-v1", L = 32)`;
  4. `nonce` = 12 random bytes;
  5. `ct = AES-256-GCM(key, nonce, plaintext, aad = "flowplan-push-v1")`;
  6. `payload = base64url( 0x01 || e.public (32) || nonce (12) || ct||tag )`.
- Plaintext JSON:
  `{ "title": string, "body": string, "url": string|null, "id": string, "category": string|null, "data": object|null, "sentAt": unix }`
  (`id` = notification id for the action buttons; `url` must be on the instance's origin – the app checks).
- Decryption failure → placeholder notification ("New notification"), never a crash.

## 5. Fallback and migration

Instances keep sending through Expo to devices that registered an Expo push
token only (older app versions). A device registered with a relay token is
sent through the relay; if the relay answers `gone` the device is removed. An
instance can disable the relay (`PUSH_RELAY=off`) or point to another relay
(`PUSH_RELAY_URL`).

## 6. Amendments (v1.1, binding)

Decided after the first relay implementation; all three sides implement these.

1. **Payload size**: `payload` ≤ 2800 bytes decoded (keeps the final APNs/FCM
   message under 4096 bytes). Instances shorten `body` before encrypting.
2. **Registration rate**: 120 registrations per IP and hour (IPv6 per /64).
3. **`forbidden`** is answered for unknown, expired and other-instance tokens
   alike. Instances treat `forbidden` like `gone` and drop the device's relay
   registration.
4. **Android**: the FCM data message also carries `type: "alert" | "background"`.
5. **Replay**: the send body carries a random top-level `requestId`
   (base64url, 16 bytes). The relay rejects a repeated `(instance, requestId)`
   within the timestamp window with `409`. Unknown top-level fields are ignored.
6. **HTTP errors** (whole request): 400 invalid body, 401 bad/missing signature
   or unknown key, 403 blocked instance, 409 replayed, 413 too large,
   415 not JSON, 429 rate limited (`Retry-After`), 502 upstream failure,
   503 `relay_paused` (the operator paused all sending, `Retry-After`; treat
   like any transient 5xx and retry later). Registration additionally answers
   403 `ip_blocked` while the operator blocks the client's IP range
   (temporary; the app retries on its next start).
   `Flowplan-Instance` must equal `new URL(x).origin` exactly.
7. **Defaults**: priority `high` for alert, `normal` for background;
   `ttl` 86400.
8. **iOS placeholder**: the relay sends `alert: { "title-loc-key":
   "FP_PUSH_TITLE", "loc-key": "FP_PUSH_BODY" }` (no literal text); the app
   ships these keys in its Localizable.strings (de/en/fr). The Notification
   Service Extension replaces them after decrypting.
9. **Instance binding of ciphertext**: AES-GCM `aad` and HKDF `info` are both
   `"flowplan-push-v1\n" + instance` (the instance origin exactly as in
   `Flowplan-Instance`). The app stores keys per instance and uses that
   instance's origin when decrypting. The app also ignores messages whose
   `sentAt` is older than 7 days and notification `id`s it has already shown
   (remember the last 200).
10. **Notes for the Flowplan app (informational, no wire change)**:
    - `category` (`task` | `comment` | `default`) reaches APNs as
      `aps.category` unchanged and is deliberately *not* one of the app's
      registered category identifiers (`flowplan.task`, `flowplan.comment`,
      `flowplan.read`). Buttons come only from the encrypted plaintext's
      `category`, which the Notification Service Extension (iOS) or the
      messaging service (Android) sets after decrypting; a placeholder the
      extension could not replace therefore never shows buttons without a
      notification id. Android ignores the outer `category`.
    - `liveActivity.contentState` is the app's ActivityKit content state as
      expo-widgets defines it: `{ "name": "<view>", "props": "<the view's props
      as a JSON string>" }` (views `FlowplanFocus`, `FlowplanTimer`). A push
      replaces the whole state, so the instance sends every prop the view
      reads, using the texts the app registered with it (language, time
      zone, labels).
11. **Widget push updates (v1.2, iOS 26 WidgetKit)**. Additive: nothing changes
    for instances and apps that do not use them.
    - *Registration*: `POST /v1/devices` with `"platform": "ios-widgets"` and
      the widget push token from WidgetKit (`WidgetPushHandler`
      `pushTokenDidChange(_:widgets:)` → `WidgetPushInfo`; hex, like an APNs
      device token), `environment` and `bundleId` as for `ios` (the app's
      bundle id, not the widget extension's). The answer is a separate relay
      token that only accepts `type: "widgets"`. Same lifetime, re-registration
      and `DELETE` rules as every other registration.
    - *Sending*: `{ "to": "<widgets relay token>", "type": "widgets", "ttl"?: <s> }`.
      The message carries no content: `payload`, `liveActivity`, `category`,
      `collapseId` and `badge` must be absent or null (else `invalid`);
      `priority` is accepted and ignored. `widgets` to any other token, or any
      other type to a widgets token, is `invalid`. A relay without this
      version answers `invalid` for both the type and the platform, so
      instances and apps can fall back to timeline reloads.
    - *What reaches Apple* (Apple, "Updating widgets with WidgetKit push
      notifications"): `apns-push-type: widgets`,
      `apns-topic: <bundleId>.push-type.widgets`, `apns-priority: 5`,
      `apns-expiration: now + ttl` (`0` when `ttl` is 0, default 86400), no
      `apns-collapse-id`, body `{"aps":{"content-changed":true}}`. WidgetKit
      then reloads the app's timelines (like `reloadAllTimelines()`); the
      widgets fetch their data from the instance themselves. Apple budgets
      these pushes and delivers them opportunistically; broadcast channels
      are not supported.
    - *Rate limit*: at most `WIDGET_PUSHES_PER_HOUR` (default 20) widget
      messages per relay token and hour, as a token bucket (burst = the same
      number). Over the cap the message is `rate_limited` with `retryAfter`
      and does not count against the instance's message budget. Instances
      debounce on their side (at most one per device per 5 minutes is
      recommended) and retry after `retryAfter` only if something changed.
12. **Calls and UnifiedPush (v1.3, flowplan#955)**. Additive: nothing changes
    for instances and apps that do not use them; a relay without this version
    ignores `call` and `voipToken` (unknown fields) and answers `400` for the
    platform `unifiedpush`.
    - *A ring*: an incoming call (Flowplan's `call_ring` notifications) is an
      `alert` with `"call": true`, normally `ttl: 60` and a `collapseId` per
      call. `call` with any other type is `invalid`.
    - *iOS, VoIP*: `POST /v1/devices` with `"platform": "ios"` may carry
      `"voipToken"`, the app's PushKit token (hex, like the device token,
      stored encrypted with the registration; registering again replaces it,
      without it the registration has none). A ring to such a registration
      goes as a VoIP push: `apns-push-type: voip`,
      `apns-topic: <bundleId>.voip`, `apns-priority: 10`,
      `apns-expiration: now + ttl`, `apns-collapse-id` from `collapseId`,
      body `{ "fp": <payload>, "call": 1 }` – no `aps`, CallKit rings. The app
      must report a call to CallKit for every VoIP push (Apple's rule), also
      when `fp` does not decrypt. If APNs answers that the VoIP token is
      gone or invalid, the relay drops the VoIP token (the registration
      stays) and sends the ring as an alert. Without a VoIP token a ring is
      an ordinary alert with `aps.interruption-level: "time-sensitive"`.
      Other alerts never use the VoIP token.
    - *Android (FCM)*: a ring is a data message with `type: "call"` (high
      priority, the message's `ttl`).
    - *UnifiedPush*: an Android app without Google services registers with
      `"platform": "unifiedpush"` and the endpoint URL its distributor (ntfy,
      NextPush …) handed it as `token` (https, ≤ 2048 characters, no
      credentials or fragment; `http://localhost` only for development).
      `environment` is ignored. Sending works as for Android: the relay
      POSTs `{ "fp", "type": "alert" | "background" | "call", "category"?,
      "collapseId"?, "badge"? }` (JSON, strings, < 4096 bytes) to the endpoint
      with the headers `TTL` (the message's ttl), `Urgency` (`high` |
      `normal`, from `priority`) and `Topic` (the `collapseId` when it is at
      most 32 base64url characters). The request goes only to public
      addresses (all DNS answers checked, the connection pinned to one; no
      redirects; 8 s timeout). The distributor's answer: 2xx `ok`, 404/410
      `gone` (the registration is deleted), 400/413 `invalid`, 429/5xx one
      retry, then `error`. An endpoint on a private address, or not https,
      is `invalid` (the registration stays). Operators can switch UnifiedPush
      off (`UNIFIEDPUSH=off`): registrations are then refused with `400`.
13. **End of a ring (v1.4, flowplan#955)**. Additive: nothing changes for
    instances and apps that do not use it. A relay without this version
    answers `invalid` for the type (the instance must not treat that answer
    to a `call_end` as a reason to drop the device's registration, §6.3 does
    not apply to it).
    - *When*: the instance tells a person's phones that a ring is over – the
      call was answered on another device, declined (on any of their
      devices, or by everyone rung), the caller hung up before anyone
      answered, or the call ended – so they stop ringing at once instead of
      after the ring's `ttl`.
    - *Message*: `{ "to", "type": "call_end", "payload", "collapseId"?,
      "priority"?, "ttl"? }`. `payload` is required and end-to-end encrypted
      like an alert's (§4); its plaintext's `data` is
      `{ "type": "call_end", "call": "<call id>", "context": "<kind>:<id>",
      "reason": "answered" | "declined" | "cancelled" | "ended" }`.
      `category`, `badge` and `liveActivity` must be absent or null, `call`
      absent or false (else `invalid`). Instances use the ring's
      `collapseId` (`call-<call id>`), so a ring still waiting at Apple or
      Google is replaced by its end, and a short `ttl` (60). Default priority
      `high`. `call_end` to a Live Activity or widgets token is `invalid`.
    - *iOS with a VoIP token*: a VoIP push as for a ring (§6.12) –
      `apns-push-type: voip`, topic `<bundleId>.voip`, priority 10,
      `apns-collapse-id` from `collapseId` – with the body
      `{ "fp": <payload>, "call": 1, "ended": 1 }`. Apple's rule holds for it
      too: the app reports the call to CallKit (the ringing call's UUID, which
      CallKit already knows) and reports it ended at once; a call the phone
      already answered is left alone. A VoIP token APNs no longer knows is
      dropped as in §6.12 and the message goes the way below.
    - *iOS without a VoIP token*: a background push (`apns-push-type:
      background`, priority 5, `aps: { "content-available": 1 }`) with
      `fp`, `"call": 1` and `"ended": 1`; never an alert. The app removes the
      ring's notification when iOS lets it run.
    - *Android (FCM)*: a data message with `type: "call_end"` (and
      `collapseId`), priority from the message (default high).
    - *UnifiedPush*: the same JSON body with `type: "call_end"`, `Urgency`
      from the priority, `Topic` from the `collapseId` as in §6.12.
