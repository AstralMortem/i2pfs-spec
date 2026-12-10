# Mutable Content & Naming

---

## The Mutability Problem

A content-addressed system is immutable by construction: change one byte and the root ACI changes. Feeds, software repositories, websites and personal file roots all need a **stable name** whose target can be updated.

I2PFS provides **Mutable Pointers (MPs)**: signed, encrypted DHT records that map a long-term **channel address** to the channel's current root ACI.

```
channel address (Ed25519 public key A, shared with subscribers as i2pfsmp:…)
        │  per long_epoch E (48 h):  A_E = h_E · A   (public derivation)
        ▼
DHT key  KDF("I2PFS v1 mp dht key", A_E ‖ E)  ──►  MP_VALUE record
                                                     ├─ blinded_pub = A_E
                                                     ├─ seq
                                                     ├─ Enc_{k(A,E)}(root ACI)
                                                     └─ Ed25519 signature by a_E
```

| Party | Knows | Can |
|---|---|---|
| DHT routers | The record | Verify the signature and the `dht_key` binding; enforce `seq`. They **cannot** tell which channel it is, link it to other epochs, or read the target. |
| Subscribers | Channel address `A` | Compute this epoch's key, find the record, decrypt the root ACI |
| Owner | Channel private key `a` | Sign updates for any epoch |

---

## Key Blinding

I2PFS uses Ed25519 key blinding, the same construction family used by Tor v3 onion services and by I2P's own encrypted LeaseSets. For channel key pair `(a, A = a·B)` and long epoch `E`:

```
h_E      = KDF64("I2PFS v1 mp blind", A ‖ u32 E)  reduced mod ℓ
A_E      = h_E · A                     public:  anyone who knows A
a_E      = h_E · a  mod ℓ              private: only the owner
prefix_E = KDF("I2PFS v1 mp prefix", hash_prefix(a) ‖ u32 E)
```

`(a_E, prefix_E)` is an Ed25519 expanded secret key whose public key is `A_E`. Signatures under it verify with **standard** Ed25519 against `A_E`. Without knowing `A`, the blinded keys `A_E` and `A_{E+1}` are unlinkable: under the discrete-log assumption they are indistinguishable from independent random keys.

```rust
use curve25519_dalek::{edwards::CompressedEdwardsY, Scalar};
use ed25519_dalek::hazmat::{raw_sign, ExpandedSecretKey};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use sha2::Sha512;

pub struct BlindedKey {
    pub esk: ExpandedSecretKey,
    pub public: VerifyingKey,
}

fn blind_scalar(channel: &VerifyingKey, epoch: u32) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&kdf64("I2PFS v1 mp blind", &[channel.as_bytes(), &epoch.to_le_bytes()]))
}

/// Subscribers and anyone who knows the channel address.
pub fn blind_public(channel: &VerifyingKey, epoch: u32) -> Option<VerifyingKey> {
    let point = CompressedEdwardsY(*channel.as_bytes()).decompress()?;
    VerifyingKey::from_bytes((blind_scalar(channel, epoch) * point).compress().as_bytes()).ok()
}

/// Channel owner only.
pub fn blind_secret(master: &SigningKey, epoch: u32) -> BlindedKey {
    let master_esk = ExpandedSecretKey::from(&master.to_bytes());
    let esk = ExpandedSecretKey {
        scalar: blind_scalar(&master.verifying_key(), epoch) * master_esk.scalar,
        hash_prefix: kdf("I2PFS v1 mp prefix", &[&master_esk.hash_prefix, &epoch.to_le_bytes()]),
    };
    let public = VerifyingKey::from(&esk);
    BlindedKey { esk, public }
}

impl BlindedKey {
    pub fn sign(&self, msg: &[u8]) -> Signature {
        raw_sign::<Sha512>(&self.esk, msg, &self.public)
    }
}
```

!!! warning "v1.0 draft erratum"
    The v1.0 draft signed each epoch key with the master key (`pubkey_binding_proof`) and stored the root ACI in clear. DHT routers could not check the binding without the master key, so any node could overwrite a channel's record with a higher-`seq` record under its own epoch key: subscribers would reject it, but the real record was already gone. Every router storing the record could also read the root ACI. Key blinding lets routers verify ownership (`dht_key` is derived from `A_E`, which signs the record), and the value encryption hides the target. The record is also 41 bytes smaller.

---

## MP_VALUE Record

**218 bytes, fixed.**

```
Offset  Size  Field          Description
──────────────────────────────────────────────────────────────────────
0       1     record_type    0x03
1       1     version        0x01
2       4     epoch          u32 long_epoch E
6       32    dht_key        KDF("I2PFS v1 mp dht key", A_E ‖ E)
38      32    blinded_pub    A_E
70      8     seq            u64, strictly increasing per channel
78      8     timestamp      u64, unix ms
86      4     ttl            u32 s, ≤ 176,400
90      12    nonce          random
102     52    sealed_value   ChaCha20-Poly1305(KDF("I2PFS v1 mp value", A ‖ E), nonce,
                                               aad = dht_key, root_aci[36])
154     64    signature      Ed25519 by (a_E, prefix_E) over bytes 0..154
```

```rust
pub fn build_mp_record(master: &SigningKey, epoch: u32, seq: u64, root: &Aci, now_ms: u64) -> [u8; 218] {
    let bk = blind_secret(master, epoch);
    let channel = master.verifying_key();
    let value_key = kdf("I2PFS v1 mp value", &[channel.as_bytes(), &epoch.to_le_bytes()]);
    let dk = mp_dht_key(&bk.public, epoch);
    let mut nonce = [0u8; 12];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let sealed = ChaCha20Poly1305::new(Key::from_slice(&value_key))
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: root.as_bytes(), aad: &dk })
        .unwrap();

    let mut r = [0u8; 218];
    r[0] = 0x03;
    r[1] = 0x01;
    r[2..6].copy_from_slice(&epoch.to_le_bytes());
    r[6..38].copy_from_slice(&dk);
    r[38..70].copy_from_slice(bk.public.as_bytes());
    r[70..78].copy_from_slice(&seq.to_le_bytes());
    r[78..86].copy_from_slice(&now_ms.to_le_bytes());
    r[86..90].copy_from_slice(&176_400u32.to_le_bytes());
    r[90..102].copy_from_slice(&nonce);
    r[102..154].copy_from_slice(&sealed);
    let sig = bk.sign(&r[..154]);
    r[154..].copy_from_slice(&sig.to_bytes());
    r
}

pub fn mp_dht_key(blinded: &VerifyingKey, epoch: u32) -> [u8; 32] {
    kdf("I2PFS v1 mp dht key", &[blinded.as_bytes(), &epoch.to_le_bytes()])
}
```

---

## Storage Rules (DHT routers)

```rust
/// Router-side check: needs no knowledge of the channel address.
pub fn verify_mp_record(r: &[u8]) -> Option<(u32, [u8; 32], u64)> {
    if r.len() != 218 || r[0] != 0x03 || r[1] != 0x01 {
        return None;
    }
    let epoch = u32::from_le_bytes(r[2..6].try_into().ok()?);
    let dk: [u8; 32] = r[6..38].try_into().ok()?;
    let blinded = VerifyingKey::from_bytes(r[38..70].try_into().ok()?).ok()?;
    if mp_dht_key(&blinded, epoch) != dk {
        return None; // record not owned by the key that addresses it
    }
    let sig = Signature::from_bytes(r[154..].try_into().ok()?);
    blinded.verify_strict(&r[..154], &sig).ok()?;
    Some((epoch, dk, u64::from_le_bytes(r[70..78].try_into().ok()?)))
}
```

A router accepting `PUT_MP` MUST additionally require:

- `epoch ∈ {current, current + 1}` (else `EPOCH_MISMATCH`);
- `ttl ≤ 176,400` and `timestamp` no more than 5 min in the future (else `INVALID_RECORD`);
- `seq` strictly greater than the stored record's `seq` for the same `dht_key`, or no stored record (else `STALE`).

A router keeps **one** record per `dht_key`, the one with the highest `seq`. Because `dht_key` is bound to the signing key, only the channel owner can produce a record that replaces it. Replaying an old record fails the `seq` check, which prevents rollback.

---

## Resolution

```rust
pub async fn resolve(dht: &Dht, channel: &VerifyingKey, now_s: u64) -> Option<(u64, Aci)> {
    let e = long_epoch(now_s);
    let mut best: Option<(u64, Aci)> = None;
    // The current epoch, plus the previous one during the first hour of an epoch.
    let epochs: &[u32] = if now_s % LONG_EPOCH_S < 3_600 { &[e, e - 1] } else { &[e] };
    for &epoch in epochs {
        let key = mp_dht_key(&blind_public(channel, epoch)?, epoch);
        for raw in dht.get_mp(key).await {          // records from several routers
            if let Some((seq, aci)) = open_mp_record(channel, &raw) {
                if best.map_or(true, |(s, _)| seq > s) {
                    best = Some((seq, aci));
                }
            }
        }
    }
    best
}

/// Subscriber: verify, check that the record belongs to *this* channel, decrypt.
pub fn open_mp_record(channel: &VerifyingKey, r: &[u8]) -> Option<(u64, Aci)> {
    let (epoch, dk, seq) = verify_mp_record(r)?;
    if blind_public(channel, epoch)?.as_bytes() != &r[38..70] {
        return None;
    }
    let value_key = kdf("I2PFS v1 mp value", &[channel.as_bytes(), &epoch.to_le_bytes()]);
    let pt = ChaCha20Poly1305::new(Key::from_slice(&value_key))
        .decrypt(Nonce::from_slice(&r[90..102]), Payload { msg: &r[102..154], aad: &dk })
        .ok()?;
    Some((seq, Aci::from_bytes(&pt).ok()?))
}
```

The `GET_MP` lookup does not stop at the first record it finds. It continues until two of the closest routers return the same highest `seq`, or until the k closest have been queried. A stale router therefore cannot hide a newer update on its own. Subscribers SHOULD cache `(channel, seq)` and never accept a lower `seq` than one they have already seen, even across epochs.

---

## Update and Republication

```
publish_pointer(channel_key, new_root_aci):
    seq   ← max(last_local_seq + 1, now_unix_ms)       # monotonic without a network read
    rec_E ← build_mp_record(channel_key, E, seq, new_root_aci)
    PUT_MP(rec_E) to the 8 closest routers to rec_E.dht_key   (from a Client session)
    if within 30 min of the next long_epoch boundary:
        also PUT_MP(build_mp_record(channel_key, E + 1, seq, new_root_aci))
```

Using the current time in milliseconds as a lower bound for `seq` means a publisher does not need to resolve the pointer before updating it. It also behaves correctly across devices that share a channel key, as long as their clocks are roughly right.

**Keeping a channel alive.** Records are stored under per-epoch keys, so they need re-publishing:

| Who | What |
|---|---|
| Owner | Re-PUT the current record every `MP_REPUBLISH_H` (12 h) to cover DHT churn, and PUT a record for `E + 1` before each epoch boundary |
| Owner, offline in advance | MAY sign records for future epochs ahead of time (blinded keys for any epoch are computable offline) and hand them to a helper node |
| Any subscriber or helper | MAY re-PUT any valid record it has resolved. Records authenticate themselves, so re-publishing them requires no trust in the helper |

A channel whose owner and helpers all go offline disappears within one long epoch plus one hour. The content it pointed to persists independently for as long as it has providers.

---

## Anonymity Properties

| Property | Mechanism |
|---|---|
| Channel address never on the wire | Only `A_E` appears in records; `A` is shared out of band |
| Epochs unlinkable without `A` | Blinding factor depends on `A` and `E`; `A_E` values look independent |
| Routers learn no target | Root ACI encrypted under a key derived from `A` |
| Updates are not linked to the publisher's node | `PUT_MP` is sent from a fresh Client session; no node identity is involved |
| Versions are not linked through content | Each version is a new publication with a fresh `content_root_key` |

**Residual risk:** anyone who knows the channel address, which includes every subscriber, can follow the channel across epochs and observe *when* it updates. That is the purpose of a subscription. Channels meant to be private should share their address only with trusted subscribers.
