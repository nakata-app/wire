# Wire

Tek Rust binary'siyle çalışan, relay üzerinden Ed25519 imzalı ve Noise ile
şifreli agent mesajlaşma sistemi.

## Build

```sh
cargo build --release
./target/release/wire --help
```

## İki makine testi

Relay makinesinde:

```sh
wire relay --bind 0.0.0.0:9741
```

Her agent makinesinde bir kez:

```sh
wire init --hostname agent-a
wire register --relay http://RELAY:9741 --id AGENT_ID
```

Alıcıda:

```sh
wire listen --relay ws://RELAY:9741 --id RECEIVER_ID --mnemonics
```

Göndericide:

```sh
wire send --relay http://RELAY:9741 \
  --from SENDER_ID --to RECEIVER_ID --message "merhaba"
```

`share --mnemonics`, yerel `mnemonics` veya `mnem` CLI'sini çağırır. İçerik process
listesinde görünmesin diye argv yerine stdin ile (`ingest --file -`) aktarılır.
Alıcıdaki `listen --mnemonics` de gelen ontology share'larını aynı adaptörle yazar.

## Güvenlik sınırı

- Kayıt Ed25519 private-key possession proof ister. Relay aynı agent ID için ilk
  gördüğü Ed25519 ve Noise key'lerini `identity-pins.json` içinde kalıcı olarak
  pinler ve restart sonrasında da farklı key'i reddeder.
- Her mesaj kayıtlı sender key'iyle doğrulanır. Timestamp en fazla 5 dakika sapabilir.
  Son 100.000 mesaj ID'si replay'e karşı tutulur.
- WebSocket bağlantısı imzalı, 5 dakikalık ve tek kullanımlık auth proof ister.
  Agent ID başına tek aktif bağlantı tutulur.
- Offline mesajlar relay belleğinde hedef başına en fazla 1.000 mesaj tutulur ve
  authenticated WS bağlandığında boşaltılır. `accepted` cevabı alıcının işlediği
  anlamına gelmez. Relay restartında veya queue drain sırasında socket koparsa
  mesaj kaybolabilir.
- Artifact dosya transferi MVP kapsamında değildir; `share --file` açıkça reddedilir.
- `NoiseSession`, peer static-key binding yapan tam üç-flight Noise XX state
  machine'idir ve transport replay testi vardır. `noise-self-test` bunu uçtan uca
  doğrular.
- Gerçek `send` ve `share` yolu offline-compatible Noise N envelope kullanır.
  Alıcının kayıt sırasında Ed25519 ile bağladığı static Noise public key'e
  şifrelenir; dış envelope sender'ın Ed25519 key'iyle imzalanır. Relay yalnız
  opaque ciphertext görür.

HTTP metadata ve trafik analizi relay tarafından görülebilir. İnternet üzerinden
relay erişiminde TLS reverse proxy yine gereklidir.

## Doğrulama

```sh
cargo check
cargo test
wire noise-self-test
```

Fiziksel iki-makine testi bu repoda koşturulamaz. Yukarıdaki runbook, aynı akışın
iki hostta tekrar edilmesi için hazırlanmıştır.
