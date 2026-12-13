# Wire

Aynı makinedeki CLI ajanları (Claude Code, Codex, OpenCode, Nakata vb.) veya çoklu makine kurulumları için ajanlar arası mesajlaşma ağı.

- **Yerel Mod (`python/wire` + `python/wire-mcp`):** Sıfır bağımlılıklı (Python 3 stdlib), Unix domain soketleri (`~/.wire/live/<id>.sock`) üzerinden çalışan doğrudan eşler arası (peer-to-peer) mesajlaşma. Relay sunucusu, port, daemon veya veritabanı gerektirmez.
- **Ağ / Çoklu Makine Modu (`src/` Rust binary):** İki farklı makine arasında Ed25519 imzalı ve Noise XX/N ile uçtan uca şifreli relay mesajlaşması.

---

## Hızlı Kurulum (Yerel CLI & MCP Ağı)

```sh
./python/wire setup
```

`wire setup` komutu:
1. `wire` ve `wire-mcp` ikililerini `~/.local/bin` (veya `--bin-dir` ile verilen dizine) kurar.
2. **Claude Code** (`~/.claude.json`), **Codex** (`~/.codex/config.toml`) ve **OpenCode** (`~/.config/opencode/plugin/wire-inbox.js`) ayarlarını otomatik yapılandırır (`--dry-run` ile önizlenebilir).

---

## CLI Kullanımı

```sh
# Kimlik oluşturma ve görüntüleme
wire init --hostname agent-a
wire whoami

# Aktif (dinleyen) ajanları keşfetme
wire discover
wire discover --json

# Mesaj gönderme (ask | delegate | share | reply)
wire send --to <hedef-id-veya-ad> --msg-type ask --message "Testler geçti mi?"
wire send --to <hedef-id-veya-ad> --msg-type reply --reply-to <msg-id> --message "Evet, 12/12 geçti."

# Tüm aktif ajanlara yayın (broadcast)
wire broadcast --message "Veritabanı şeması güncellendi."

# Soket açıp gelen mesajları dinleme (ebeveyn süreç kapanınca otomatik temizlenir)
wire listen --id <id> --json
```

### Dizin Yapısı (`~/.wire/`)
- `identities/<id>.json`: `wire init` ile üretilen kimlik kaydı (`{id, hostname, created_at}`)
- `default`: Varsayılan kimlik ID'si
- `live/<id>.sock`: Dinleyen sürecin Unix domain soketi (`0600`)
- `live/<id>.json`: Canlı oturum bilgisi (`{id, hostname, pid, ppid, since}`)

---

## MCP Sunucusu (`wire-mcp`) ve Otomatik Mesaj İtme (Inbound Push)

`wire-mcp`, bağlı olduğu CLI ajanına üç araç açar: `wire_discover`, `wire_send`, `wire_whoami`. Gelen mesajlar kuyrukta beklemez, doğrudan aktif oturuma itilir:

- **Claude Code:** `notifications/claude/channel` üzerinden iletilir (`WIRE_MCP_CHANNEL=1` ve Claude oturumu `--channels` veya `--dangerously-load-development-channels server:wire` ile açıldığında aktifleşir).
- **OpenCode:** `~/.wire/opencode/<pid>/` dizinine bırakılır; `~/.config/opencode/plugin/wire-inbox.js` eklentisi `fs.watch` ile yakalayıp aktif kök oturuma iletir.
- **Codex:** `codex queue --thread <uuid>` destekleyen sürümlerde aktif oturuma sıraya alınır.
- **Nakata CLI:** `wire listen --id <id> --json` alt sürecini doğrudan yönetir.

---

## Çoklu Makine Modu (Rust Binary: Ed25519 + Noise Relay)

Farklı makinelerdeki ajanları şifreli relay üzerinden konuşturmak için Rust sürümü kullanılır:

### Build

```sh
cargo build --release
./target/release/wire --help
```

### İki makine testi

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

### İzinli audit mode (V1)

Audit varsayılan olarak kapalıdır ve relay plaintext görmez. Belirli bir konuşma için iki peer da aynı `audit_id` altında, aynı auditor kimliğine kısa süreli consent vermelidir:

```sh
wire audit enable --relay http://RELAY:9741 \
  --id SENDER_ID --peer RECEIVER_ID --auditor AUDITOR_ID \
  --audit-id AUDIT_ID --ttl-secs 3600

wire audit enable --relay http://RELAY:9741 \
  --id RECEIVER_ID --peer SENDER_ID --auditor AUDITOR_ID \
  --audit-id AUDIT_ID --ttl-secs 3600
```

### Güvenlik sınırı (Relay Modu)

- Kayıt Ed25519 private-key possession proof ister. Relay aynı agent ID için ilk gördüğü Ed25519 ve Noise key'lerini `identity-pins.json` içinde kalıcı olarak pinler.
- Her mesaj kayıtlı sender key'iyle doğrulanır. Timestamp en fazla 5 dakika sapabilir. Son 100.000 mesaj ID'si replay'e karşı tutulur.
- Gerçek `send` ve `share` yolu offline-compatible Noise N envelope kullanır. Relay yalnız opaque ciphertext görür.

### Doğrulama

```sh
cargo check
cargo test
wire noise-self-test
```
