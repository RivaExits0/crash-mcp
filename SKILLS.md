# crash-mcp için AI kullanım kılavuzu

Bu dosya, `crash-mcp` kullanan bir yapay zekânın ELF core ve Windows minidump analizini nasıl yapacağını, hangi durumda hangi aracı kullanacağını, hassas crash verisini nasıl işleyeceğini ve sınırlamaları nasıl raporlayacağını tanımlar.

## 1. Temel görev tanımı

`crash-mcp`, native crash dump dosyalarını çalıştırmadan inceler. ELF core veya Windows minidump içinden crash summary, architecture, thread, stack, module, register/exception ve disassembly bilgileri çıkarabilir; iki dump’ı karşılaştırabilir.

APK, DEX, ordinary ELF executable, logcat text veya Java exception dosyası crash dump değildir. APK magic `PK\\x03\\x04` ile başladığı için `crash_load` tarafından reddedilmesi beklenen davranıştır.

## 2. İlk karar

- Gerçek ELF core veya Windows minidump varsa `crash-mcp` kullan.
- Android APK metadata/ABI/manifest için `henry-mcp` veya `forge-mcp` kullan.
- Logcat/tombstone yalnızca text log ise Forge’nin diagnose/log parser akışını veya ayrı log analizini kullan; crash-mcp’ye dump gibi verme.
- Native `.so` fonksiyonu emülasyonu için `emu-mcp`; PE build karşılaştırması için `patchlens` kullan.

## 3. Güvenli başlangıç akışı

1. Dump dosyasının yetkili ve hassas veri içerdiğini kabul et.
2. Dosyanın hash’ini ve boyutunu kaydet; dump’ı public kanallara yükleme.
3. Eşleşen executable, binary path ve symbol path varsa belirle.
4. `crash_load(dump_path, binary_paths, symbols_path)` çağır.
5. Parse edilen format ve architecture’ı doğrula.
6. `crash_summary` ile faulting thread, crash address, signal/exception ve module bilgisini çıkar.
7. `crash_threads(limit, offset)` ile thread’leri sayfala.
8. İlgili thread için `crash_stack(thread_id, limit, offset)` çağır.
9. Dump okunabilir memory içeriyorsa `crash_disassemble(address, before, after)` kullan.
10. İki dump karşılaştırılıyorsa `crash_compare(dump_path_a, dump_path_b)` çağır; aynı format ve architecture olup olmadığını kontrol et.

Dump’ı çalıştırma veya içinden kod execute etme. GDB kullanılıyorsa bu repo tarafından batch/static symbolization amacıyla kullanılan bir yardımcıdır; sonucu runtime replay sanma.

## 4. Araç davranışları

### `crash_load`

Tek aktif session vardır; yeni dump ancak başarıyla parse edildikten sonra öncekinin yerini almalıdır. `unsupported dump format`, bad magic veya size limit hataları dosya türü/bozulma sorunu olabilir. Aynı dosyayı farklı extension ile yeniden deneme.

`binary_paths` executable veya module sembolizasyonu için verilir; APK, ZIP veya alakasız native library ekleme. `symbols_path` eşleşen debug symbol kaynağı olmalıdır.

### `crash_summary`

Kısa raporun temelidir. Crash address bilinmiyorsa stack/disassembly çağrısını rastgele adresle yapma.

### `crash_threads` ve `crash_stack`

Pagination alanlarını kontrol et. Thread id gerçek dump sonucundan alınmalıdır. Stack frame eksikse bunu parser/symbol limitation olarak yaz; eksik frame’leri uydurma.

### `crash_disassemble`

Sadece dump içinde anlamlı ve yüklenmiş bir address etrafında çağır. `before`/`after` sınırlarını küçük tut; disassembly’nin sembolsuz raw instruction olduğunu belirt.

### `crash_compare`

Aynı format, architecture, signal/address, thread count ve module count karşılaştırılır. Fark “kök neden” değildir; hipotez üretir. Cross-format karşılaştırmanın sınırlı olduğunu belirt.

## 5. Format reddi ve örnek yorum

`CrashSessionError: unsupported dump format (magic=b'PK\\x03\\x04')` alırsan bu crash-mcp bug’ı değildir; APK/ZIP doğru şekilde reddedilmiştir. Kullanıcı APK crash analizi istiyorsa önce logcat/tombstone/core dosyasını iste veya Forge/Henry’ye yönlendir.

Ordinary ELF executable ile ELF core’ı ayır. `ELF` magic tek başına core olduğunu kanıtlamaz; dosya türü ve parser sonucu birlikte değerlendirilmelidir.

## 6. Hassas veri ve güvenlik

Crash dump’lar bellek, token, path, kullanıcı verisi ve stack içerebilir. Raporlarda secret, credential veya kişisel veriyi gereksiz yere tekrar etme. Kullanıcı istemedikçe dump’ı kopyalama, dış servise gönderme veya public issue’a yapıştırma.

Anti-cheat/DRM veya yetkisiz uygulama analizinde crash çıktısını bypass talimatına dönüştürme. Sadece gözlenen crash bilgisi ve savunmacı debugging önerisi sun.

## 7. Hata giderme

- **Unsupported format:** magic ve dosya türünü kontrol et; APK/ordinary ELF/log text ise başka MCP’ye geç.
- **Core parse failure:** dump tamam mı, architecture ve matching binary doğru mu kontrol et.
- **No symbols:** `binary_paths`/`symbols_path` eksik olabilir; adresleri kesin fonksiyon adı olarak sunma.
- **Empty stack:** thread id, dump memory ve frame-pointer/GDB availability durumunu kontrol et.
- **Size/path limit:** limitleri güvenlik gerekçesiyle rastgele yükseltme; kullanıcı onayı ve kaynak kontrolü olmadan büyük dump işleme.

## 8. Test ve kalite kontrol

Kod değişikliğinden sonra:

```bash
pytest -q
ruff check src tests
mypy src
```

Linux core fixture üretme testleri gerçek crash fixture’ı kullanabilir; bunu user-owned production dump ile karıştırma. Minidump testleri mock olabilir. Bir format rejection davranışı değişirse APK/ZIP, ordinary ELF ve bozuk magic regression testlerini koru.

## 9. Rapor standardı

Rapor; dump hash/path, format, architecture, crash signal/exception, faulting thread, crash address, modules, stack/disassembly, symbol status, confidence ve limitations içermelidir. “Crash bulundu” ile “kök neden kanıtlandı” ifadelerini ayır. Runtime replay yapılmadıysa açıkça belirt.
