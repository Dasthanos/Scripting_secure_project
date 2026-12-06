# SecureGuard: Windows Kurulum ve Demo Kılavuzu (Türkçe)

> Bu kılavuzun ilk sürümünü **Berat Orkun Elibol** ve **Bengi Kayra Özdemir** hazırladı. Projeyi
> 2 Aralık 2026'da Windows'ta gerçek Ollama modelleriyle denediler (bkz. [Doğrulama geçmişi](#6-doğrulama-geçmişi)).
> Bu sürüm, teslim edilen `main` dalına göre güncellendi. Ubuntu / WSL kurulumu için:
> [RAG_TUTORIAL.md](../RAG_TUTORIAL.md).

SecureGuard; Python, C/C++ ve diğer dillerdeki kaynak kodu statik analiz ve yerel bir dil modeliyle
inceler. İlgili CWE kayıtlarını da yerel bilgi tabanından getirir. Bilgi tabanında BM25 veya Ollama
embedding tabanlı arama kullanılır. Kod internete gönderilmez.

## 1. Gereksinimler

- Windows PowerShell, Git ve Python 3.9 veya üzeri (`py --version`)
- Embedding ve dil modeli için [Ollama](https://ollama.com/download/windows)
- İnternet yalnızca GitHub'dan ilk indirme ve modellerin indirilmesi için gerekir

## 2. Projeyi indirme

```powershell
git clone https://github.com/Dasthanos/Scripting_secure_project.git SecureGuard
cd .\SecureGuard
py --version
py -m unittest discover -s tests          # 23 test, Ollama gerekmez
```

Teslim paketi olan `rag.zip` de aynı klasördedir. Zip'ten çalışmak için içindeki
`secureguard_rag` klasörüne girmeniz yeterli.

## 3. Statik analiz demosu (model gerekmez)

```powershell
py .\secure_audit.py --demo --no-llm --bm25 --out demo_bm25
notepad .\demo_bm25\report.md
```

`--demo`, `samples/` klasöründeki örnekleri tarar: iki Python, iki C, bir JavaScript ve bir PHP
dosyası. Bu sürümde sonuç **6 dosyada 19 aday bulgudur**.

## 4. Embedding ve yerel dil modeli ile demo

```powershell
ollama pull nomic-embed-text
ollama pull qwen2.5-coder:3b

py .\secure_audit.py --doctor --model qwen2.5-coder:3b --embedding-model nomic-embed-text
py .\secure_audit.py --demo --model qwen2.5-coder:3b --out demo_embedding
```

- `nomic-embed-text` için bilgi tabanının vektörleri (5.131 parça, 768 boyut) depoda hazır olarak
  gelir (`secureguard/rag_index/`). Bu yüzden ilk tarama da hemen başlar ve indeks yeniden
  oluşturulmaz.
- Başka bir embedding modeli de kullanılabilir, örneğin 2 Aralık denemesindeki `all-minilm`.
  Bu durumda indeks ilk çalıştırmada bir kez oluşturulur ve kaydedilir:

  ```powershell
  ollama pull all-minilm
  py .\secure_audit.py --demo --embedding-model all-minilm --out demo_minilm
  ```

**Sadece CPU olan bilgisayarlar.** 2 Aralık denemesinde `qwen2.5-coder:7b` CPU'da zaman aşımına
uğradı. Bu yüzden:

- Önerilen model `qwen2.5-coder:3b`. Model artık her fonksiyonu ayrı incelediği için istekler kısa.
- 7B kullanılacaksa süreyi uzatın: `--timeout 900`. Varsayılan süre 600 saniyedir.
- Model yine yetişmezse statik analiz ve RAG çalışmaya devam eder. Rapor yine üretilir ve
  `run.json` içindeki `llm_error` alanında nedeni yazar.

Model olmadan yalnızca embedding aramasını denemek için:

```powershell
py .\secure_audit.py --demo --no-llm --out demo_embedding_only
Get-Content .\demo_embedding_only\run.json
```

## 5. Sonuçları inceleme

```powershell
notepad .\demo_embedding\report.md
Get-Content .\demo_embedding\run.json
```

| Alan | Nasıl yorumlanır? |
| --- | --- |
| `rag_search_method` | `embedding`: vektör araması kullanıldı. `bm25`: anahtar kelime araması kullanıldı |
| `rag_embedding_model` | Bilgi tabanını ve sorguları vektöre dönüştüren model |
| `rag_embedding_chunks` | İndekslenen bilgi tabanı parçası sayısı (bu sürümde 5.131) |
| `rag_embedding_dimensions` | Vektör boyutu (`nomic-embed-text`: 768, `all-minilm`: 384) |
| `llm_error` | Dil modelinde hata (ör. zaman aşımı) varsa ayrıntısı |
| `model_metrics.requests` | Modele gönderilen istek sayısı (her fonksiyon için bir istek) |
| `model_metrics.rejected` | Alıntıladığı satır kodda bulunmadığı için reddedilen model bulguları |
| `model_metrics.safe_pattern_rejections` | Bilinen güvenli kalıp olduğu için elenen model bulguları (ör. `snprintf(buf, sizeof buf, ...)`) |
| `model_metrics.unique_additions` | Yalnızca modelin bulup rapora eklediği adaylar |

Kendi kodunuzu taramak için `--demo` yerine dosyanın ya da klasörün yolunu çift tırnak içinde verin:

```powershell
py .\secure_audit.py "C:\kodlarim\proje" --out rapor
```

## 6. Doğrulama geçmişi

| Tarih | Kim | Ortam | Sürüm | Sonuç |
|---|---|---|---|---|
| 2 Aralık 2026 | Berat Orkun Elibol, Bengi Kayra Özdemir | Windows, PowerShell, sadece CPU, Ollama | `77b6ae6` (entegrasyon dalı) | PR #1'deki 10 testin hepsi geçti. `all-minilm` ile 5.031 parça (384 boyut) indekslendi, 4 dosyada 14 statik bulgu, 507 saniye. `qwen2.5-coder:7b` CPU'da zaman aşımına uğradı ve statik analiz devam etti. Küçük bir denemede modelin `snprintf` uyarısının yanlış alarm olduğu görüldü |
| 5–6 Aralık 2026 | Dastan Talantbekov | Apple M3, 16 GB, macOS 15.6, Ollama 0.40.14 (GPU) | `main` | 23 testin hepsi geçti. Benchmark 17/17, güvenli dosyalarda yanlış alarm 0 (`qwen2.5-coder:3b` + `nomic-embed-text`) |

2 Aralık denemesinde bulunan iki nokta `main` sürümünde ele alındı:
- **Zaman aşımı:** model artık dosya yerine fonksiyon fonksiyon çalışıyor, varsayılan süre 600
  saniye oldu, zaman aşımında istek boşuna tekrarlanmıyor ve hata mesajı çözümü söylüyor.
- **`snprintf` yanlış alarmı:** `sizeof` ile sınırlanan `snprintf` artık "güvenli kalıp" kontrolüyle
  eleniyor (`secureguard/sanitizers.py`). Boyut bir değişkenle verildiğinde (`snprintf(dst, cap, ...)`)
  hâlâ yanlış alarm çıkabilir. Bu durum README'deki ikinci benchmark sonucunda açıkça belirtildi.
