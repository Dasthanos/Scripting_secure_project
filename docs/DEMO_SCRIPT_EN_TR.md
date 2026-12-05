# Presentation script (about 5 minutes)

## English

Our project is **SecureGuard**, an offline, agentic vulnerability scanner. Nothing leaves the
computer. The language model is Qwen2.5-Coder 3B, and the embedding model is
nomic-embed-text. Both run in Ollama.

The tool has four agents. The **analyzer agent** reads Python with the built-in AST and
follows tainted data from requests, parameters and the environment to dangerous calls. For C
it follows lengths, allocations and `free()`, which catches use-after-free, double free,
integer overflow in `malloc` and the Heartbleed over-read. The **RAG agent** embeds our
knowledge base (our curated records plus the MITRE CWE catalogue) with Ollama. It saves the
vectors once and uses them for two things: to explain each finding with a safe example, and
to build a checklist of questions for the model. The **LLM agent** reviews one function at a
time and answers each checklist question. The **gates** accept a model finding only if the
quoted line really exists and is not a known safe form, such as a parameterized query or a
bounds-checked copy.

We measured it on two held-out sets that are separate from the demo samples. On the first
(17 vulnerable, 7 safe files) the model alone finds 11 bugs. Together with the analyzer it
finds all 17 with no alarm in the safe files. The second set was written after the rules were
final, and there the combination finds 10 of 10 with one false alarm. Every number is
reproducible with the commands in the README.

## Türkçe

Projemiz **SecureGuard**: internetsiz çalışan, ajan tabanlı bir güvenlik açığı tarayıcısı. Kod
bilgisayardan dışarı çıkmaz. Dil modeli Qwen2.5-Coder 3B, embedding modeli nomic-embed-text
ve ikisi de Ollama üzerinde çalışır.

Dört ajan var. **Analiz ajanı** Python kodunu yerleşik AST ile okur ve istekten,
parametrelerden ya da ortam değişkenlerinden gelen veriyi tehlikeli çağrılara kadar takip eder.
C kodunda uzunlukları, bellek ayırmalarını ve `free()` çağrılarını izler. Böylece
use-after-free, double free, `malloc` boyutunda tamsayı taşması ve Heartbleed tipi okuma
hatası bulunur. **RAG ajanı** bilgi tabanımızı (kendi kayıtlarımız ve MITRE CWE kataloğu)
Ollama ile vektörleştirir. Vektörleri bir kez kaydeder ve iki amaçla kullanır: her bulguyu
güvenli bir örnekle açıklamak ve model için bir kontrol listesi oluşturmak. **LLM ajanı** her
seferinde bir fonksiyonu inceler ve listedeki her soruyu cevaplar. **Doğrulama kapıları**
modelin bulgusunu ancak alıntılanan satır gerçekten varsa ve bilinen güvenli bir kalıp
değilse (parametreli sorgu, sınırı kontrol edilmiş kopyalama gibi) kabul eder.

Demo örneklerinden ayrı iki test setinde ölçtük. İlk sette (17 açıklı, 7 güvenli dosya) model
tek başına 11 hata buluyor. Analiz ajanıyla birlikte 17 hatanın hepsini buluyor ve güvenli
dosyalarda alarm vermiyor. İkinci set kurallar tamamlandıktan sonra yazıldı ve orada ikisi
birlikte 10 hatanın 10'unu buluyor, bir yanlış alarm veriyor. Bütün sayılar README'deki
komutlarla tekrar üretilebilir.

## Commands

```bash
./demo.sh                                              # guided demo, Enter between steps
python3 secure_audit.py --demo --out demo_output       # bundled examples (Python, C, JS, PHP)
python3 secure_audit.py path/to/code --out out         # any folder
python3 examples/rag_demo.py                           # RAG step by step on one function
```

If Ollama is not available during the presentation, `--no-llm` still runs the analyzer and
the keyword RAG.
