# ktrace-zero — Öğrenci Laboratuvarı

Bu çalışma gerçek Linux çekirdeğinde TCP SRTT ölçümü yapar. Web paneli eBPF çalıştırmaz; toplanan JSONL dosyasını tarayıcıda yerel olarak analiz eder.

## 1. Gereksinimler

- Ubuntu 24.04 veya uyumlu Linux dağıtımı
- cgroup v2 ve BPF sock_ops / ring buffer desteği
- Clang/LLVM, libbpf geliştirme başlıkları, libelf, zlib
- Rust stable (1.75+)
- io_uring desteği ve eBPF yükleme/attach yetkisi
- Kontrollü TCP trafik üretmek için curl veya iperf3

## 2. Derleme

    git clone https://github.com/eerrgin/ktrace-zero.git
    cd ktrace-zero
    bash install.sh

Kurulum betiğini sudo ile çalıştırmadan önce inceleyin. Derleme tamamlandığında BPF nesnesi ve release programı hazırlanır.

## 3. Ölçüm başlatma

    sudo -E KTRACE_METRICS=/tmp/ktrace_rtt.jsonl ./target/release/ktrace-zero

Durdurmak için Ctrl-C kullanın. Varsayılan ölçüm hedefi collector sürecinin cgroup v2 konumudur. Trafik üreten programın aynı cgroup kapsamında olduğundan emin olun; aksi halde o bağlantılar gözlenmez.

Kapsamı tüm makineye genişletmek için KTRACE_CGROUP=/sys/fs/cgroup kullanılabilir; bu ayar başka iş yüklerini de kapsayabileceğinden yalnızca size ait, izni verilmiş test sisteminde kullanın.

## 4. Kontrollü TCP trafiği üretme

Aynı cgroup içindeki bir istemciyle test sunucusu arasında TCP bağlantısı kurun. Örnek:

    curl --limit-rate 2M https://speed.hetzner.de/10MB.bin -o /tmp/ktrace-test.bin

Bu örnek dış ağ ve uzak sunucuya bağlıdır; kurum/okul politikasına uygun bir test endpoint'i tercih edin. Tamamen yerel deney için iki terminalde kendi test sunucunuzu ve istemcinizi çalıştırın. Başkasının sistemini veya ağını izinsiz gözlemlemeyin.

## 5. Sonuçları inceleme

Collector varsayılan olarak her 200 ms'de bir JSONL kaydı üretir:

    /tmp/ktrace_rtt.jsonl

Özel konum seçmek için KTRACE_METRICS değişkenini kullanın. Her satırda şu alanlar bulunur:

- ts_unix_ms: kayıt zamanı
- samples: ilgili aralıktaki RTT örnek sayısı
- buckets: dört gecikme aralığının o aralıktaki örnek sayıları
- total_buckets: çalışma başından beri biriken sayılar
- dropped_interval: o aralıkta ring-buffer rezervasyon hatası
- dropped_total: toplam ring-buffer rezervasyon hatası

Tarayıcı laboratuvarını açın: web/index.html. Ölçüm JSONL dosyasını seçin. Grafikler veriyi cihaz üzerinde işler. CSV dışa aktarma ile tabloyu başka araçlarda inceleyebilirsiniz.

## 6. Önemli yorumlama sınırları

- SRTT, TCP'nin yumuşatılmış gidiş-dönüş gecikme tahminidir; tek yönlü gecikme değildir.
- Dört bucket yüzdelik değer (p50/p95/p99) hesaplamak için yeterli değildir.
- dropped_total yalnızca BPF ring buffer rezervasyon başarısızlığını sayar; ağ paket kaybını ölçmez.
- IPv4 endpoint alanları olay yapısında bulunsa da bu laboratuvar bunları öğrenci paneline aktarmayıp anonim toplu sayaçlar gösterir.
- PID alanı callback bağlamını temsil edebilir; güvenilir soket sahibi eşlemesi değildir.
- Browser dashboard örnek verisi demo amaçlıdır. Gerçek ölçüm sayılmaz.
- Sonuçlar çekirdek sürümü, cgroup kapsamı, CPU yükü ve trafik biçiminden etkilenir.

## 7. Öğrenci görevleri

1. Farklı TCP testleri sırasında bucket dağılımını karşılaştırın.
2. Ölçüm süresini değiştirip zaman serisini yorumlayın.
3. Ring-buffer kayıp sayacını yüksek trafik altında gözlemleyin.
4. Dört bucket ile yüzdelik değer hesaplanamayacağını açıklayın.
5. Kendi kontrollü test planınızı yazın; test koşullarını ve sistem yükünü kaydedin.

Hazırlayan: Ergin Kaplan.
