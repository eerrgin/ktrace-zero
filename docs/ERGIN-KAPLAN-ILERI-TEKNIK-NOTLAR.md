# Ergin Kaplan — İleri Teknik Notlar

Bu belge, ktrace-zero projesini eğitim ortamında inceleyen öğrenciler için hazırlanmıştır. Konu başlıkları Linux ağ yığını, eBPF, TCP gecikmesi, Rust atomikleri, eşzamanlılık ve asenkron G/Ç'dir.

## 1. Projenin amacı

ktrace-zero, TCP bağlantılarının çekirdek tarafından tutulan smoothed round-trip time (SRTT) değerlerini eBPF sock_ops geri çağrılarıyla örnekler. Örnekler BPF ring buffer üzerinden kullanıcı alanındaki Rust programına aktarılır. Rust tarafı örnekleri dört gecikme aralığında sayar ve io_uring ile günlük dosyasına yazar.

Veri yolu:

TCP sock_ops → eBPF programı → BPF ring buffer → libbpf-rs → Rust histogramı → io_uring → günlük dosyası

Bu mimari, çekirdek ve kullanıcı alanı arasındaki gözlem hattını öğretmek için tasarlanmıştır.

## 2. TCP SRTT ve sabit noktalı sayı

Linux TCP, SRTT değerini üç kesir biti içeren ölçeklenmiş bir tamsayı olarak tutar. Bu nedenle BPF kodu değeri sekize bölerek mikrosaniye birimine geri getirir:

    e->srtt_us = skops->srtt_us >> 3;

Bu işlem kayan nokta hesabı değildir; bit kaydırmalı sabit nokta ölçek dönüşümüdür. Sıfır değerli örnekler henüz anlamlı RTT ölçümü bulunmadığını gösterebildiği için Rust histogramında sayılmaz.

## 3. sock_ops geri çağrısının etkinleştirilmesi

BPF_SOCK_OPS_RTT_CB olayının alınabilmesi için bağlantı kurulurken BPF_SOCK_OPS_RTT_CB_FLAG bayrağı etkinleştirilmelidir. Program hem aktif bağlantı kurulumunu hem de pasif kabul yolunu ele alır.

Öğrenci deneyi: yalnızca aktif bağlantı yolunu etkinleştirip pasif bağlantılarda örneklerin neden eksik kalabileceğini gözlemleyin.

## 4. BPF ring buffer

BPF programı 16 MiB boyutunda bir ring buffer kullanır. bpf_ringbuf_reserve() ile kayıt alanı ayrılır ve bpf_ringbuf_submit() ile kullanıcı alanı poller'ına sunulur.

Ring doluysa rezervasyon başarısız olabilir. Mevcut prototip bu kayıpları ayrı bir sayaçta raporlamaz. İleri çalışma olarak per-CPU sayaç haritası ekleyip kayıp olay sayısını ölçebilirsiniz.

C tarafındaki rtt_event ile Rust tarafındaki RttEvent bellek düzeni birebir aynı kalmalıdır. Alan sırası, genişliği veya hizalaması değiştirilirse iki taraf birlikte güncellenmelidir.

## 5. Cache-line hizalaması ve atomikler

Rust tarafında dört sayaç ayrı 64 bayt hizalı yapılarda tutulur. Amaç, farklı çekirdeklerin veya iş parçacıklarının güncellediği sayaçların aynı cache line üzerinde bulunma ihtimalini azaltarak false sharing etkisini sınırlamaktır.

Sayaç artışları Ordering::Relaxed kullanır. Çünkü sayaçlar başka bir verinin yayınlanması veya senkronizasyonu için kullanılmaz; yalnızca bağımsız istatistik toplar. Snapshot işlemi dört sayacı aynı atomik anda okumaz; çok yoğun trafik altında küçük zaman farkları olabilir.

Aralıklar kümülatiftir:
- 100 mikrosaniyenin altı
- 100 mikrosaniye ile 1 milisaniye arası
- 1 ile 10 milisaniye arası
- 10 milisaniye ve üzeri

Bu dört toplamdan p50, p95 veya p99 gibi yüzdelik değerler hesaplanamaz. Bunun için ham örnekler veya daha ayrıntılı bir histogram gerekir.

## 6. io_uring yazma yaşam döngüsü

Yazıcı dosyayı O_APPEND olmadan açar ve her yazma işlemi için açık bir dosya ofseti verir. io_uring tamamlanma kaydı alınmadan fonksiyon dönmediği için yığında oluşturulan metin tamponu erken serbest bırakılmaz.

Mevcut tasarım her yazmayı gönderip tamamlanmasını bekleyen basit bir örnektir. Bir sonraki seviye çalışma; birden fazla eşzamanlı istek, kayıtlı tamponlar, geri basınç ve hata kurtarma stratejileri eklemektir.

## 7. cgroup v2 kapsamı ve güvenli laboratuvar

Program varsayılan olarak kendi cgroup v2 yoluna bağlanır. KTRACE_CGROUP=/sys/fs/cgroup ayarı gözlem kapsamını genişletebilir ve başka süreçleri de kapsayabilir.

Öğrenciler yalnızca kendilerine ait test makinesi, test ağı ve özel cgroup kullanmalıdır. Ortak sistemlerde yönetici izni olmadan makine genelinde gözlem yapılmamalıdır. Kurulum betiğini sudo ile çalıştırmadan önce içeriğini inceleyin.

## 8. PID ve ağ adresleri hakkında önemli sınırlamalar

BPF olay yapısında PID, IPv4 adresleri ve port alanları bulunur. Ancak bpf_get_current_pid_tgid() çekirdek geri çağrısı sırasında çalışan mevcut bağlamı verir; bu değer soketin gerçek kullanıcı alanı sahibini güvenilir biçimde göstermeyebilir.

Mevcut Rust callback yalnızca SRTT değerini histogramda kullanır. IP ve port alanları günlük dosyasına yazılmaz. IPv6 adres çözümlemesi, güvenilir süreç-soket eşlemesi ve kayıp olay sayacı henüz uygulanmamıştır.

## 9. Öğrenci uygulamaları

1. Kontrollü iki uç arasında TCP trafiği üretip gecikme sayaçlarını gözlemleyin.
2. Loopback bağlantısı ile uzak test bağlantısını karşılaştırın.
3. Histogram eşiklerini değiştirin ve yorumlama üzerindeki etkisini açıklayın.
4. Ring buffer rezervasyon hataları için sayaç ekleyin.
5. C ve Rust olay yapılarının boyutunu doğrulayan test yazın.
6. Özel bir cgroup oluşturup yalnızca bu gruptaki trafiği inceleyin.
7. Ölçüm aracının oluşturduğu ek yükü ağ gecikmesinden ayıran bir test planı hazırlayın.

## 10. Projenin sınırları

ktrace-zero paket yakalayıcı, saldırı tespit sistemi, üretim izleme platformu veya süreç bazlı ağ denetleyicisi değildir. Tek bir TCP SRTT sinyalini alır ve kaba, kümülatif aralıklarda sayar. Sonuçlar çekirdek sürümü, trafik şekli, cgroup yerleşimi ve sistem yükünden etkilenir.

**Hazırlayan: Ergin Kaplan.** Eğitim ve teknik inceleme amacıyla yayımlanmıştır.
