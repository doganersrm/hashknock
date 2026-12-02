# Hash Knock

Hash Knock, hash benzeri metinlerin **biçimini** çevrimdışı inceleyen Python 3 komut satırı aracıdır. Hash çözmez ve ağ üzerinden sorgu göndermez. Biçim eşleşmesi algoritmayı kanıtlamaz: 32 hex karakter MD5, MD4, NTLM veya bambaşka veri olabilir.

## Kurulum

Ek Python paketi gerekmez.

    git clone https://github.com/doganersrm/hashknock.git
    cd hashknock
    python3 hashknock.py -H

Kali Linux'ta tüm dizinlerden erişmek için:

    sudo git clone https://github.com/doganersrm/hashknock.git /opt/hashknock
    printf '#!/bin/sh\nexec python3 /opt/hashknock/hashknock.py "$@"\n' | sudo tee /usr/local/bin/hashknock >/dev/null
    sudo chmod +x /usr/local/bin/hashknock
    hashknock -H

Zaten kurulu bir dizinden çalıştırabilirsiniz; imza dosyaları betiğin konumuna göre bulunur. Kurulum dizini taşınırsa wrapper içindeki yolu da değiştirin.

## Kullanım

    python3 hashknock.py -h '5f4dcc3b5aa765d61d8327deb882cf99'
    python3 hashknock.py -h '$2b$12$abcdefghijklmnopqrstuu0123456789012345678901234567890'
    python3 hashknock.py -f hashes.txt
    python3 hashknock.py -f hashes.txt -o json > sonuc.json
    python3 hashknock.py -f hashes.txt -o csv > sonuc.csv
    python3 hashknock.py -f hashes.txt -o json --output-file sonuc.json
    python3 hashknock.py

Son komut etkileşimli mod açar. Çıkmak için exit, quit veya Ctrl+D kullanın. Toplu analizde her satıra bir değer yazın; boş satırlar ve # ile başlayan satırlar atlanır. Windows CMD'de dolar işareti aynen geçer; PowerShell ve Bash'te hash değerini tek tırnak içine alın. Kabuk tırnakları komuta dahil edilmez. Windows CMD'de çift tırnak kullanın.

| Seçenek | İşlev |
| --- | --- |
| -h, --hash | Tek değer analizi |
| -f, --file | UTF-8 dosyasındaki değerleri analiz et |
| -o, --output | json veya csv çıktı |
| --output-file | Çıktıyı dosyaya kaydet; -o gerektirir |
| -s, --signatures | Özel imza JSON dosyası |
| -m, --hashcat-modes | Özel Hashcat mode JSON dosyası |
| -v, --verbose | Yükleme bilgisini stderr'e yaz |
| --list | Yüklü imzaları ve Hashcat modlarını listele |
| -H, --help | Yardım |
| -V, --version | Sürüm |
| --update | Mevcut temiz Git kurulumunda ff-only pull |

## Sonuçları yorumlama

- **format:** Belirgin önek veya alan yapısı eşleşti. Bu yalnızca biçim kanıtıdır; algoritma ve bağlam ayrıca doğrulanmalıdır.
- **ambiguous:** Birden fazla biçim eşleşti veya yalnızca karakter/uzunluk bilgisi var. Liste bir olasılık sırası değildir.
- **unknown:** Tanımlı biçim bulunamadı.

Algoritma için yüzde olasılık verilmez. Düz hex değerler için otomatik Hashcat komutu önerilmez. Yapısal olarak ayırt edilebilen değerlerde sunulan komut, ancak uygun biçimli hash.txt ve yetkili bir test ortamı ile kullanılabilecek bir örnektir. PostgreSQL'in md5 + 32 hex saklama biçimi tanınır; kullanıcı adı olmadan Hashcat mode 12 girdisi oluşturulamaz. Oracle S: biçimi tanınır; dönüştürme gerektiren mode 112 için doğrudan komut verilmez. LDAP {MD5} ve {SMD5} gibi Hashcat eşlemesi doğrulanmamış biçimlerde mode önerilmez.

## Genişletme ve test

signatures.json içinde her imza için name, regex, description ve evidence alanları bulunur. evidence değeri length, prefix, structure veya generic olabilir. hashcat_modes.json yalnızca doğrulanmış doğrudan uyumlu mode eşlemelerini içerir. Sürüm 3.1 ile Cisco-IOS `$8$` (9200), Cisco-IOS `$9$` (9300), HMAC imzalı JWT (16500) ile LDAP `{SSHA256}` (1411) ve `{SSHA512}` (1711) biçimleri eklendi; `--list` tüm yüklü imzaları gösterir. Kendi imzanızın hem doğru hem yanlış eşleşme örneklerini test edin.

    python3 -m unittest discover -s tests -v

Mode ve örnek formatları kontrol etmek için [Hashcat resmi örnek hashleri](https://hashcat.net/wiki/doku.php?id=example_hashes) sayfasına bakın. Hash Knock yalnızca yönetme veya test etme yetkiniz olan verilerde kullanılmalıdır.
