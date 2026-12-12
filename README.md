# Web Uygulama Guvenlik Duvari (WAF) Tespiti, Yapilandirma Analizi ve Gunluk (Log) Tabanli Koruma Degerlendirmesi

Bu proje, **Ag ve Bilgi Guvenligi** dersi kapsaminda bir web uygulamasinin onunde konumlandirilan Web Uygulama Guvenlik Duvarinin (WAF) kesif araclariyla (`wafw00f`) tespit edilebilirligini, farkli yapilandirma seviyelerinin guvenlik denetimlerine etkisini ve gercek koruma kapsaminin sunucu/WAF gunlukleri (loglari) uzerinden dogrulanmasini incelemek amaciyla hazirlanmistir.

## 1. Proje Kapsami ve Amaclar
- **Proje Konusu:** Web uygulama guvenlik duvari (WAF) tespitinin degerlendirilmesi.
- **Amaclar:**
  - Guvenlik denetimleri ve sizma testleri sirasinda hedef sistemde bir WAF bulunmasinin denetim stratejisine etkisini kavramak.
  - `wafw00f` gibi kesif araclarinin pasif (HTTP baslik/cerez) ve aktif (zararli payload probing) yontemlerle WAF parmak izini nasil cikardigini gozlemlemek.
  - Farkli WAF yapilandirmalarini karsilastirmak ve disaridan tespit edilebilirlik ile gercek koruma etkinligi arasindaki farki `error.log` ve `access.log` kayitlariyla dogrulamak.

## 2. Laboratuvar Mimarisi
Docker Compose uzerinde 3 katmanli izole bir test ortami kurulmustur:
- **target-app (`bkimminich/juice-shop`):** Bilerek zafiyet barindiran hedef web uygulamasi (yalnizca ic agda erisilebilir).
- **waf-proxy (`owasp/modsecurity-crs:nginx-alpine`):** Ters vekil (reverse proxy) olarak calisan, OWASP Core Rule Set (CRS v4) kurallarina sahip ModSecurity WAF katmani (`127.0.0.1:8080`).
- **auditor (`python:3.11-slim`):** Icerisinde `wafw00f`, `curl` ve log analiz betikleri bulunan denetci konteyneri.

## 3. Kurulum ve Calistirma
``bash
git clone [https://github.com/fafi-mohammed/waf-detection-and-log-analysis.git](https://github.com/fafi-mohammed/waf-detection-and-log-analysis.git)
cd waf-detection-and-log-analysis
docker compose up -d
docker exec waf_auditor bash /scripts/run_experiment.sh senaryo2_default
docker exec waf_auditor python3 /scripts/analyze_logs.py
``

## 4. Deney Sonuclari ve Karsilastirma
| Test Parametresi / Gozlem | Senaryo 1 (`senaryo1_off`) | Senaryo 2 (`senaryo2_default`) | Senaryo 3 (`senaryo3_stealth`) |
| :--- | :--- | :--- | :--- |
| **WAF Durumu** | Devre Disi (`modsecurity off`) | Aktif (`modsecurity on`) | Aktif + Sertlestirilmis (`proxy_hide_header`) |
| **`wafw00f` Tespiti** | `No WAF detected` | `Behind a WAF (Generic Detection)` | `Behind a WAF (Generic Detection)` |
| **Normal Istek (`GET /`)** | `HTTP 200` | `HTTP 200` | `HTTP 200` |
| **SQL Injection Testi** | `HTTP 200` (Engellenmedi) | `HTTP 403 Forbidden` (Engellendi) | `HTTP 403 Forbidden` (Engellendi) |
| **XSS Testi** | `HTTP 200` (Engellenmedi) | `HTTP 403 Forbidden` (Engellendi) | `HTTP 403 Forbidden` (Engellendi) |

## 5. Gunluk (Log) Analizi Bulgulari
- **Toplam Erisim Istegi (`access.log`):** 82 adet `HTTP 200` (basarili trafik), 12 adet `HTTP 403` (WAF tarafindan engellenen saldiri/kesif trafigi).
- **Tetiklenen Ana Engelleme Kurali:** OWASP CRS **Kural ID `949110`** (*Inbound Anomaly Score Exceeded*) toplam 12 kez tetiklenerek esik degeri (`ANOMALY_INBOUND=5`) asan istekleri arka uctaki web uygulamasina ulasmadan durdurmustur.
- **Anomali Skor Dagilimi:**
  - `Total Score: 80` (3 kez) - `wafw00f` aracinin gonderdigi coklu saldiri imzasi iceren aktif kesif istekleri.
  - `Total Score: 20` (6 kez) - SQL Injection ve XSS test vektorleri.
  - `Total Score: 5` (3 kez) - Sinir degerdeki supheli HTTP parametreleri.

## 6. Degerlendirme ve Sonuc
1. **Aktif Kesif (`wafw00f`) ve Sertlestirme Sinirlari:** Senaryo 3'te sunucu kimlik basliklari (`X-Powered-By`) gizlenmis olmasina ragmen `wafw00f` araci zararsiz istege `200 OK`, zararli test vektorlerine `403` donmesi arasindaki davranis farkini olcerek sistemin arkasinda bir guvenlik duvari oldugunu tespit edebilmistir. Ancak baslik gizleme sayesinde WAF'in spesifik urun/surum bilgisinin dogrudan ifsa olmasi engellenmistir.
2. **Guvenlik Denetimi Acisindan Anlami:** Bir guvenlik denetiminde WAF tespit edilmesi, otomatik tarama araclarinin gurultulu payload'larinin engellenecegini ve IP/oturum bazli engellemelere yol acacagini gosterir.
3. **Gunluk (Log) Dogrulamasinin Onemi:** Yalnizca disaridan yapilan kesif testleri WAF'in hangi kurallari islettigini gostermez. Gercek koruma kapsaminin dogrulanmasi icin `error.log` ve `modsec_audit.log` kayitlarindaki anomali puanlarinin ve tetiklenen kural ID'lerinin duzenli analiz edilmesi sarttir.
