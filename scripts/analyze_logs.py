import os
import re
from collections import Counter

AUDIT_LOG = "/results/logs/modsec_audit.log"
ERROR_LOG = "/results/logs/error.log"
ACCESS_LOG = "/results/logs/access.log"

def parse_logs():
    print("==================================================")
    print("   WAF VE SUNUCU GUNLUK (LOG) ANALIZ RAPORU")
    print("==================================================\n")

    rule_ids = []
    messages = []
    blocked_requests = 0

    for log_path in [AUDIT_LOG, ERROR_LOG]:
        if os.path.exists(log_path) and os.path.getsize(log_path) > 0:
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            
            # Engelleme sayisini yakala
            blocked_requests = len(re.findall(r"Access denied with code 403", content))
            
            # Kural ID ve mesajlari yakala
            rule_ids = re.findall(r'\[id "(\d+)"\]', content)
            messages = re.findall(r'\[msg "([^"]+)"\]', content)
            if blocked_requests > 0 or rule_ids:
                target_log = log_path
                break
    else:
        target_log = AUDIT_LOG

    print(f"[*] Analiz Edilen Log Kaynagi : {target_log}")
    print(f"[*] Engellenen Toplam Istek   : {blocked_requests}\n")

    print("--- En Cok Tetiklenen OWASP CRS Kurallari ---")
    if rule_ids:
        for r_id, count in Counter(rule_ids).most_common(10):
            print(f"  * Kural ID [{r_id}]: {count} kez tetiklendi")
    else:
        print("  * Tetiklenen engelleme kurali bulunamadi.")

    print("\n--- Tespit Edilen Saldiri / Kesif Kategorileri ---")
    if messages:
        for msg, count in Counter(messages).most_common(10):
            print(f"  * {msg} ({count} kez)")
    else:
        print("  * Kayitli saldiri mesaji yok.")

    if os.path.exists(ACCESS_LOG):
        with open(ACCESS_LOG, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        status_codes = Counter()
        for line in lines:
            m = re.search(r'"\s(\d{3})\s', line)
            if m:
                status_codes[m.group(1)] += 1
        print("\n--- Nginx Erisim Logu (access.log) HTTP Durum Kodlari ---")
        for code, count in sorted(status_codes.items()):
            print(f"  * HTTP {code}: {count} istek")

if __name__ == "__main__":
    parse_logs()