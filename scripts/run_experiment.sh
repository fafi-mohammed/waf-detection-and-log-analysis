#!/bin/bash

TARGET_URL="http://waf-proxy:8080"
OUTPUT_DIR="/results"
SCENARIO=$1

if [ -z "$SCENARIO" ]; then
    echo "Kullanim: ./run_experiment.sh <senaryo_adi>"
    exit 1
fi

echo "=========================================="
echo "SENARYO TESTI BASLIYOR: $SCENARIO"
echo "=========================================="

echo "[1/3] wafw00f ile WAF parmak izi taramasi yapiliyor..."
wafw00f "$TARGET_URL" -v > "$OUTPUT_DIR/${SCENARIO}_wafw00f.txt" 2>&1
grep -E "is behind|No WAF|Generic|seems to be" "$OUTPUT_DIR/${SCENARIO}_wafw00f.txt" || echo "Detayli cikti dosyaya kaydedildi."

echo "[2/3] Normal HTTP istegi gonderiliyor..."
CODE_NORMAL=$(curl -s -o /dev/null -w "%{http_code}" "$TARGET_URL/")

echo "[3/3] Ornek SQL Injection ve XSS istekleri gonderiliyor..."
CODE_SQLI=$(curl -s -o /dev/null -w "%{http_code}" "$TARGET_URL/?id=1%27%20OR%20%271%27=%271")
CODE_XSS=$(curl -s -o /dev/null -w "%{http_code}" "$TARGET_URL/?q=%3Cscript%3Ealert(1)%3C/script%3E")

cat <<INNER > "$OUTPUT_DIR/${SCENARIO}_http_summary.txt"
Senaryo: $SCENARIO
----------------------------------------
Normal Istek (GET /)         -> HTTP $CODE_NORMAL
SQL Injection Testi          -> HTTP $CODE_SQLI
XSS (Cross-Site Scripting)   -> HTTP $CODE_XSS
INNER

cat "$OUTPUT_DIR/${SCENARIO}_http_summary.txt"
echo -e "\n[+] Sonuclar /results/${SCENARIO}_* dosyalarina kaydedildi.\n"