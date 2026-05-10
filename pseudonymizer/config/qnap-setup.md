# QNAP Setup – Pseudonymization Service

## דרישות מוקדמות
- QNAP Container Station מותקן
- שני תיקיות Shared מוצפנות (AES-256) ב-QNAP:
  - `pseudo_mapping` – לטבלת התרגום המוצפנת
  - `pseudo_logs` – ללוגי הביקורת

---

## שלב 1 – יצירת תיקיות מוצפנות ב-QNAP

1. פתח **File Station → Create Shared Folder**
2. סמן **Encrypt this folder** עם AES-256
3. הגדר הרשאות לקבוצה מורשית בלבד
4. חזור על הפעולה לשתי התיקיות

---

## שלב 2 – יצירת מפתח ההצפנה (פעם אחת בלבד)

```bash
# הרץ על המכונה המקומית, לא בענן
python -c "
import secrets
print(secrets.token_bytes(32).hex())
"
# שמור את הפלט בקובץ secrets/pseudo_key.txt
mkdir -p secrets
echo "YOUR_KEY_HERE" > secrets/pseudo_key.txt
chmod 600 secrets/pseudo_key.txt
```

> **אזהרה GDPR:** גבה את המפתח על מדיה פיזית נפרדת (USB מוצפן).
> אובדן המפתח = אובדן גישה לכל הנתונים.

---

## שלב 3 – הרצה ב-QNAP Container Station

```bash
# על QNAP (SSH)
cd /share/CACHEDEV1_DATA/pseudonymizer
docker compose up -d
```

---

## שלב 4 – חסימת גישה חיצונית

ב-QNAP Security Counselor / Firewall:
- אפשר גישה ל-port 8000 **רק** מה-subnet הפנימי
- חסום גישה מהאינטרנט לחלוטין

---

## שימוש בשירות

```bash
# החלפת ת"ז
curl -X POST http://NAS_IP:8000/pseudonymize \
  -H "Content-Type: application/json" \
  -d '{"id": "123456789"}'
# → {"pseudonym": "a3f1..."}

# שחזור (רק מורשים פנימיים)
curl -X POST http://NAS_IP:8000/resolve \
  -H "Content-Type: application/json" \
  -d '{"pseudonym": "a3f1..."}'
# → {"id": "123456789"}
```

---

## עמידה ב-GDPR

| דרישה | יישום |
|-------|-------|
| Art. 4(5) – Pseudonymization | החלפה ב-token רנדומי 128-bit |
| Art. 25 – Privacy by Design | הפרדת volumes, read-only container |
| Art. 32 – Encryption | AES-256-GCM + Docker secrets |
| Art. 30 – Records of processing | כל קריאה מתועדת ב-audit.jsonl |
| Art. 5(1)(e) – Storage limitation | לוגים על volume נפרד לניהול retention |
