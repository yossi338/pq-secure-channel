# pq-secure-channel

**הצפנה פוסט־קוונטית מקצה לקצה לכל סוג של תקשורת: ממשקי ווב, אפליקציות מובייל, IoT, תקשורת בין שירותים והודעות. נשארת מאובטחת גם כשה־TLS נפתח בדרך, נבדק או נפרץ.**

[English](README.md) · [מפרט PQC-2 (אנגלית)](docs/PROTOCOL_PQC2.md) · [סשנים ל־IoT (אנגלית)](docs/PROTOCOL_SESSION.md) · [סיכום גרסה 0.3 בעברית](docs/he/V0.3.md) · [ניהול מפתחות ו־HSM (אנגלית)](docs/KEY_MANAGEMENT.md) · [TLS פוסט־קוונטי (אנגלית)](docs/PQ_TLS.md) · [מסמך ארכיטקטורה](docs/he/ARCHITECTURE.md) · [מצגת ארכיטקטורה](docs/he/architecture.html)

> העותק הזה בעברית, והמקור הקובע הוא [README.md](README.md) באנגלית.

[![CI](https://github.com/yossi338/pq-secure-channel/actions/workflows/ci.yml/badge.svg)](https://github.com/yossi338/pq-secure-channel/actions/workflows/ci.yml)

> ⚠️ **סטטוס: POC (גרסה 0.6).** כל האלגוריתמים מגיעים ממימושים מוכרים ונבדקים (OpenSSL דרך ספריית
> `cryptography`, וה־JDK בלקוח ה־Java), ונבדקים ב־CI מול וקטורי בדיקה רשמיים. מגרסה 0.3 השילוב
> ההיברידי, פורמט המעטפה וערוץ התקשורת הם **תקנים מפורסמים** (X-Wing, ‏HPKE ‏RFC 9180, ‏Oblivious HTTP
> ‏RFC 9458, ‏Binary HTTP ‏RFC 9292), ונבדקה תאימות מול מימוש עצמאי. השכבה הדקה שלנו מעליהם (חבילת מפתחות
> חתומה, כללי מניעת שליחה חוזרת וביצוע כפול, אימות לקוח), וגם פרוטוקול הסשנים ל־IoT (חדש בגרסאות 0.4 עד 0.6), עדיין **לא** עברו סקירה קריפטוגרפית חיצונית,
> ראו [docs/reviews/EXTERNAL_REVIEW_SCOPE.md](docs/reviews/EXTERNAL_REVIEW_SCOPE.md). אין להשתמש בייצור לפני שלב כזה.

בחבילה `pqchannel` יש שתי שכבות:

| שכבה | מה היא נותנת | למי |
|---|---|---|
| **API למפתחים:** ‏`kem`, ‏`sign`, ‏`envelope`, ‏`hpke` | ML-KEM ו־ML-DSA של NIST, ברירות מחדל בטוחות, KEM היברידי תקני (X-Wing), מעטפות HPKE, ומעבר בין `off`/`hybrid`/`pq` בקונפיגורציה בלבד, עם שגיאות ברורות | כל מפתח אפליקציה |
| **ערוץ PQC-2:** שער OHTTP, ‏`OHTTPClient` ב־Python ולקוח Java | הצפנה מהלקוח עד שער ה־PQ מעל HTTPS, שמחזיקה מעמד גם כשה־TLS נפתח בדרך, עובר בדיקה או נפרץ, עם מפתחות שער פוסט־קוונטיים חתומים ומוצמדים ואימות לקוח אופציונלי | צוותים שמגינים על ממשקים רגישים |

PQC-1, הפרוטוקול שתכננו בעצמנו בגרסה 0.2, נשאר בריפו להשוואה ולזרימות שצריכות סודיות קדימה לכל
סשן (ראו [docs/PROTOCOL.md](docs/PROTOCOL.md)).

---

## התקנה

החבילה עוד לא נמצאת ב־PyPI. הגרסה הראשונה שתפורסם שם היא 0.6.0, ועד אז מתקינים מ־GitHub:

```bash
pip install "pq-secure-channel @ git+https://github.com/yossi338/pq-secure-channel"            # הליבה: kem, sign, envelope, hpke, session. תלויה רק ב־cryptography
pip install "pq-secure-channel[client] @ git+https://github.com/yossi338/pq-secure-channel"    # בתוספת OHTTPClient (לקוח HTTP)
pip install "pq-secure-channel[gateway] @ git+https://github.com/yossi338/pq-secure-channel"   # בתוספת שער ה־PQ ‏(FastAPI / uvicorn)
```

אחרי הפרסום ב־PyPI: `pip install pq-secure-channel` (עם אותן תוספות).

השם ב־PyPI הוא **`pq-secure-channel`**, ושם הייבוא בקוד הוא `pqchannel`. ב־PyPI יש חבילה אחרת, שאינה קשורה
לפרויקט, בשם `pqchannel`. לא להתקין אותה.

דרישות: Python 3.10 ומעלה ו־`cryptography` בגרסה 49 ומעלה (מותקנת אוטומטית). לקוח ה־Java דורש JDK 25 ומעלה, בלי תלויות נוספות.

## התחלה מהירה (פחות מ־5 דקות)

```bash
git clone https://github.com/yossi338/pq-secure-channel.git
cd pq-secure-channel
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
python examples/quickstart.py          # KEM, חתימות, מעטפות
python examples/any_transport.py       # מכשיר מול שרת מעל socket רגיל, בלי HTTP
pip install -e ".[mqtt-demo]" && python -m demo.iot.mqtt_demo   # IoT מעל broker אמיתי של MQTT
```

```python
from pqchannel import kem, sign, envelope

# החלפת מפתחות (FIPS 203)
keys = kem.generate_keypair()
ciphertext, secret = kem.encapsulate(keys.public_key)
assert kem.decapsulate(keys.private_key, ciphertext) == secret

# חתימה דיגיטלית (FIPS 204)
signer = sign.generate_keypair()
sig = sign.sign(signer.private_key, b"approve order 17", context=b"orders-v1")
sign.verify(signer.public_key, b"approve order 17", sig, context=b"orders-v1")   # זורק חריגה אם לא תקין

# הצפנת מעטפה: הצפנת נתונים למפתח ציבורי
sealed = envelope.seal(keys.public_key, b"sensitive record", aad=b"record-1001")
plain = envelope.open(keys.private_key, sealed, aad=b"record-1001")
```

מפתחות, טקסטים מוצפנים וחתימות הם `bytes` רגילים. בתחילת כל אחד יש כותרת של 5 בתים שמזהה את האלגוריתם,
כך שאפשר לשמור ולשלוח אותם כמו שהם, ושני הצדדים תמיד יודעים באיזה אלגוריתם מדובר.

## מצבי עבודה וקונפיגורציה

אותו קוד עובד בכל המצבים, ומחליפים מצב רק דרך הקונפיגורציה:

| מצב | החלפת מפתחות | חתימה | מתי |
|---|---|---|---|
| `hybrid` (ברירת מחדל) | **X-Wing** ‏(X25519 + ML-KEM-768) או **MLKEM1024-P384** | Ed25519 + ML-DSA (שתי החתימות חייבות להיות תקינות) | תקופת מעבר: מאובטח כל עוד **אחד** מהאלגוריתמים לא נשבר |
| `pq` | ML-KEM בלבד (FIPS 203 נקי) | ML-DSA בלבד (FIPS 204 נקי, תואם לכל מימוש תקני) | פוסט־קוונטי מלא |
| `off` | DHKEM(X25519) | Ed25519 בלבד | בדיקות ותאימות למערכות ישנות; נרשמת אזהרה ביומן |

כל KEM הוא KEM תקני של HPKE, וכל מעטפה היא הודעת HPKE תקנית (RFC 9180). לכן הבתים שאחרי כותרת 5 הבתים
תואמים ל־Go ‏`crypto/hpke`, ל־Apple CryptoKit, ל־pyca, לספריות Rust וללקוח ה־Java שלנו. אובייקטים שנוצרו
בגרסה 0.2 (השילוב שתכננו בעצמנו) עדיין נפתחים, אבל לא נוצרים יותר.

פרמטרים: `ML-KEM-768` (ברירת מחדל, רמה 3 של NIST) או `ML-KEM-1024`; `ML-DSA-65` (ברירת מחדל) או `ML-DSA-87` (רמה 5, כנדרש ב־CNSA 2.0).

סדר העדיפויות (הראשון שנמצא קובע):

1. פרמטרים שמועברים לפונקציה: `kem.generate_keypair(mode="pq", param="ML-KEM-1024")`
2. משתני סביבה: `PQC_MODE`, `PQC_KEM`, `PQC_SIG`
3. קובץ הגדרות: הנתיב שב־`PQC_CONFIG`, אחרת `./pqc.toml` או `./pqc.json` (דוגמאות בתיקייה [`config/`](config/))
4. ברירות מחדל: `hybrid`, ‏`ML-KEM-768`, ‏`ML-DSA-65`

```bash
PQC_MODE=pq PQC_KEM=ML-KEM-1024 PQC_SIG=ML-DSA-87 python examples/quickstart.py
PQC_CONFIG=config/pqc.toml python your_app.py
pqchannel info            # מציג את ההגדרות בפועל ואת טבלת הגדלים
```

המצב נקבע ב**יצירת** המפתחות. מפתחות קיימים שומרים על האלגוריתם שלהם, והפונקציות `encapsulate`, `decapsulate`, `verify` ו־`open` קוראות אותו מהמפתח עצמו. לכן מערכות שמשתמשות במפתחות מסוגים שונים ממשיכות לעבוד גם באמצע מעבר.

## שגיאות

כל החריגות יורשות מ־`pqchannel.PQCError`. ההודעות לעולם לא כוללות חומר מפתח או תוכן גלוי.

| חריגה | מתי |
|---|---|
| `ConfigurationError` | מצב או פרמטר לא מוכר, או קובץ הגדרות פגום או חסר |
| `InvalidKeyError` | סוג אובייקט שגוי (למשל מפתח פרטי במקום ציבורי), אלגוריתם לא מוכר, מפתח פגום, או אי־התאמה בין המפתח לטקסט המוצפן |
| `SizeMismatchError` (תת־סוג של `InvalidKeyError`) | אורך שגוי לאלגוריתם (קטוע או מרופד) |
| `InvalidSignatureError` | החתימה לא תקינה (במצב היברידי: אחד החלקים נכשל) |
| `DecryptionError` | אימות המעטפה או הרשומה נכשל (נתונים שונו, מפתח שגוי, `aad` שגוי) |
| `DuplicateRequestError` (תת־סוג של `ReplayError`) | ‏PQC-2: השער כבר טיפל בבקשה עם המזהה הזה ולא ביצע אותה שוב |
| `HandshakeError`, ‏`IntegrityError`, ‏`ReplayError`, ‏`SessionExpiredError` | שגיאות של ערוץ PQC-1 |

## גדלים (בבתים, בלי כותרת 5 הבתים)

| סוג | אלגוריתם | מצב | מפתח ציבורי | מפתח פרטי (seed) | טקסט מוצפן / חתימה |
|---|---|---|---:|---:|---:|
| KEM | DHKEM(X25519) | off | 32 | 32 | 32 |
| KEM | ML-KEM-768 | pq | 1,184 | 64 | 1,088 |
| KEM | ML-KEM-1024 | pq | 1,568 | 64 | 1,568 |
| KEM | X-Wing ‏(X25519 + ML-KEM-768) | hybrid | 1,216 | 32 | 1,120 |
| KEM | MLKEM1024-P384 | hybrid | 1,665 | 112 | 1,665 |
| חתימה | Ed25519 | off | 32 | 32 | 64 |
| חתימה | ML-DSA-65 | pq | 1,952 | 32 | 3,309 |
| חתימה | ML-DSA-87 | pq | 2,592 | 32 | 4,627 |
| חתימה | Ed25519+ML-DSA-65 | hybrid | 1,984 | 64 | 3,373 |
| חתימה | Ed25519+ML-DSA-87 | hybrid | 2,624 | 64 | 4,691 |

הסוד המשותף הוא 32 בתים. תקורת המעטפה היא כותרת, ועוד הטקסט המוצפן של ה־KEM ותג אימות של 16 בתים.
למשל, 1,141 בתים עם X-Wing. כדאי לתכנן לפי זה עמודות במסד הנתונים, כותרות ובאפרים:
חתימה היברידית עם ML-DSA-65 גדולה פי 50 בערך מחתימת Ed25519.

## ביצועים

`python benchmarks/bench.py`. חציון של 200 הרצות במיקרו־שניות (Python 3.13, ‏cryptography 50, שרת לינוקס בענן, x86_64).
אצלכם המספרים יהיו שונים, לכן כדאי להריץ על החומרה שלכם.

| KEM | יצירת מפתח | encapsulate | decapsulate | הצפנת מעטפה 1KB | פתיחת מעטפה 1KB |
|---|---:|---:|---:|---:|---:|
| DHKEM-X25519 | 41 | 63 | 63 | 78 | 79 |
| ML-KEM-768 | 107 | 34 | 98 | 49 | 116 |
| ML-KEM-1024 | 147 | 47 | 135 | 63 | 153 |
| X-Wing | 137 | 92 | 158 | 111 | 178 |
| MLKEM1024-P384 | 513 | 438 | 642 | 467 | 666 |

| חתימה | יצירת מפתח | חתימה 1KB | אימות 1KB |
|---|---:|---:|---:|
| Ed25519 | 41 | 57 | 92 |
| ML-DSA-65 | 174 | 788 | 146 |
| ML-DSA-87 | 227 | 878 | 226 |
| Ed25519+ML-DSA-65 | 200 | 784 | 242 |
| Ed25519+ML-DSA-87 | 260 | 947 | 320 |

התלות היחידה היא `cryptography`, שמגיעה כחבילה מוכנה עם OpenSSL. אין צורך לקמפל שום דבר.

## תקנים ובדיקות

| תקן | שימוש | איך נבדק |
|---|---|---|
| NIST FIPS 203 (ML-KEM) | החלפת מפתחות | וקטורי ACVP רשמיים: יצירת מפתחות (768/1024, 50 וקטורים), בדיקת תקינות מפתח ציבורי (20 וקטורים) |
| NIST FIPS 204 (ML-DSA) | חתימות | וקטורי ACVP רשמיים: יצירת מפתחות (65/87, 50 וקטורים), אימות חתימות (30 וקטורים, כולל context) |
| RFC 7748 ‏(X25519), ‏RFC 8032 ‏(Ed25519) | החלק הקלאסי במצב ההיברידי | וקטורי ה־RFC |
| HPKE ‏(RFC 9180) | מעטפות ו־PQC-2 | וקטורי RFC 9180 הרשמיים (8 צירופים, כולל export) והשוואה בית־בבית מול ה־HPKE של pyca לכל KEM ו־AEAD |
| X-Wing, ‏MLKEM1024-P384 | KEM היברידי | וקטורי X-Wing; שניהם מושווים מול ה־HPKE של pyca |
| OHTTP ‏(RFC 9458), ‏BHTTP ‏(RFC 9292) | ערוץ PQC-2 | הדוגמה של RFC 9292; תאימות בשני הכיוונים מול ספריית `ohttp` הרשמית ב־Rust (מימוש HPKE עצמאי, בלי OpenSSL); לקוח Java מול שער Python |

הווקטורים נמצאים בתיקייה [`tests/kat/`](tests/kat/), עם כתובת המקור (NIST ACVP-Server). יש פער אחד, שנובע ממגבלות הספרייה:
אי אפשר להריץ וקטורי KAT של encapsulate ו־decapsulate ב־ML-KEM, ולא של חתימה דטרמיניסטית ב־ML-DSA, כי הספרייה לא חושפת את
הממשקים הדרושים לזה. המסלולים האלה מכוסים בווקטורי יצירת המפתחות ובבדיקות הלוך־חזור.

בסך הכול יש יותר מ־430 בדיקות (`pytest -q`). הן מכסות:
- שינוי ביט בודד בכל חלק של טקסט מוצפן, חתימה ומעטפה
- קלט קטוע, מרופד, ריק ומסוג שגוי
- שימוש לא נכון באלגוריתמים, והפרדה של חתימה היברידית לחלקים
- כל המצבים וכל הפרמטרים
- סדר העדיפויות בקונפיגורציה וקונפיגורציה שגויה
- אותו קוד קורא שעובד בשלושת המצבים
- תרחישי התקיפה על PQC-1 ועל PQC-2 (שליחה חוזרת, מזהה בקשה כפול, בקשה ישנה, שינוי נתונים, תשובה מזויפת,
  החלפת מפתחות, העתקת חתימת לקוח לבקשה אחרת, זיוף כותרות, 32 בקשות במקביל על לקוח אחד)

ה־CI מריץ את כל זה על Python 3.10 עד 3.13 ועל גרסת `cryptography` המינימלית (49.0.0), וגם את הדוגמה, את
ההדגמה המקומית, את הדגמת ה־Docker, את בדיקות התאימות מול Rust ואת לקוח ה־Java (בדיקה עצמית ובדיקה חיה מול שער ה־Python).

## ערוץ PQC-2 ‏(Oblivious HTTP + X-Wing)

TLS מגן רק בין שתי נקודות הקצה של ה־TLS. בארגון יש הרבה מקומות שבהם הוא נפתח: Load Balancer, ‏WAF,
מערכות TLS Inspection, ‏CDN, מפתח תעודה שנגנב או CA שנפרץ. בנוסף יש את איום **Harvest Now, Decrypt Later**:
תעבורה שמוקלטת היום עלולה להיפתח בעתיד במחשב קוונטי.

‏PQC-2 מצפין כל בקשת HTTP למפתח הפוסט־קוונטי של השער, בלי תלות ב־TLS:

```
 Client ──TLS──►  [ MITM / LB / WAF ]  ──TLS──►  PQ Gateway ──► Backend קיים
   │               רואה רק טקסט מוצפן              │     (תוכן גלוי רק בתוך
   └── OHTTP (RFC 9458): X-Wing HPKE, AES-256-GCM ─┘      גבול האמון של ה־backend)
       מפתחות השער חתומים ב־Ed25519+ML-DSA-65, והלקוח מצמיד את טביעת האצבע
```

- **רק תקנים על הקו:** ‏HPKE עם X-Wing, ‏Oblivious HTTP ו־Binary HTTP. כל מימוש תקני יכול לדבר עם השער,
  וה־CI מוכיח את זה מול ספריית `ohttp` הרשמית ב־Rust.
- **זהות שער פוסט־קוונטית מוצמדת:** המפתחות קצרי החיים של השער מגיעים בחבילה שחתומה במפתח חתימה היברידי
  ארוך טווח. הלקוח מצמיד את טביעת האצבע שלו, ולכן תוקף ששולט ב־TLS לגמרי עדיין לא יכול להחליף מפתחות.
  מפתח החתימה יכול לשבת מחוץ לרשת או ב־HSM.
- **בלי מצב (stateless):** אין לחיצת יד ואין סשנים. לקוח אחד משרת הרבה threads, ואפשר להוסיף שערים בקלות.
- **הגנה משליחה חוזרת ומביצוע כפול:** בקשה מוקלטת לא מתבצעת שוב, וניסיון חוזר אף פעם לא מבצע POST פעמיים
  (מזהה בקשה). דחיות מוחזרות בתוך התשובה המוצפנת והמאומתת, ולכן אי אפשר לזייף אותן.
- **אימות לקוח אופציונלי** בחתימות היברידיות שקשורות לבקשה המוצפנת, ורשימת נתיבים מותרים לכל לקוח.
- **סודיות קדימה:** מלאה לתשובות. לבקשות היא מוגבלת לאורך החיים של מפתח השער (מומלץ להחליף כל יום).
  ‏PQC-1 נשאר זמין לזרימות שדורשות סודיות קדימה לכל סשן.

מפרט מלא (אנגלית): [docs/PROTOCOL_PQC2.md](docs/PROTOCOL_PQC2.md). סיכום בעברית: [docs/he/V0.3.md](docs/he/V0.3.md).

### הדגמה: "גם אם פותחים את ה־TLS, התקשורת לא נפרצת"

```bash
python -m demo.run_local                                  # ארבעה תהליכים על המחשב
docker compose run --build --rm client && docker compose down -v   # חמישה קונטיינרים
```

הלקוח מוגדר **לסמוך על ה־CA של התוקף**, כך שה־TLS לא נותן שום הגנה.

| # | תרחיש | תוצאה |
|---|---|---|
| 0 | קריאת API רגילה ב־HTTPS דרך התוקף | ❌ התוקף קורא שם, תעודת זהות ופרטי כרטיס |
| 1–4 | ‏PQC-1: ציתות, שליחה חוזרת, שינוי ביט, התחזות | ✅ רק טקסט מוצפן / 409 / נדחה / אי־התאמה בטביעת האצבע |
| 5 | אותה קריאה מעל PQC-2 | ✅ התוקף רואה רק X-Wing וטקסט מוצפן |
| 6 | התוקף שולח שוב **POST** מוצפן שהקליט | ✅ לא בוצע (מספור ההזמנות מוכיח את זה) |
| 7 | התוקף משנה ביט אחד בבקשה מוצפנת | ✅ נדחה |
| 8 | התוקף מגיש מפתחות שער משלו | ✅ נדחה: טביעת האצבע של החותם לא תואמת |

### צד שרת: שער PQ לפני שירות קיים (בלי לשנות קוד)

```bash
pqchannel signer-keygen --out signer.json                # פעם אחת; מדפיס את טביעת האצבע ללקוחות
pqchannel ohttp-rotate --signer signer.json \
    --keyring gateway_keys.json --out gateway_bundle.bin  # כל יום: מפתח X-Wing חדש וחבילה חתומה
pqchannel ohttp-serve --keyring gateway_keys.json --bundle gateway_bundle.bin \
    --upstream http://internal-api:8080 --allow-prefix /api/ \
    --tls-cert cert.pem --tls-key key.pem --host 0.0.0.0 --port 9443
```

השער טוען מפתחות חדשים בלי הפעלה מחדש. הוא גם אוכף מגבלת גודל, הגבלת קצב לכל IP, רשימת נתיבים ושיטות
מותרים עם חסימת `..`, מוחק כותרות `X-Forwarded-*` ו־`x-pqc-*` שהלקוח שלח, לא משתף עוגיות בין משתמשים
ומחזיר הודעות שגיאה כלליות. ניהול מפתחות, HSM/KMS והחלפת מפתחות: [docs/KEY_MANAGEMENT.md](docs/KEY_MANAGEMENT.md).

אימות לקוח:

```bash
pqchannel client-keygen --out billing.json                                   # בצד הלקוח
pqchannel clients-add --clients clients.json --id billing --pub billing.pub.json --allow-prefix /api/orders/
pqchannel ohttp-serve ... --clients clients.json                            # בצד השער
```

עם `--clients`, כל בקשה חייבת להיות חתומה על ידי לקוח רשום. כדי לקבל גם בקשות אנונימיות מוסיפים
`--allow-unsigned`, ואז חלות עליהן רק מגבלות הנתיב הכלליות של `--allow-prefix`. השערים מאזינים כברירת
מחדל רק על 127.0.0.1. כדי לחשוף אותם מעבירים `--host 0.0.0.0`, וכשיש לפניהם reverse proxy מוסיפים
`--trusted-proxy CIDR`, כדי שמגבלת הקצב תחול על כל לקוח בנפרד ולא על ה-proxy כולו.

### צד לקוח: Python

```python
from pqchannel import OHTTPClient

with OHTTPClient("https://api.example.com", signer_fingerprint="6da5b50f35...") as c:
    r = c.get("/api/accounts/1001")
    c.post("/api/orders", json={"account_id": "1001", "amount": 950})
```

לאימות לקוח מוסיפים `client_id="billing", client_key=...`. משורת הפקודה:
`pqchannel ohttp-request --url ... --fingerprint ... --path /api/accounts/1001`.

### צד לקוח: Java ‏(JDK 25 ומעלה, בלי תלויות)

```java
import dev.pqchannel.OhttpClient;

OhttpClient c = OhttpClient.builder("https://api.example.com", "6da5b50f35...")
        .clientAuth("billing", Path.of("billing.json"))      // אופציונלי
        .build();
OhttpClient.Response r = c.send("GET", "/api/accounts/1001", Map.of(), null);
```

בנייה: `cd clients/java && mvn package` (או `javac` רגיל). הלקוח משתמש רק בהצפנה של ה־JDK. פרטים:
[clients/java/README.md](clients/java/README.md).

### במקביל: TLS היברידי פוסט־קוונטי בכל מקום

‏PQC-2 הוא שכבת הגנה נוספת לזרימות שעוברות דרך נקודות פתיחת TLS שלא סומכים עליהן שיקראו את המידע. לכל
השאר מפעילים `X25519MLKEM768` ב־TLS (OpenSSL 3.5 ומעלה, nginx, ‏HAProxy, ‏Envoy, ‏Load Balancers בענן)
ובודקים כל קטע עם `pqchannel tls-check host:443`. מדריך: [docs/PQ_TLS.md](docs/PQ_TLS.md).

## כלים לצי (אבות טיפוס)

ארבעה כלים להפעלת הגנה פוסט־קוונטית על צי שלם של מכשירים ושירותים. סקירה וסיור של חמש דקות
(באנגלית): [docs/DIFFERENTIATORS.md](docs/DIFFERENTIATORS.md). הכלים עוד לא עברו סקירה חיצונית.

| פקודה | מה היא עושה |
|---|---|
| `pqchannel exposure scan flows.toml --format html` | מפת חשיפה: איפה מתווך פותח את ה־TLS, באילו קטעים אין TLS פוסט־קוונטי, מה כבר מוגן מקצה לקצה, ומה לתקן ([מפרט](docs/EXPOSURE.md)) |
| `pqchannel edge wrap` / `edge unwrap` | קופסת קצה: הגנה על מכשיר TCP ישן (MQTT, ‏Modbus/TCP) בלי לשנות את הקושחה שלו ([מפרט](docs/EDGE.md)) |
| `pqchannel fleet switch --mode pq --drill` | החלפת אלגוריתם חתומה בכל הצי, עם בדיקה עצמית במכשיר ודוח תרגיל חתום ([מפרט](docs/FLEET.md)) |
| `pqchannel receipts verify`, ‏`ohttp-serve --receipts-log` | קבלות חתומות ב־ML-DSA ומשורשרות בגיבוב לכל בקשה; התוכן עצמו לא נשמר ([מפרט](docs/RECEIPTS.md)) |

## מבנה הריפו

```
src/pqchannel/   kem.py sign.py envelope.py hpke.py config.py errors.py info.py   API למפתחים
                 ohttp.py bhttp.py pqc2.py ohttp_gateway.py ohttp_client.py        ערוץ PQC-2
                 signers.py tlscheck.py cli.py                                     ניהול מפתחות וכלים
                 exposure.py edge.py fleet.py receipts.py (+ *_cli.py)             כלים לצי (אבות טיפוס)
                 crypto.py protocol.py server.py client.py keys.py                 ‏PQC-1 (גרסה 0.2)
clients/java/    לקוח Java ‏(dev.pqchannel), ‏SelfTest ו־InteropTest
interop/         rust-ohttp: בדיקת תאימות מול מימוש ה־OHTTP הרשמי ב־Rust
tests/           בדיקות, וקטורים רשמיים (tests/kat/), ‏PQC-1, ‏PQC-2, תאימות
deploy/tls/      דוגמת nginx עם TLS היברידי פוסט־קוונטי
scripts/         interop_java.sh, hsm_sign_example.py
demo/            backend לדוגמה, תוקף MITM, תרחישים (PQC-1 ו־PQC-2), תשתית מפתחות להדגמה
docs/            PROTOCOL_PQC2.md, PROTOCOL_SESSION.md, KEY_MANAGEMENT.md, PQ_TLS.md, PROTOCOL.md (PQC-1),
                 ARCHITECTURE.md, architecture.html, reviews/   (עותקים בעברית ב־docs/he/)
```

## לא רק ווב

הליבה הופכת כל הודעה לבייטים מוצפנים מקצה לקצה בהצפנה פוסט־קוונטית, ואת הבייטים האלה מעבירים בכל ערוץ
שכבר קיים. ה־TLS, אם יש כזה, הופך לשכבה חיצונית בלבד.

| איפה | איך |
|---|---|
| ווב וממשקי REST | ‏PQC-2: ‏`OHTTPClient` ב־Python, לקוח Java, ושער PQ מול השירות הקיים |
| אפליקציות מובייל | האפליקציה מצמידה את מפתח החתימה של השרת ומצפינה בקשות עם `envelope` / HPKE. כל ספריית HPKE שתומכת ב־X-Wing עובדת איתה (למשל Apple CryptoKit, ‏Go ‏`crypto/hpke`) |
| **IoT ו־MQTT** | **`session`: החלפת מפתחות פוסט־קוונטית אחת, ואחריה 34 בייט נוספים לכל הודעה. ה־broker רואה רק טקסט מוצפן** (בהמשך) |
| תורי הודעות ואירועים | ‏Kafka, ‏RabbitMQ, ‏SQS: ההודעות נשארות מוצפנות גם כשהן שמורות אצל ה־broker, לא רק בזמן ההעברה |
| ‏gRPC, ‏WebSocket, ‏TCP | אותן מעטפות, כגוף ההודעה או כמסגרת |
| קבצים, גיבויים, מייל | `envelope.seal` מצפין קובץ למפתח הציבורי של הנמען |

ראו [examples/any_transport.py](examples/any_transport.py): מכשיר ושרת מחליפים הודעות חתומות, מוצפנות
ומוגנות משליחה חוזרת מעל socket רגיל, בלי HTTP בכלל.

### IoT: סשנים קומפקטיים דרך כל broker

```python
from pqchannel import kem, session, sign

# המכשיר (מקבל בייצור את המפתח הציבורי של השרת וסוד של 32 בייט משלו)
dev, hello = session.DeviceSession.connect(server_public_key, device_id=b"meter-0042", psk=device_psk)
mqtt.publish("dev/meter-0042/hello", hello)                                  # בערך 1.2KB, פעם אחת
mqtt.publish("dev/meter-0042/up", dev.seal(b'{"kwh": 12.7}', aad=b"dev/meter-0042/up"))   # 34 בייט נוספים

# השרת
server = session.SessionServer(server_private_key, device_psks={b"meter-0042": device_psk})
s = server.accept(hello)
s, reading = server.open(message, aad=b"dev/meter-0042/up")
mqtt.publish("dev/meter-0042/down", s.seal(b'{"interval": 60}', aad=b"dev/meter-0042/down"))
```

זיהוי המכשיר באמצעות סוד משותף (PSK) לא מוסיף בייטים. אפשר גם לזהות אותו בחתימה (`signing_key=` /
`device_keys=`), כשהשרת לא אמור להחזיק סודות של מכשירים. שליחה חוזרת (כולל שליחה כפולה של MQTT ב־QoS 1),
שינוי הודעות, התחזות למכשיר ושליחה חוזרת של ה־hello נדחים. שינוי סדר מתון של הודעות מתקבל. וקטורי בדיקה
למימושים בשפות אחרות: `tests/kat/pqchannel_session_v1.json`. `python -m demo.iot.mqtt_demo` מריץ את כל זה מול broker אמיתי,
עם "מרגל" שמאזין ל־`#`. מפרט ומגבלות (אנגלית): [docs/PROTOCOL_SESSION.md](docs/PROTOCOL_SESSION.md).

**סודיות קדימה (אופציונלי, סבב אחד נוסף):** ה־hello שלמעלה חד־כיווני. לכן מי שיגנוב בעתיד את מפתח השרת
(ואת ה־PSK של המכשיר) יוכל לפענח סשנים מוקלטים. כשהערוץ מאפשר תשובה אחת מהשרת, אפשר לפתוח את הסשן עם מפתח זמני,
ואז סשנים מוקלטים נשארים חסויים גם אם כל הסודות לטווח ארוך דולפים:

```python
hs, hello = session.DeviceHandshake.start(server_public_key, device_id=b"meter-0042", psk=device_psk)  # בערך 2.4KB
s = server.accept(hello); mqtt.publish("dev/meter-0042/down", s.ack)        # השרת עונה, בערך 1.1KB
dev = hs.finish(ack)                                                        # המכשיר; משם seal/open כרגיל
```

`SessionServer(..., require_forward_secrecy=True)` דוחה hello חד־כיווני. תכנון ותכונות (אנגלית):
[docs/PROTOCOL_SESSION.md, סעיף 4a](docs/PROTOCOL_SESSION.md#4a-forward-secret-handshake-hello-type-0x04-optional).
וקטורי בדיקה: `tests/kat/pqchannel_session_fs_v1.json`. בינתיים רק ב־Python (עוד לא ב־`pqchannel-c`).

### מיקרו־בקרים: `pqchannel-c` (אב טיפוס)

[`c/`](c/README.md) הוא מימוש ב־C99 של **צד המכשיר** בסשן: התחברות עם X-Wing,‏ ML-KEM-768,‏ ML-KEM-1024 או X25519,
זיהוי מכשיר ב־PSK, הצפנה, ופענוח עם חלון נגד שליחה חוזרת. הוא מיועד לבקרים ממשפחות Cortex-M,‏ RISC-V ו־ESP32.
אין בו heap ואין stdio. הוא כולל את [mlkem-native](https://github.com/pq-code-package/mlkem-native) ואת המימושים
של BearSSL בזמן קבוע ל־AES,‏ GHASH,‏ SHA-256 ו־X25519. הוא משחזר את וקטורי הבדיקה של הסשן בייט־בבייט, ונבדק
בחיבור חי מול ה־`SessionServer` של Python: ‏`make -C c test`. אותן בדיקות רצות גם כקושחה על Cortex-M4 ו־M3
מדומים, יחד עם סשן חי דרך MQTT מהמכשיר המדומה ([c/qemu/](c/qemu/README.md)).

נמדד באמולטור ([bench/](bench/README.md)). מספר הפקודות מדויק, והזמן הוא הערכה לפי כ־1.3 מחזורים לפקודה
ב־Cortex-M4 של 168MHz:

| Cortex-M4, ‏`-O2` | פקודות | ≈ זמן | מחסנית מרבית |
|---|---:|---:|---:|
| התחברות, ML-KEM-768 | ‏1.14M | כ־9ms | ‏17KB |
| התחברות, X-Wing (היברידי) | ‏4.52M | כ־35ms | ‏17KB |
| הצפנה או פענוח של 64 בייט | כ־50k | פחות מ־1ms | ‏2.3KB |

הספרייה תופסת **18KB** פלאש ב־`-Os` (X-Wing ו־ML-KEM-768) ולא צריכה RAM קבוע. מתאים לבקרים עם כ־32KB RAM
ומעלה. לקטנים יותר אפשר להשתמש ב[קופסת הקצה](docs/EDGE.md). לא נסקר חיצונית, ועדיין לא נבדקו ערוצי צד
על חומרה אמיתית.

מימוש שני, שנכתב בנפרד, נמצא בתיקייה [firmware/](firmware/README.md). גם הוא משתמש ב־mlkem-native, אבל
ביתר הפעולות ב־Monocypher וב־mbedTLS. הוא רץ ב־CI על מעבד Arm Cortex-M4 ו־M3 מדומים (QEMU), עובר את
וקטורי הבדיקה של NIST ל־ML-KEM, של X-Wing ושל הסשן, וגם סשן חי מהמכשיר המדומה דרך Mosquitto לשרת
ה־Python. העלות על Cortex-M4: ה־hello לוקח כ־3.8 מיליון פקודות וכ־15KB מחסנית, וכל הודעה כ־17 אלף
פקודות. בסך הכול 26KB בזיכרון ההבזק. כששני מימושים נפרדים מסכימים בייט אחר בייט על אותם וקטורים,
נתפסות טעויות שמימוש אחד שנבדק מול עצמו היה מפספס. מערך הבדיקות של firmware מדבר עם המימוש דרך
[`firmware/port/pqs.h`](firmware/port/pqs.h), כך שבהמשך אפשר להריץ דרכו גם את `c/`. ההדמיה סופרת
פקודות, לא מחזורי שעון או צריכת חשמל. מדידות על לוח אמיתי הן הצעד הבא.

מעטפה היא הודעת HPKE חד־פעמית: היא נותנת סודיות, שלמות וקשירה להקשר דרך `aad`, אבל לא סודיות קדימה לכל
סשן. מומלץ להחליף את מפתח ה־KEM של המקבל באופן קבוע, ולהכניס מונה או חותמת זמן ל־`aad` כשחשוב למנוע
שליחה חוזרת.

## מגבלות

- **עדיין אין סקירה חיצונית** של השכבה שלנו (חבילה חתומה, כללי טריות, אימות לקוח) ושל קוד ה־HPKE שמחבר
  בין הרכיבים. היקף ושאלות: [docs/reviews/EXTERNAL_REVIEW_SCOPE.md](docs/reviews/EXTERNAL_REVIEW_SCOPE.md).
  אין מודול עם אישור FIPS 140-3 (זה תלוי בגרסת ה־OpenSSL או ה־JDK שבשימוש).
- **מטמון שליחה חוזרת לכל שרת בנפרד:** כשיש כמה שערים צריך מטמון משותף (למשל Redis) או לנתב לקוח לשער אחד.
- **שילוב HSM הוא ממשק, לא שילוב שנבדק מול מוצר:** `--signer-cmd` עובד ונבדק מול חותם תוכנה; סקריפט
  ה־PKCS#11 בתיקייה `scripts/` הוא שלד שלא הורץ מול חומרה.
- **סודיות קדימה לבקשות** תלויה באורך החיים של מפתח השער.
- **סשנים ל־IoT הם חדשים (גרסאות 0.4 עד 0.6) ולא נסקרו.** לחיצת היד הרגילה חד־כיוונית (המכשיר שולח hello אחד),
  ולכן **אין בה סודיות קדימה מול גניבה עתידית של המפתח הפרטי של השרת**: מי שיגנוב אותו יוכל לפענח סשנים
  מוקלטים שהשתמשו בו. מומלץ להחליף את מפתח השרת באופן קבוע ולשמור אותו ב־HSM או KMS, או להשתמש בלחיצת היד
  עם סודיות קדימה (`DeviceHandshake`, סבב אחד נוסף, בינתיים רק ב־Python). פרטים (אנגלית): [docs/PROTOCOL_SESSION.md](docs/PROTOCOL_SESSION.md#8-limits).
- **סשנים ל־IoT:** צד השרת רק ב־Python. צד המכשיר קיים ב־Python וב־C (`c/`, אב טיפוס, רק hello חד־כיווני), ועדיין לא נמדד על לוח אמיתי.
- **לקוחות:** ‏Python ו־Java. ב־.NET, ‏Node, ‏Go, ‏Swift ו־Kotlin אפשר להשתמש בכל ספריית OHTTP עם X-Wing ובפורמט החבילה
  הפשוט, אבל אין עדיין ספרייה מוכנה.
- **ה־TLS עדיין חשוב:** ‏PQC-2 לא מחליף TLS היברידי פוסט־קוונטי.

## איך הפרויקט נבנה

רוב הקוד, הבדיקות והתיעוד בריפו נכתבו בעזרת עוזר בינה מלאכותית (Claude של Anthropic), בהכוונה ובבדיקה של
המתחזקים. ב־commits שנעשו כך Claude מופיע ככותב או ככותב שותף. אמצעי הבקרה זהים לכל שינוי, לא משנה מי כתב
אותו: בלי פרימיטיבים קריפטוגרפיים שפיתחנו בעצמנו, וקטורי בדיקה רשמיים, בדיקות תאימות מול מימושים עצמאיים,
fuzzing,‏ sanitizers ו־CI בכל pull request ([CONTRIBUTING.md](CONTRIBUTING.md)). שום דבר מזה לא מחליף סקירה
קריפטוגרפית בלתי תלויה, וזו עוד סיבה לא להשתמש בפרויקט בייצור לפני שתהיה כזו
([docs/reviews/EXTERNAL_REVIEW_SCOPE.md](docs/reviews/EXTERNAL_REVIEW_SCOPE.md)).

## אבטחה

דיווח על חולשות רק בערוץ פרטי: ראו [SECURITY.md](SECURITY.md). תרומה לפרויקט: [CONTRIBUTING.md](CONTRIBUTING.md).

## רישיון

[Apache License 2.0](LICENSE). גרסאות עד 0.3.0 כולל שוחררו תחת רישיון MIT.
