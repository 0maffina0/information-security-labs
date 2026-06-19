# Information Security Labs — практический портфель по AppSec и сетевой безопасности

Набор практических лабораторных работ по информационной безопасности от сетевой разведки и IDS до эксплуатации веб-уязвимостей и анализа кода инструментами SAST/DAST.

> Все работы выполнены в **изолированных учебных средах** исключительно в образовательных целях.

## Технологии и инструменты

- **Сети и IDS:** Nmap · Wireshark · Snort
- **Криптография:** GnuPG (PGP), RSA-4096, цифровая подпись
- **СУБД и доступ:** PostgreSQL, ролевая модель (RBAC), GRANT/REVOKE
- **Веб-эксплуатация:** Docker · Docker Compose · curl · Browser DevTools
- **Анализ кода:** Semgrep (SAST) · OWASP ZAP (DAST) · OWASP Dependency-Check (SCA)
- **ОС/окружение:** Linux (Ubuntu), VirtualBox, Bash, PowerShell

## Состав работ

| № | Тема | Ключевые технологии | Уязвимости / навыки |
|---|---|---|---|
| [1](#лаба-1--сетевая-безопасность-nmap-wireshark-snort) | Сетевая безопасность | Nmap, Wireshark, Snort | Сканирование портов, OS fingerprinting, stealth-сканы, сигнатуры IDS |
| [2](#лаба-2--криптография-pgp--gnupg) | Криптография (PGP) | GnuPG, RSA-4096 | Асимметричное шифрование, цифровая подпись, проверка целостности |
| [3](#лаба-3--ролевая-модель-доступа-в-postgresql) | Ролевая модель PostgreSQL | PostgreSQL | Разграничение доступа, минимальные привилегии, роли и наследование |
| [4](#лаба-4--безопасность-веб-приложений-owasp) | Безопасность веб-приложений | Docker, curl, DevTools | Broken Access Control (IDOR), Stored XSS, XXE, SSTI -> RCE, NoSQL Injection |
| [5](#лаба-5--анализ-кода-sast-и-dast) | Анализ кода: SAST и DAST | Semgrep, OWASP ZAP | Поиск уязвимостей в коде, триаж, исправление и Pull Request |

## Что демонстрируют данные работы

- **Цикл безопасной разработки (SSDLC):** от поиска уязвимостей в коде (SAST) до проверки работающего приложения (DAST) и исправления с Pull Request.
- **Анализ защищённости веб-приложений:** ручная эксплуатация пяти классов уязвимостей и понимание, как они чинятся в исходном коде.
- **Чтение чужого кода и поиск проблем безопасности:** разбор находок Semgrep на реальном проекте (OWASP Juice Shop), отделение реальных уязвимостей от ложных срабатываний.
- **Open source инструменты AppSec:** Semgrep, OWASP ZAP, OWASP Dependency-Check, Snort, Wireshark, Nmap.
- **Базовая инфраструктурная безопасность:** сетевая разведка и детект, криптография и подпись, контроль доступа в СУБД.

## Структура репозитория

```
── lab-1-network-security/      # Nmap, Wireshark, Snort
── lab-2-cryptography-pgp/      # GnuPG, RSA, цифровая подпись
── lab-3-postgresql-rbac/       # ролевая модель PostgreSQL
── lab-4-web-vulnerabilities/   # OWASP: IDOR, XSS, XXE, SSTI, NoSQLi
── lab-5-sast-dast/             # Semgrep + OWASP ZAP
```
Каждая папка содержит `report.docx` (оригинальный отчёт со скриншотами) и
`screenshots/` (скриншоты этапов). Подробное описание всех работ — ниже.

---

# Лаба 1 — Сетевая безопасность: Nmap, Wireshark, Snort

**Цель:** освоить методы сетевой разведки и научиться детектировать сетевые атаки средствами анализа трафика и системы обнаружения вторжений (IDS).

**Технологии:** Nmap, Wireshark, Snort, Ubuntu (VirtualBox), сеть Host-Only.

**Стенд:** изолированная лаборатория в VirtualBox с сетью Host-Only — атакующий Windows 11 (Nmap, Wireshark) и цель Ubuntu (Snort IDS, открытый SSH на порту 22).

### Ход работы

**1. Определение ОС через Nmap и анализ трафика в Wireshark**
```bash
nmap -O 192.168.56.102          # определение версии ОС
```
Фильтр в Wireshark по SYN-пакетам:
```
ip.addr == 192.168.56.102 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```
Nmap отправляет серию TCP-пробников и анализирует ответы: `SYN/ACK` от открытых портов, `RST/ACK` от закрытых. По характеристикам стека TCP/IP (флаги, размер окна, **TTL**, TCP options) формируется предположение об ОС (fingerprinting).

**2. Stealth-сканирование** (отличаются набором TCP-флагов и обходом простых фильтров):
```bash
nmap -sS 192.168.56.102   # SYN scan  (полуоткрытое соединение)
nmap -sF 192.168.56.102   # FIN scan  (только флаг FIN)
nmap -sN 192.168.56.102   # NULL scan (без флагов)
nmap -sX 192.168.56.102   # XMAS scan (FIN+PSH+URG)
```

**3. Детект сканирования через Snort (IDS)** — настроена защищаемая сеть и написаны собственные сигнатуры:
```
# /etc/snort/snort.conf
ipvar HOME_NET 192.168.56.0/24

# /etc/snort/rules/local.rules
alert tcp any any -> 192.168.56.102 any (flags:S; flow:stateless; \
  detection_filter:track by_src, count 5, seconds 5; \
  msg:"LAB Possible SYN scan"; sid:1000001; rev:2;)
alert tcp any any -> 192.168.56.102 any (flags:F;   msg:"LAB Possible FIN scan";  sid:1000002;)
alert tcp any any -> 192.168.56.102 any (flags:0;   msg:"LAB Possible NULL scan"; sid:1000003;)
alert tcp any any -> 192.168.56.102 any (flags:FPU; msg:"LAB Possible XMAS scan"; sid:1000004;)
```
```bash
sudo snort -A console -q -c /etc/snort/snort.conf -i enp0s8
```
Сканы детектировались корректно, **без ложных срабатываний** на легитимном трафике.

### Уязвимости и концепции
- **Сетевая разведка** (сканирование портов, OS fingerprinting) — первый этап атаки.
- **Обход IDS:** замедление, случайный порядок портов, фрагментация, decoy, spoofing.
- **IDS vs IPS:** обнаружение и оповещение vs дополнительная блокировка.
- **Signature-based vs anomaly-based** детект; снижение ложных срабатываний через пороги, уточнение правил и корректный `HOME_NET`.

<details>
<summary>Скриншоты этапов работы (23)</summary>

![](lab-1-network-security/screenshots/img01.png)
![](lab-1-network-security/screenshots/img02.png)
![](lab-1-network-security/screenshots/img03.png)
![](lab-1-network-security/screenshots/img04.png)
![](lab-1-network-security/screenshots/img05.png)
![](lab-1-network-security/screenshots/img06.png)
![](lab-1-network-security/screenshots/img07.png)
![](lab-1-network-security/screenshots/img08.png)
![](lab-1-network-security/screenshots/img09.png)
![](lab-1-network-security/screenshots/img10.png)
![](lab-1-network-security/screenshots/img11.png)
![](lab-1-network-security/screenshots/img12.png)
![](lab-1-network-security/screenshots/img13.png)
![](lab-1-network-security/screenshots/img14.png)
![](lab-1-network-security/screenshots/img15.png)
![](lab-1-network-security/screenshots/img16.png)
![](lab-1-network-security/screenshots/img17.png)
![](lab-1-network-security/screenshots/img18.png)
![](lab-1-network-security/screenshots/img19.png)
![](lab-1-network-security/screenshots/img20.png)
![](lab-1-network-security/screenshots/img21.png)
![](lab-1-network-security/screenshots/img22.png)
![](lab-1-network-security/screenshots/img23.png)

</details>

---

# Лаба 2 — Криптография (PGP / GnuPG)

**Цель:** освоить GnuPG, понятия сертификата и ЭЦП, навыки работы с PGP-ключами.

**Технологии:** GnuPG, RSA-4096, сервер ключей.

### Ход работы

**1. Генерация ключевой пары** RSA-4096 со сроком жизни 3 месяца, публикация на сервер ключей, фиксация fingerprint:
```bash
gpg --full-generate-key # RSA 4096, expiry 3m
gpg --keyserver hkps://keyserver.ubuntu.com --send-keys <FINGERPRINT>
```

**2. Шифрованный обмен** — импорт открытого ключа коллеги по fingerprint,
шифрование файла на его ключ, расшифровка полученного своим приватным ключом:
```bash
gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys <FINGERPRINT>
gpg --encrypt --recipient <FINGERPRINT> secret.txt # -> secret.txt.gpg
gpg --decrypt secret_d.txt.gpg
```

**3. Цифровая подпись и проверка целостности:**
```bash
gpg --detach-sign disciplines.txt # отделённая подпись .sig
gpg --verify disciplines_d.txt.sig disciplines_d.txt # -> "Действительная подпись"
```
После изменения файла подпись перестала совпадать:
```
gpg: ПЛОХАЯ подпись
```
Это наглядно показывает: подпись математически привязана к содержимому, и любое изменение документа делает её недействительной.

### Концепции безопасности
- **Симметричное vs асимметричное** шифрование; в PGP — асимметричное (два ключа).
- **Какой ключ для чего:** шифруют **открытым ключом получателя**, подписывают
  **своим приватным ключом**.
- **Атака подмены ключа (MITM):** на сервер можно загрузить поддельный ключ с чужим именем — поэтому критично сверять **fingerprint** лично.
- **Отзыв ключа (revoke)**, защита приватного ключа паролем.
- **Алгоритмы подписи:** RSA (надёжен при 4096 бит), DSA, ECDSA/EdDSA (короче ключ при той же стойкости).

<details>
<summary>Скриншоты этапов работы (9)</summary>

![](lab-2-cryptography-pgp/screenshots/img01.png)
![](lab-2-cryptography-pgp/screenshots/img02.png)
![](lab-2-cryptography-pgp/screenshots/img03.png)
![](lab-2-cryptography-pgp/screenshots/img04.png)
![](lab-2-cryptography-pgp/screenshots/img05.png)
![](lab-2-cryptography-pgp/screenshots/img06.png)
![](lab-2-cryptography-pgp/screenshots/img07.png)
![](lab-2-cryptography-pgp/screenshots/img08.png)
![](lab-2-cryptography-pgp/screenshots/img09.png)

</details>

---

# Лаба 3 — Ролевая модель доступа в PostgreSQL

**Цель:** освоить управление доступом к объектам СУБД через роли, навыки
разграничения прав.

**Технологии:** PostgreSQL.

### Ход работы

**1. Создание ролей** — личная роль-владелец, групповые роли без входа и пользовательские роли с входом, с наследованием прав групп:
```sql
CREATE ROLE maf WITH LOGIN PASSWORD '***';
CREATE ROLE itmo_users   NOLOGIN NOCREATEDB NOCREATEROLE NOSUPERUSER;
CREATE ROLE itmo_readers NOLOGIN NOCREATEDB NOCREATEROLE NOSUPERUSER;
CREATE ROLE itmo_user_1   WITH LOGIN PASSWORD '***';
CREATE ROLE itmo_reader_1 WITH LOGIN PASSWORD '***';
GRANT itmo_users   TO itmo_user_1;
GRANT itmo_readers TO itmo_reader_1;
```

**2. База и привилегии** по принципу минимальных прав:
```sql
CREATE DATABASE lab_3 OWNER maf;
-- группе users — полный CRUD, группе readers — только чтение
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO itmo_users;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO itmo_users;   
-- для автоинкремента
GRANT SELECT ON ALL TABLES IN SCHEMA public TO itmo_readers;
```

**3. Проверка прав:** `itmo_user_1` читает и вставляет данные, но **не может
создать таблицу** (нет прав); `itmo_reader_1` — только чтение, вставка и создание таблиц запрещены. Разграничение работает как задумано.

### Концепции безопасности
- **Принцип минимальных привилегий** — выдаются ровно нужные права, не больше.
- **Роль vs пользователь, владелец vs суперпользователь:** владелец ограничен
своей БД, суперпользователь обходит любые проверки.
- **Многоуровневый контроль доступа:** сеть (`pg_hba.conf`) -> БД -> схема -> таблица -> строка (**RLS**) -> столбец.
- **Защита от brute-force:** `scram-sha-256` вместо `md5`, ограничение IP в `pg_hba.conf`, `fail2ban`, аутентификация по сертификату.
- **Безопасная передача данных:** SSL/TLS, проверка сертификата сервера (анти-MITM), шифрование на уровне приложения (`pgcrypto`).

<details>
<summary>Скриншоты этапов работы (16)</summary>

![](lab-3-postgresql-rbac/screenshots/img01.png)
![](lab-3-postgresql-rbac/screenshots/img02.png)
![](lab-3-postgresql-rbac/screenshots/img03.png)
![](lab-3-postgresql-rbac/screenshots/img04.png)
![](lab-3-postgresql-rbac/screenshots/img05.png)
![](lab-3-postgresql-rbac/screenshots/img06.png)
![](lab-3-postgresql-rbac/screenshots/img07.png)
![](lab-3-postgresql-rbac/screenshots/img08.png)
![](lab-3-postgresql-rbac/screenshots/img09.png)
![](lab-3-postgresql-rbac/screenshots/img10.png)
![](lab-3-postgresql-rbac/screenshots/img11.png)
![](lab-3-postgresql-rbac/screenshots/img12.png)
![](lab-3-postgresql-rbac/screenshots/img13.png)
![](lab-3-postgresql-rbac/screenshots/img14.png)
![](lab-3-postgresql-rbac/screenshots/img15.png)
![](lab-3-postgresql-rbac/screenshots/img16.png)

</details>

---

# Лаба 4 — Безопасность веб-приложений (OWASP)

**Цель:** получить навыки эксплуатации уязвимостей веб-приложений и понять, как они исправляются в коде.

**Технологии:** Docker, Docker Compose, curl, Browser DevTools, намеренно уязвимые приложения. Это центральная AppSec-работа — пять классов уязвимостей.

### Задание 1 — Broken Access Control (IDOR)
Статистика игрока отдавалась по `GET`-запросу с параметром `user`, без проверки прав. Находясь в сессии второго пользователя, удалось получить чужие данные:
```
http://localhost:10005/statistics/data?user=User_1
```
**Опасность:** несанкционированный доступ к чужим данным.

**Исправление:** брать личность из **сессионного токена (cookie)**, а не из URL; параметр `?user=` удалить или сверять с сессией, при несовпадении — `403`.

### Задание 2 — Stored XSS
В форму создания поста внедрён скрипт, который выполнился при открытии поста:
```html
<script>alert(1)</script>
```
**Опасность:** выполнение произвольного JS в браузере жертвы — кража cookie/токена, действия от её имени; при stored XSS срабатывает у всех, кто откроет страницу.

**Исправление:** экранирование вывода, санитизация HTML, безопасные шаблонизаторы, **CSP**.

### Задание 3 — XXE (XML External Entity)
Через `curl` повторена структура POST и подготовлен XML-payload; сервер
обрабатывал внешние XML-сущности, что позволило прочитать локальный файл:
```bash
curl -d @payload.xml http://localhost:10004/contact.php
# payload с внешней сущностью -> чтение /etc/passwd
```
**Опасность:** чтение локальных файлов сервера, доступ к внутренним сервисам,
утечка чувствительных данных.

**Исправление:** запретить внешние сущности и DTD в XML-парсере, использовать
безопасные настройки XML-библиотек.

### Задание 4 — SSTI (Server-Side Template Injection) → RCE
Признак уязвимости — вычисление выражения шаблонизатором:
```
http://localhost:10001/?name=maf{{25*4}}  # -> maf100
```
Эскалация до выполнения команд ОС и чтения файла:
```
http://localhost:10001/?name={{__import__('os').popen('cat /etc/passwd').read()}}
```
**Опасность:** одна из самых тяжёлых уязвимостей — выполнение кода на сервере (RCE), вплоть до полного компрометирования.

**Исправление:** не подставлять ввод в исходник шаблона (только как данные),
безопасный рендеринг, изоляция шаблонизатора, запрет доступа к опасным объектам.

### Задание 5 — NoSQL Injection (MongoDB)
Функция логина подставляла пользовательский ввод в запрос `User.find({ $and: [{ email }, { password }] })` без проверки типов. Передача MongoDB-операторов вместо строк обошла аутентификацию:
```json
{"email":{"$ne":""},"password":{"$ne":""}}
```
(`$ne` = «не равно», `$gt` = «больше чем» — условие становится «истинно для всех»).
**Опасность:** обход аутентификации, доступ к чужим аккаунтам, извлечение данных.

**Исправление:** жёсткая валидация типов (приводить email/password к строке),
запрет передачи объектов-операторов, whitelisting полей.

<details>
<summary>Скриншоты этапов работы (29)</summary>

![](lab-4-web-vulnerabilities/screenshots/img01.png)
![](lab-4-web-vulnerabilities/screenshots/img02.png)
![](lab-4-web-vulnerabilities/screenshots/img03.png)
![](lab-4-web-vulnerabilities/screenshots/img04.png)
![](lab-4-web-vulnerabilities/screenshots/img05.png)
![](lab-4-web-vulnerabilities/screenshots/img06.png)
![](lab-4-web-vulnerabilities/screenshots/img07.png)
![](lab-4-web-vulnerabilities/screenshots/img08.png)
![](lab-4-web-vulnerabilities/screenshots/img09.png)
![](lab-4-web-vulnerabilities/screenshots/img10.png)
![](lab-4-web-vulnerabilities/screenshots/img11.png)
![](lab-4-web-vulnerabilities/screenshots/img12.png)
![](lab-4-web-vulnerabilities/screenshots/img13.png)
![](lab-4-web-vulnerabilities/screenshots/img14.png)
![](lab-4-web-vulnerabilities/screenshots/img15.png)
![](lab-4-web-vulnerabilities/screenshots/img16.png)
![](lab-4-web-vulnerabilities/screenshots/img17.png)
![](lab-4-web-vulnerabilities/screenshots/img18.png)
![](lab-4-web-vulnerabilities/screenshots/img19.png)
![](lab-4-web-vulnerabilities/screenshots/img20.png)
![](lab-4-web-vulnerabilities/screenshots/img21.png)
![](lab-4-web-vulnerabilities/screenshots/img22.png)
![](lab-4-web-vulnerabilities/screenshots/img23.png)
![](lab-4-web-vulnerabilities/screenshots/img24.png)
![](lab-4-web-vulnerabilities/screenshots/img25.png)
![](lab-4-web-vulnerabilities/screenshots/img26.png)
![](lab-4-web-vulnerabilities/screenshots/img27.png)
![](lab-4-web-vulnerabilities/screenshots/img28.png)
![](lab-4-web-vulnerabilities/screenshots/img29.png)

</details>

---

# Лаба 5 — Анализ кода: SAST и DAST

**Цель:** применить статический (SAST) и динамический (DAST) анализ безопасности и научиться интерпретировать результаты.

**Технологии:** Semgrep (SAST), OWASP ZAP (DAST), OWASP Dependency-Check (SCA).

### Часть 1 — SAST (Semgrep) на OWASP Juice Shop
Форк Juice Shop, запуск анализа без выполнения кода:
```bash
semgrep scan --config auto . \
  --output reports/semgrep.txt --json-output reports/semgrep.json \
  --sarif-output reports/semgrep.sarif
```
Проверен 1031 файл, запущено 305 правил, найдено **39 потенциальных проблем**. 

Основные классы находок и их устранение:

| Находка | Суть | Исправление |
|---|---|---|
| **SQL Injection** | конкатенация ввода в SQL-запросы | параметризованные запросы / prepared statements |
| **Hardcoded JWT secret** | приватный ключ прямо в коде | вынести в переменную окружения / хранилище секретов |
| **XSS** | `innerHTML`, ручное экранирование | санитизация, `textContent`, экранирование вывода |
| **Prototype Pollution** | запись в `__proto__` из ввода | запрет опасных ключей, `Map`/`Object.create(null)` |
| **ReDoS** | `new RegExp` из ввода | заранее заданные regex, ограничение ввода |
| **eval()** | выполнение строки как кода | отказ от `eval`, безопасная логика |

**Исправление + Pull Request.** Поправлены две реальные уязвимости и проведён
повторный скан для проверки:
```ts
// routes/search.ts — было: ввод прямо в SQL
// стало: параметризация
models.sequelize.query(
  'SELECT * FROM Products WHERE ((name LIKE :criteria OR description LIKE :criteria) ' +
  'AND deletedAt IS NULL) ORDER BY name',
  { replacements: { criteria: `%${criteria}%` } }
)

// lib/insecurity.ts — было: приватный ключ в коде
// стало: из переменной окружения
const privateKey = process.env.JWT_PRIVATE_KEY?.replace(/\\n/g, '\n')
if (!privateKey) throw new Error('Missing JWT_PRIVATE_KEY environment variable')
```

### Часть 2 — DAST (OWASP ZAP)
Автоматическое сканирование работающего приложения (в отличие от SAST, ZAP
тестирует живое приложение по HTTP). Обнаружены проблемы конфигурации:
- **Missing Content-Security-Policy (CSP)** — Medium;
- **Отсутствие защиты от clickjacking** (`X-Frame-Options` / `frame-ancestors`) — Medium;
- **Cookie без `SameSite`** — Low;
- **Отсутствие `X-Content-Type-Options: nosniff`** — Low;
- **Утечка версии сервера** через заголовок `Server` — Low;
- информационные находки по аутентификации и сессиям.

Отдельно вручную подтверждён **Stored XSS** из лабы 4.

### SAST vs DAST — выводы
- **SAST** ищет уязвимости в **исходном коде** без запуска (SQLi, XSS, секреты, `eval`), запускается рано и часто (на каждый commit/PR), но даёт больше **ложных срабатываний** (например, учебные файлы `codefixes/` Juice Shop).
- **DAST** проверяет **работающее приложение** и находит то, что не видно в коде: заголовки, конфигурацию, поведение сессий; запускается реже (на деплой).
- Порядок: сначала SAST (дешевле чинить рано), затем DAST. Полная автоматизация невозможна — нужны ручной pentest, code review и threat modeling.

<details>
<summary>Скриншоты этапов работы (13)</summary>

![](lab-5-sast-dast/screenshots/img01.png)
![](lab-5-sast-dast/screenshots/img02.png)
![](lab-5-sast-dast/screenshots/img03.png)
![](lab-5-sast-dast/screenshots/img04.png)
![](lab-5-sast-dast/screenshots/img05.png)
![](lab-5-sast-dast/screenshots/img06.png)
![](lab-5-sast-dast/screenshots/img07.png)
![](lab-5-sast-dast/screenshots/img08.png)
![](lab-5-sast-dast/screenshots/img09.png)
![](lab-5-sast-dast/screenshots/img10.png)
![](lab-5-sast-dast/screenshots/img11.png)
![](lab-5-sast-dast/screenshots/img12.png)
![](lab-5-sast-dast/screenshots/img13.png)

</details>

---