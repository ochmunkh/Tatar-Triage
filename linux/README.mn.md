# TATAR Triage Toolkit — Linux хувилбар

[English](README.md) · **Монгол**

<p align="center">
  <img src="https://img.shields.io/badge/version-1.24.2-blue" alt="v1.24.2">
  <img src="https://img.shields.io/badge/shell-bash%205.1%2B-4EAA25?logo=gnubash&logoColor=white" alt="Bash 5+">
  <img src="https://img.shields.io/badge/targets-Debian%2FUbuntu%20%C2%B7%20RHEL%2FCentOS-orange" alt="targets">
  <img src="https://img.shields.io/badge/modules-18-5eead4" alt="18 modules">
  <img src="https://img.shields.io/badge/read--only-first-14b8a6" alt="read-only first">
  <img src="https://img.shields.io/badge/license-MIT-brightgreen" alt="MIT">
</p>

> Хурдан, нэг файлтай, зөвхөн уншихыг эрхэмлэсэн Linux DFIR triage. Windows хувилбартай ижил гаралттай.

`tatar-linux.sh` бол Windows-ийн `Tatar.ps1` цуглуулагчийн Linux хос. Linux хостыг хурдан, зөвхөн уншихыг эрхэмлэн triage хийж, Windows хувилбартай **яг ижил, шинжээчид зориулсан гаралт** үүсгэнэ. `summary.json` schema нь ижил тул Windows, Linux хостын finding нэг SIEM / pipeline руу орно.

Ганц Bash файл, суулгах шаардлагагүй, coreutils-аас өөр хамааралгүй. Хост дээр (эсвэл USB-д) хуулж аваад шууд ажиллуулна.

---

## Шаардлага

- Bash 4+ (5.x зөвлөнө) ба стандарт coreutils
- Debian / Ubuntu **эсвэл** RHEL / CentOS / Fedora (бусад distro ихэвчлэн бас ажиллана)
- **root** зөвлөж байна — зарим artifact (`/etc/shadow`, процессын бүтэн exe link, бүх лог) эрх шаарддаг
- Сонголтоор: `python3` (зөвхөн JSON-ийг цэвэр escape хийхэд ашиглана; `sed` fallback дотор нь бий)

---

## Ашиглах

```bash
# нэг удаа executable болгоно
chmod +x tatar-linux.sh

# бүгдийг ажиллуулах (volatility-ийн дарааллаар)
sudo ./tatar-linux.sh --all

# модулиудыг харах (цуглуулга хийхгүй)
./tatar-linux.sh --list

# диск хүрэхээс өмнө төлөвлөгөөг шалгах: гаралтын зам, модулийн дараалал, аль
# gated үйлдэл асаалттай, allowlist / IOC уншигдаж байгаа эсэх. Юу ч бичихгүй.
sudo ./tatar-linux.sh --all --dry-run --output /mnt/usb/evidence --allowlist allowlist.json

# зөвхөн сонгосон модулиуд
sudo ./tatar-linux.sh --modules network,process,persistence,sshkeys

# гадаад зөөвөрлөгч рүү бүтэн run, case мета, шахаж хэш тооцсон
sudo ./tatar-linux.sh --all --output /mnt/usb/evidence \
     --caseid IR-2026-014 --examiner "Enkhbat.O" --compress

# v1.2: allowlist-ээр шуугианыг хасаж, нотолгоог IOC feed-тэй тулгана
sudo ./tatar-linux.sh --all --allowlist allowlist.json --ioc ioc.json --output /mnt/usb/evidence

# автомат / алсын run: консол гаралтгүй, exit code-оор шалгана
sudo ./tatar-linux.sh --all --silent --output /mnt/usb/evidence
if [ $? -ne 0 ]; then echo "TATAR finished with issues - check tatar.log"; fi
```

### Флагууд

| Флаг | Тайлбар |
|--------|-------------|
| `--quick` | Хамгийн хүчтэй дохио өгдөг модулиудын багц, нэг секундээс бага. *"Энэ хост дээр ямар нэг зүйл буруу байна уу"* гэдэгт хариулна; `--all` нь *"яаж ийм байдалд хүрсэн бэ"* гэдэгт. Бүрэлдэхүүнийг хэмжилтээр сонгосон (`suid` хасагдсан: файлын системийг гүйхэд 4 сек, бусад нь 0.1–0.3 сек), `--list` түүнийг тэмдэглэнэ |
| `--all` | Бүх модулийг ажиллуулна |
| `--modules a,b,c` | Зөвхөн нэрлэсэн модулиудыг ажиллуулна |
| `--list` | Модулиудыг жагсаагаад гарна |
| `--help` | Тусламж хэвлээд гарна |
| `--output <зам>` | Гаралтын үндсэн хавтас (default `/tmp/forensic`; **гадаад зөөвөрлөгчийг илүүд үз**) |
| `--caseid <id>` | Chain of custody-д бичих case / incident ID |
| `--examiner <нэр>` | Chain of custody-д бичих шинжээчийн нэр |
| `--compress` | Төгсгөлд нь гаралтыг `tar.gz` болгож SHA-256 авна |
| `--silent` / `--quiet` | Консолын **бүх** гаралтыг дарна (SSH / cron / алсын run-д) |
| `--dry-run` / `--preview` | Тодорхойлсон гаралтын хавтас, модулиудыг ажиллах дарааллаар нь, аль gated үйлдэл асаалттайг, allowlist / IOC feed уншигдаж байгаа эсэхийг хэвлээд `0`-ээр гарна — **юу ч үүсгэхгүй, юу ч бичихгүй** |
| `--dump-deleted` | Ажиллаж байгаа устгагдсан binary-г `/proc/PID/exe`-ээс сэргээнэ (opt-in; **анхдагчаар унтраалттай**, read-only-first) |
| `--fail-on high` | Идэвхтэй High finding гарвал `3`-аар гарна (RMM / SOAR дуудагчид); үүнгүйгээр доорх кодууд өөрчлөгдөхгүй |
| `--fail-on correlated` | Идэвхтэй High finding-ийг өөр finding баталсан үед л (`relatedIds`) `3`-аар гарна |
| `--normal-priority` | CPU болон дискний priority-г хэвийнээр нь үлдээнэ; анхдагчаар collector `renice -n 10`, `ionice -c 2 -n 7`-тэй ажиллана |
| `--allowlist <json>` | **v1.2** Мэдэгдэж байгаа цэвэр finding-ийг зам, SHA-256, эсвэл dpkg/rpm/pacman/apk багцын эзэмшлээр нууна (доор үз) |
| `--ioc <json>` | **v1.2** Finding болон цуглуулсан нотолгоог офлайн IOC feed-тэй тулгана (доор үз) |

### Exit code

| Code | Утга |
|------|---------|
| `0` | Цуглуулга амжилттай дууссан |
| `1` | Fatal / usage алдаа (юу ч сонгоогүй, утга шаардах флаг утгагүй, гаралтын хавтас үүсгэж чадаагүй, хүчинтэй модуль алга) |
| `2` | Цуглуулга дууссан ч нэг буюу хэд хэдэн алхам алдаа бүртгүүлсэн — `tatar.log`-ийг шалга. Уншигдахгүй `--allowlist` / `--ioc` зам, танигдахгүй флаг, байхгүй модулийн нэр энэ кодоор гарна. |
| `3` | `--fail-on high`-тэй үед: идэвхтэй High finding гарсан; `--fail-on correlated`-тэй үед: өөр finding баталсан идэвхтэй High (`2`-оос давуу) |

---

## Модулиуд (volatility-ийн дарааллаар)

`sysinfo` · `network` · `process` · `sessions` · `users` · `services` · `persistence` · `apps` · `suid` · `sshkeys` · `bashhistory` · `kernelmods` · `indicators` · `hashes` · `logs` · `timeline` · `containers` · `integrity`

Хамрах хүрээ: систем/kernel мэдээлэл, сүлжээний socket · routing · DNS, **`/tmp`-ээс ажиллаж буй ба устгагдсан binary-г илрүүлдэг** process tree, нэвтрэлт (`who`/`last`/`lastb`, auth лог), хэрэглэгч/бүлэг/sudo (**UID-0 ба хоосон нууц үгийн шалгалт**), systemd service ба enabled unit, persistence (cron, systemd timer, `rc.local`, profile скрипт), суулгасан багц (`dpkg`/`rpm`/`pacman`/`apk`), **SUID/SGID** жагсаалт, SSH түлхүүр ба `sshd_config`, shell history, kernel модуль ба taint, сэжигтэй индикатор (бүх хэрэглэгч бичиж болох системийн файл, `/tmp`·`/dev/shm`·`/var/tmp` доторх exec, `/etc`-д саяхан орсон өөрчлөлт, immutable файл), ажиллаж буй binary-ийн SHA-256, чухал логийн хуулбар, файлын өөрчлөлтийн хөнгөн timeline. **v1.1**-д container / cloud context (`containers`), чухал файлын SHA-256 integrity baseline (`integrity`), established холболтын тоо, ажиллаж байгаа устгагдсан binary-г сэргээх сонголт (`--dump-deleted`) нэмэгдсэн.

---

## Allowlist ба IOC (v1.2)

Хоёр нэмэлт JSON оролт, хоёулаа офлайн. Жишээ файлууд repository-ийн үндсэн хавтсанд байна: [`allowlist.sample.json`](../allowlist.sample.json) ба [`ioc.sample.json`](../ioc.sample.json).

**`--allowlist <json>`** нь мэдэгдэж байгаа цэвэр finding-ийг `suppressed` гэж тэмдэглэнэ — тэдгээр нь `suppressReason`-тойгоо `summary.json` / `findings.json`-д аудитын төлөө үлдэх ба зөвхөн үндсэн жагсаалтаас гарна. Тулгалт нь `paths[]` (glob, жишээ нь `/usr/lib/*`), `hashes[]` (binary-ийн SHA-256), эсвэл `"packageOwned": true` үед finding-ийн binary-г `dpkg -S` / `rpm -qf` / `pacman -Qo` / `apk info --who-owns` эзэмшдэг эсэхээр (үйлдвэрлэгчид итгэсэн) явагдана. Энэ түлхүүрийг тохируулаагүй бол унтраалттай: эзэмшил нь файл хаанаас ирснийг хэлдэг болохоос өөрчлөгдөөгүйг баталдаггүй тул асаасан үед сольсон пакетийн binary ч дарагдана. `rules[]` нь энэ орчинд бүх finding нь хэвийн гэж мэдэгдсэн шалгалтуудын ruleId-г (`schema/rules.json`-ийг үз) жагсаана. Энэ нь замаас бүдүүн тул хамгийн сүүлд шалгагдах бөгөөд шалтгаанд дүрмийн нэр бичигдэнэ (`allowlist rule: LNX-SUDO-NOPASSWD`). IOC таарвал дарагдсан finding дахин идэвхжинэ. Зөвхөн Windows-д хамаарах `publishers[]` түлхүүрийг Linux дээр үл тооно; тиймээс нэг allowlist файл хоёр хувилбарт хоёуланд нь тохирно.

**`--ioc <json>`** бол мэдэгдэж буй хортой зүйлсийн feed: `hashes[]` (зөвхөн SHA-256), `ips[]`, `domains[]`, `filenames[]`. *Pass A* нь одоо байгаа finding-уудыг `iocMatch`-аар тэмдэглэнэ; IOC таарвал **allowlist-ийг давж**, нууцалсан finding дахин идэвхжиж `High` / confidence `0.95` болно. *Pass B* нь цуглуулсан нотолгооны хаанаас ч (процесс, socket, хэш тооцсон binary, timeline) олдсон IOC-д зориулж шинэ finding үүсгэх ба Pass A-тай давхцуулахгүй, technique-ийг indicator-ийн төрлөөр тавина — IP → `T1071`, domain → `T1071.004`, filename → `T1204.002`, hash → `T1588.001`.

Хоёр замыг **цуглуулга эхлэхээс өмнө** шалгана. Уншигдахгүй замыг чимээгүй өнгөрөөхгүй: консол дээр сануулж, алдаа бүртгэж, exit code-ыг `2` болгоно.

Finding нь өөрийн нэрлэсэн **бүх** зам цэвэр гэж батлагдсан үед л suppressed болно. Өмнө нь ганц token-оор дүгнэдэг байсан тул `/tmp` доторх файлуудын тухай нэгтгэсэн finding далдлагдаж байсан, учир нь `dpkg -S /tmp` нь `base-files` гэж хариулдаг. Одоо хавтас пакетийн эзэмшлийн дүрмийг хэзээ ч хангахгүй.

Finding-ууд `id`, `confidence`, `suppressed`, `suppressReason`, `iocMatch`, мөн schema 1.3-аас хойш нотолгооны талбарууд `confidenceReason`, `iocIndicator`, `module`, `collected_at`, `paths[]`-ийг авч явах ба summary-д `activeFindingsCount` / `suppressedCount` нэмэгдэнэ (`schemaVersion 1.11`, хуучинтайгаа нийцтэй — дараагийн нэмэлтүүд бүгд заавал биш талбар). 1.9-өөс эхлэн finding бүр `relatedIds[]`-тэй: корреляцийн дүрэм түүнтэй холбосон finding-уудын id. 1.17.3-аас эхлэн `summary.json`, `findings.json` нь technique ID-ууд тулгуурласан MITRE ATT&CK хувилбарыг `attackVersion`-д бичнэ. 1.11-ээс эхлэн finding бүр `ruleId`-тэй: түүнийг гаргасан шалгалтын тогтвортой id (`schema/rules.json`-д жагсаасан).

---
## Нотлох баримтын хамаарал

Нэг artifact дангаараа зөвхөн сэжүүр болно; хоёр бие даасан artifact ижил
**file path** зааж байвал энэ нь илүү хүчтэй нотолгоо. Shell хувилбар нэг нэртэй дүрэм авч явна:

| Дүрэм | Хэзээ ажиллах | Ямар утгатай |
|-------|---------------|--------------|
| **COR-02** `autorun-on-suspect-file` | `persistence` ба `indicators` нэг зам нэрлэвэл | autorun бичлэг нь өөрөө сэжигтэй файл заасан |

`confidence`-ийг `0.85` болгож, `confidenceReason`-д дүрэм, хоёр модуль, нийтлэг
зам, нөгөө finding-ийн id-г бичнэ. Severity-д хүрэхгүй, юу ч нэгтгэхгүй, шинээр
үүсгэхгүй. Хамгийн сүүлд, allowlist болон IOC-ийн дараа ажиллаж, дарагдсан
finding (цэвэр гэж шийдэгдсэн) болон IOC таарсныг (`0.95` нь `0.85`-аас өндөр)
алгасна. Замыг **жижиг/том үсэг ялгаж** харьцуулна, учир нь Linux дээр `/tmp/x`
ба `/Tmp/X` бол өөр файл; Windows хувилбар эсрэг шалтгаанаар үсгийг нэгтгэдэг.
Windows хувилбар мөн `COR-01` (download-then-execute) авч явах ба Linux дээр
түүний хос байхгүй: энд файл интернэтээс ирснийг бүртгэх зүйл байхгүй. Мөн
Windows-ийн Run цонхыг уншдаг `COR-03` (ClickFix-ийн урхи ба түүний илрүүлэлт),
халдлагын хүчтэй шинжийн хажуудах Review finding-ийг өсгөдөг, зөвхөн Windows-ийн
шалгалт дээр суурилсан `COR-04`-өөс `COR-06` гинжин дүрмийг авч явдаг
([Шинжилгээ](../docs/ANALYSIS.mn.md)).

## Цуглуулалт дууслаа. Одоо яах вэ?

Цуглуулалтын дараа «одоо яах вэ» гэсэн асуулт нээлттэй үлддэг байсан. Үүнд гурван гаралт
хариулах бөгөөд аль нь ч цуглуулалтыг удаашруулахгүй:

| Файл | Юунд зориулагдсан |
|---|---|
| `ARTIFACTS.md` | Энэ ажиллагааны гаргасан файл бүр, юунд хариулдаг, юугаар нээх вэ. Машинд шалгагдах `Uncatalogued: N` мөрөөр төгсөнө; CI нь `0`-ээс өөр утгатай бол build амжилтгүй болно. |
| `paste.txt` | Бүтэн ажиллагаа 60-аас цөөн мөрөөр, тикет/чатад наахад. Зориудаар тогтвортой — хугацаа, тоолуур байхгүй, pid нэгтгэгдсэн — тиймээс хоёр paste логийн diff нь хост дээр юу өөрчлөгдсөнийг харуулна. |
| `allowlist.suggested.json` | Энэ хостын finding-уудын замаас гаргасан allowlist-ийн **ноорог**, `--allowlist` уншдаг форматаар. Юу ч шүүдэггүй; итгэхээсээ өмнө илүүдлийг хасаж цэгцэл. |

## Гаралт

```
<output>/<host>_<YYYY-MM-DD_HH-MM-SS>/
├─ TATAR_Report_<host>_<stamp>.txt   # нэгдсэн, хүн уншихад зориулсан тайлан
├─ summary.txt                       # шинжээчид зориулсан triage дүгнэлт + findings
├─ summary.json                      # машин уншихуйц (нэгдсэн schema, SIEM/автоматжуулалт)
├─ findings.json                     # findings-only feed (SOAR / SIEM)
├─ tatar.log                         # ажиллуулалтын лог: START/OK/WARN/FAILED (manifest-д ороогүй)
│                                    # FAILED = тухайн модулийн үндсэн artifact ДУТУУ байна
├─ chain_of_custody.txt              # case / examiner / цаг / скриптийн SHA-256
├─ manifest_sha256.txt               # цуглуулсан файл бүрийн SHA-256
├─ manifest_sha256.txt.sha256        # manifest өөрийнх нь SHA-256 (sha256sum -c manifest_sha256.txt.sha256)
├─ binary_hashes.txt                 # ажиллаж буй binary-ийн SHA-256 (VT/IOC)
├─ timeline.csv                      # саяхны файлын өөрчлөлт
└─ logs/                             # уншигдахаар байсан auth/syslog/wtmp/btmp-ийн хуулбар
```

`summary.json` нь Windows хувилбарынхтай таарна (`platform`, `host`, `os`, `stats`, `severity/category/message/detail` ба `id/confidence/suppressed/suppressReason/iocMatch`, schema 1.3-ын нотолгооны талбарууд `confidenceReason/iocIndicator/module/collected_at/paths`-тай `findings[]`) — тиймээс нэг parser хоёуланг уншина: `stats`-ийн түлхүүрүүд болон тэдгээрийн тоон төрөл хоёр платформ дээр ижил, мөн хоёр хувилбар `manifest_sha256.txt`, `binary_hashes.txt`, `tatar.log`-ийг ижил нэрээр, ижил форматаар бичнэ. Schema: [`schema/summary.schema.json`](../schema/summary.schema.json), SOAR feed-д нь [`schema/findings.schema.json`](../schema/findings.schema.json).

---

## Finding бол сэжүүр, эцсийн дүгнэлт биш

Нэгтгэсэн **сэжигтэй finding**-уудын жагсаалт нь эвристик pattern match дээр тогтдог — UID-0 account, хоосон нууц үг, `/tmp`-ээс эсвэл устгагдсан binary-аас ажиллаж буй процесс, стандарт замаас гадуурх SUID, сэжигтэй cron/history команд, `root`-ийн `authorized_keys`, бүх хэрэглэгч бичиж болох системийн файл гэх мэт. Хууль ёсны програм, админы ердийн ажил ч эдгээрийг үүсгэж болно. **Дүгнэлт гаргахаасаа өмнө сэжүүр бүрийг дэлгэрэнгүй тайлантай тулгаж үргэлж баталгаажуул.**

---

## MITRE ATT&CK (түүвэр)

| Модуль / artifact | Technique |
|---|---|
| `process` (`/tmp`-ээс ажиллаж буй, устгагдсан binary) | T1059 · T1620 (reflective/fileless) |
| `persistence` (cron / systemd / rc.local) | T1053.003 · T1053.006 · T1037 |
| `users` (UID 0 / хоосон нууц үг) | T1136 · T1078 |
| `suid` | T1548.001 (setuid/setgid) |
| `sshkeys` (authorized_keys) | T1098.004 |
| `bashhistory` | T1552.003 |
| `indicators` (бүх хэрэглэгч бичиж болох файл, `/tmp` доторх exec) | T1036 · T1222 |
| `indicators` (файлын нэрээр танигдсан халдагчийн хэрэгсэл) | T1105 |
| `process` · `bashhistory` (алсын storage руу хуулж буй rclone, restic) | T1567.002 |
| `containers` (нээлттэй runtime socket, privileged эсвэл host-ийг mount хийсэн container) | T1611 |
| `network` / `/etc/hosts` | T1071 · T1565.001 |

---

## Анхаарах зүйлс

- **Гадаад зөөвөрлөгч рүү бичихийг зөвлөнө** (`--output /mnt/usb/evidence`). Хостын диск рүү бичвэл устсан файлын ул мөрийг дарж бичиж болзошгүй.
- Цуглуулга дуусахаас өмнө хостыг **restart хийхгүй**.
- Гаралт эмзэг мэдээлэл (лог, түлхүүр, history) агуулж болзошгүй. Шифрлэж, аюулгүй дамжуул.
- Ил тод байхаар бичигдсэн: script-ийг уншиж шалга, SHA-256-ийг нь нийтэл, EDR/AV-гаа унтраах биш, allowlist-д нэм.

## Хязгаарлалт

- Үндсэн triage-ийн хүрээ (18 модуль); бүрэн super-timeline, санах ойн acquisition одоогоор байхгүй.
- `$MFT`-тэй дүйцэхүйц гүн файлын системийн parse хийхгүй (түүнд тусгай хэрэгсэл ашигла).
- Domain / LDAP-д холбогдсон хост: зөвхөн локал `/etc/passwd` (directory enumeration хийхгүй).
- RHEL-ийн логийн зам (`/var/log/secure`, `/var/log/messages`) ба `rpm`-ийг дэмжинэ; маш хуучин / минимал distro дээр зарим хэрэгсэл байхгүй байж болно (тухайн алхам алдаагүйгээр алгасагдаж, лог дээр бүртгэгдэнэ).

## Лиценз

MIT (repository-ийн `LICENSE`-г үз).

## Зохиогч

**Enkhbat.O** — Security Analyst
