# Гаралт, дүгнэлт, лог

[English](OUTPUT.md) · [← README](../README.mn.md)

<p align="center">
  <img src="sample_summary.png" alt="Triage дүгнэлт (1.19.0, lab run)" width="780">
</p>

<p align="center">
  <img src="sample_output_tree.png" alt="Нотолгооны хавтасны бүтэц" width="780">
</p>

<p align="center">
  <img src="sample_report.png" alt="Нэгдсэн тайлан (жишээ, далдалсан өгөгдөл)" width="780">
</p>

<p align="center">
  <img src="viewer.png" alt="Офлайн viewer" width="780">
</p>

## Triage дүгнэлт ба finding

Run бүр шинжээчид зориулсан нэг хуудсаар төгсдөг — IR ахлагч **юуг эхэлж харахаа** мэдэж авна:

- **`summary.txt`** — host / OS / case мета, quick stats (процессын тоо, listening port, established холболт, account, хэш тооцсон binary … платформ бүр дээр ижил түлхүүрүүд) болон severity-ээр эрэмбэлсэн **сэжигтэй finding**-уудын нэгтгэсэн жагсаалт. Finding бүр өөрийн id-гаар эхэлнэ (`TTR-F-001`; `findings.json`, `relatedIds`, viewer ижил id хэрэглэдэг). Анхаарах finding бүр `next :` мөртэй (түүний `recommendation`), correlation дүрэм холбосон бол `linked :` мөртэй. Толгойд `Coverage :` мөр байх бөгөөд NEXT STEPS нь тухайн run-ы өөрийн алхмуудаар эхэлнэ: аль finding-ийг эхэлж нээх, хэдэн модуль бүгдийг хараагүй (root / Administrator-ыг зөвхөн модуль хандалтаас татгалзуулсан үед санал болгоно), usually-normal finding гарсан бол allowlist draft. Нэг дүрэм зөвхөн нэр, зам эсвэл тоогоороо ялгаатай гурваас олон finding гаргавал summary гурвыг нь хэвлээд үлдсэний id-г нэг мөрөнд нэрлэнэ (`... and N more of the same shape`); тоо, `summary.json`, `findings.json` бүгдийг нь хадгална.
- **`summary.json`** — ижил өгөгдөл бүтэцтэй JSON хэлбэрээр (`stats`, `severity/category/message/detail`-тай `findings[]`), SIEM-д залгих эсвэл скриптээр боловсруулахад бэлэн.

Finding-ууд collector-уудаас өөрсдөөс нь гардаг: LOLBAS маягийн command line, обфускацитай скрипт, PsExec-ийн ул мөр, WMI event-subscription consumer, хашилтгүй / хэрэглэгч бичих эрхтэй service-ийн зам, `AlwaysInstallElevated`, security log цэвэрлэсэн (1102) event, temp хавтсанд саяхан үүссэн executable гэх мэт.

> **Чухал:** finding бол автомат pattern match — **review хийх сэжүүр, эцсийн дүгнэлт биш.** Хууль ёсны програм (updater, IT хэрэгсэл) байнга орж ирдэг; дүгнэлт гаргахаасаа өмнө сэжүүр бүрийг дэлгэрэнгүй тайлантай тулгаж баталгаажуул.

`findings.json` дахь finding бүр `fingerprint` (16 hex тэмдэгт) болон `contentHash` агуулна. Fingerprint нь finding-ийн *юу болохыг* хэлнэ: module, artifact class, category, message (process ID эсвэл "12 files" гэх мэт тоо далдлагдана) болон нэрлэсэн замууд. Энэ нь scan хэзээ ажилласнаас хамаарахгүй тул нэг хост дээрх ижил finding scan бүрт ижил fingerprint-тэй байх бөгөөд `tatar-diff.py` үүгээр шинэ, хуучныг ялгана. `contentHash` нь severity, confidence, detail-ийг хамарна, тиймээс хэвээр үлдсэн ч улам дордсон finding *өөрчлөгдсөн* гэж харагдана. Одоо байгаа finding дээрх IOC feed таарц тэр finding-ийн fingerprint-ийг хэвээр үлдээж зөвхөн content hash-ийг өөрчилнө; evidence-д олдсон indicator нь indicator-ийг нэрлэсэн өөрийн finding болох тул indicator бүр өөрийн тогтвортой fingerprint-тэй.

Schema 1.11-ээс эхлэн finding бүр `ruleId` талбартай: түүнийг гаргасан шалгалтын тогтвортой id. Жишээ нь `WIN-PROC-PARENT-CHILD`, `LNX-PROC-MEMFD`, `WIN-TEXT-STAGER`. Fingerprint нь нэг хост дээрх нэг finding-ийг тодорхойлдог бол ruleId нь шалгалтыг тодорхойлно. Иймд нэг шалгалтын гаргасан бүх finding message нь ямар ч үгээр бичигдсэн байсан, аль ч хост, аль ч хувилбарт ижил ruleId-тэй байна. Allowlist-ийн `rules`, `tatar-diff.py` болон нарийвчлалын gate нь message-ийн текст биш, энэ id-г ашиглана. Хоёр collector-ийн гаргаж болох бүх id [`schema/rules.json`](../schema/rules.json)-д edition, category, ердийн severity, богино тайлбартайгаа жагсаагдсан бөгөөд collector-ууд тэр жагсаалттай зөрвөл build унана. Нэг id-г өөр шалгалтад дахин ашиглахгүй: хасагдсан шалгалт id-гаа хамт авч явна.

`summary.txt` нь **What could not be checked** хэсгээр төгснө; schema 1.10-аас `moduleStatus` бүрт `coverage` орно: `Collected`, `Partial`, `AccessDenied`, `NotAvailable`, `Skipped`, `Error`. `status` нь модуль дууссан эсэхийг, `coverage` нь цуглуулсан зүйл бүрэн дүр зураг мөн эсэхийг хэлнэ. Хоосон хэсэгт итгэхээсээ өмнө энэ хэсгийг унш: унасан (`Error`) эсвэл уншиж чадаагүй (`AccessDenied`) модуль нь хараад юм олоогүй модулийнхтай яг ижил хоосон гаралт өгдөг бөгөөд зөвхөн энэ хоёрыг ялгаж өгнө. Энэ үг нь тухайн модулийн `moduleLimitations` бичлэгүүдээс гаргаж авсан тул үнэний нэг эх сурвалжтай; танигдаагүй зүйл `Partial` болох бөгөөд энэ нь мөн хамрах хүрээ дутуу гэсэн үг.

Schema 1.10-аас эхлэн finding бүр `usuallyNormal` талбартай болсон бөгөөд `summary.json`-д `attentionCount`, `usuallyNormalCount` нэмэгдсэн (хоёр нь нийлээд үргэлж `activeFindingsCount` болно). Finding нь хүн огт хүрээгүй машин дээр ч гардаг хэлбэртэй бол — [EXPECTED.mn.md](EXPECTED.mn.md)-д жагсаасан — `usuallyNormal` болно. Энэ нь **унших дараалал бөгөөд severity ч биш, дарагдсан гэсэн үг ч биш**: finding severity-гээ хэвээр хадгалж, `findings[]`-д үлдэх бөгөөд `summary.txt` түүнийг нуухын оронд `USUALLY NORMAL` гэсэн тусдаа гарчгийн дор жагсаана. Ийнхүү цэвэр хост бүрт гардаг арваад finding доор анхаарах хоёр гурав нь булагдахгүй. `High` finding хэзээ ч usually normal болохгүй. Severity-гээр шүүдэг уншигч өмнөхтэй яг ижлийг харна.

Schema 1.9-өөс эхлэн finding бүр `relatedIds[]` талбартай: корреляцийн дүрэм (COR-01, COR-02, COR-03) тухайн finding-тэй холбосон, мөн баримт бичиг дэх бусад finding-уудын id эрэмбэлэгдсэн байдлаар орно. Холбоос хоёр талд хоёуланд нь бичигдэх бөгөөд confidence өссөн эсэхээс хамаарахгүй. Юу ч холбогдоогүй бол хоосон. Id нь run бүрт шинээр дугаарлагддаг; scan хооронд холбоосыг дагахдаа холбогдсон finding-ийн fingerprint-ийг ашигла (`tatar-siem.py` хоёуланг нь бичдэг).

## Ажиллуулалтын лог (`tatar.log`)

Run бүр нотолгооны хажууд цаг тэмдэгтэй ажиллуулалтын лог бичнэ:

```
[2026-07-10 22:26:16.693] [START ] module sysinfo (6/33)
[2026-07-10 22:26:17.721] [OK    ] module sysinfo finished in 1s
[2026-07-10 22:26:17.751] [START ] module hives (26/33)
[2026-07-10 22:26:17.995] [ERROR ] Hives failed: Access denied
[2026-07-10 22:26:17.996] [WARN  ] module hives finished in 0.2s with 1 error(s)
```

`tatar.log` бол **ажиллагааны** лог бөгөөд manifest-ийн hash гарсны дараа ч үргэлжлэн бичигддэг тул `manifest_sha256.txt`-д **зориудаар оруулаагүй**. Нотолгооны бусад файл бүгд ердийнхөөрөө hash хийгдэнэ. Manifest өөрийгөө hash хийж чадахгүй тул түүний SHA-256-г ажиллагааны төгсгөлд хэвлэж, хажууд нь `manifest_sha256.txt.sha256` болгон хадгална.

## Гаралт

```
<OutputPath>/<HOST>_<YYYY-MM-DD_HH-mm-ss>/
├─ ARTIFACTS.md                      # файл бүр юу болох, юугаар нээхийг хэлнэ   (ШИНЭ)
├─ paste.txt                         # бүтэн ажиллагаа <60 мөрөөр, тикетэд наахад (ШИНЭ)
├─ allowlist.suggested.json          # энэ хостын allowlist-ийн НООРОГ             (ШИНЭ)
├─ TATAR_Report_<HOST>_<stamp>.txt   # нэгдсэн, хүн уншихад зориулсан тайлан
├─ summary.txt                       # шинжээчид зориулсан triage дүгнэлт + findings
├─ summary.json                      # нэгдсэн schema (SIEM/автоматжуулалт)
├─ findings.json                     # findings-only feed (SOAR/SIEM)
├─ tatar.log                         # ажиллуулалтын лог, мөн юуг цуглуулж ЧАДААГҮЙ нь
├─ chain_of_custody.txt              # case/examiner/цаг/скриптийн hash
├─ manifest_sha256.txt               # файл бүрийн SHA-256 (`sha256sum -c`-гээр шалгаж болно)
├─ manifest_sha256.txt.sha256        # manifest өөрийнх нь SHA-256 (`sha256sum -c manifest_sha256.txt.sha256`)
├─ timeline.csv · binary_hashes.txt · external_ips.txt · ...
└─ (optional) TATAR_<HOST>_<stamp>.zip (+ .sha256)
```

## Schema-ийн тогтвортой байдал

`summary.json` болон `findings.json` нь `schemaVersion`-тэй. Түүнийг өөрчлөх дүрэм:

- **Minor хувилбар (1.9-өөс 1.10) зөвхөн нэмнэ.** Шинэ талбар заавал биш тул хуучин run-ы гаралт хүчинтэй хэвээр, талбарыг мэдэхгүй уншигч түүнийг алгасаж болно. Талбар устгахгүй, нэрийг нь өөрчлөхгүй, утгыг нь шинэ болгохгүй, одоо байгаа талбарын авч болох утгыг хасахгүй.
- **Major хувилбар (1.x-ээс 2.0) л эвдэх өөрчлөлтийн газар:** устгасан эсвэл нэр нь өөрчлөгдсөн талбар, өөрчлөгдсөн төрөл, одоо байгаа утгын шинэ утга. CHANGELOG-т эвдэх өөрчлөлт гэж нэрлэж, талбар бүрээр жагсаана.
- **Хоёр хэвлэл ижил `schemaVersion` бичнэ,** хоёр талын CI contract тест тэдгээрийг ижил дүрмээр шалгана.
- **Хаалттай жагсаалт major хувилбар дотор зөвхөн өснө:** `severity` нь `High` эсвэл `Review` хэвээр, шинэ `category` эсвэл `artifactClass` нэмэгдэнэ, хуучныг өөр утгаар хэрэглэхгүй.
- **`attackVersion` нь technique ID-ууд аль ATT&CK хувилбарт тулгуурласныг нэрлэнэ.** Шинэ ATT&CK хувилбар руу шилжихэд ID өөрчлөгдөж болох тул талбар нь mapping аль матрицын дагуу хийгдсэнийг хэлнэ.
