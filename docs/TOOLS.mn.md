# Шинжилгээний хэрэгслүүд

[English](TOOLS.md) · [← README](../README.mn.md) · [Цуглуулсны дараа](AFTER-COLLECTION.mn.md)

Долоон жижиг командын мөрийн хэрэгсэл цуглуулагчийн бичсэн файлууд дээр ажилладаг. Эдгээр нь
зөвхөн уншиж, офлайн ажилладаг, зөвхөн Python 3-ын стандарт сан ашигладаг бөгөөд сэжигтэй хост
дээр юу ч суулгах шаардлагагүй. Шинжээчийн машин дээр ажиллуул.

| Хэрэгсэл | Хариулдаг асуулт | Шаардлага |
|---|---|---|
| `tools/tatar-diff.py` | Baseline-аас хойш энэ хост дээр юу өөрчлөгдсөн бэ? | хоёр скан, schema 1.7 |
| `tools/tatar-timeline.py` | Юу, ямар дарааллаар болсон бэ? | нэг нотлох хавтас |
| `tools/tatar-aggregate.py` | Аль хост бусдаасаа ялгаатай вэ? | олон скан, schema 1.7 |
| `tools/tatar-review.py` | Энэ finding-ийн талаар би өмнө нь юу гэж шийдсэн бэ? | скан, schema 1.7, мөн таны хадгалдаг `reviewed.json` |
| `tools/tatar-siem.py` | Finding-уудыг SIEM рүү яаж оруулах вэ? | нэг буюу хэд хэдэн скан |
| `tools/tatar-navigator.py` | Finding-ууд ATT&CK-ийн аль техникийг заадаг вэ? | нэг буюу хэд хэдэн скан |
| `tools/tatar-loldrivers.py` | Дараагийн run мэдэгдсэн ямар эмзэг эсвэл хортой driver хайх вэ? | таны татсан LOLDrivers-ийн `drivers.json` |

## Baseline diff

    python3 tools/tatar-diff.py BEFORE AFTER [--all] [--json] [--fail-on-new] [--reviews reviewed.json]

BEFORE ба AFTER нь нотлох хавтас, `summary.json` эсвэл `findings.json` байна.
Finding-уудыг run хооронд тогтвортой `fingerprint`-ээр тулгадаг: мессеж дэх
процессын ID эсвэл тоо fingerprint-ийг өөрчлөхгүй, харин өөр порт эсвэл зам өөрчилнө. Үр дүн
дөрвөн бүлэгтэй: шинэ, шийдэгдсэн, өөрчлөгдсөн (ижил fingerprint, өөр `contentHash`:
severity, confidence эсвэл detail өөрчлөгдсөн) ба өөрчлөгдөөгүй. `--fail-on-new`
шинэ зүйл гарвал 2 кодоор гардаг тул хуваарийн дагуу ажилладаг скан дохио өгч чадна. 1.9.0-ээс
өмнөх цуглуулагчийн скан fingerprint-гүй тул таамгаар тулгахын оронд ойлгомжтой
мессежээр татгалзана.
Мөр бүрт finding-ийн `ruleId` (schema 1.11) харагдах бөгөөд `--json` нь `byRule`-ийг
нэмнэ: ruleId тус бүрээр хэдэн finding шинээр гарч, хэд нь шийдэгдсэнийг тоолох тул
хоёр скан хооронд чимээ нь нэмэгдсэн шалгалт нэрээрээ харагдана.

## Нэгдсэн timeline

    python3 tools/tatar-timeline.py EVIDENCE_DIR [--out FILE] [--format timesketch|jsonl] [--since ISO] [--until ISO]

`timeline.csv`-ийг тухайн run-ы finding-уудтай нийлүүлж, UTC-ээр эрэмбэлсэн нэг
жагсаалт болгоно. CSV нь Timesketch-ийн импортолдог баганатай (`message`, `datetime`,
`timestamp_desc`, `data_type`). `=`, `+`, `-` эсвэл `@`-ээр эхэлсэн нүдний өмнө
апостроф нэмнэ. Цагийн бүс заагаагүй цагийг таамаглахгүй; ийм мөрийг stderr дээр тоолно. Windows-ийн
`timeline.csv` 1.9.0-ээс ISO 8601 UTC бичдэг.

## Олон хостыг давхарлах

    python3 tools/tatar-aggregate.py PATH [PATH ...] [--by fingerprint|path] [--format text|csv|json] [--max-hosts N] [--reviews reviewed.json]

Finding бүр (эсвэл finding-ийн нэрлэсэн зам бүр) хэдэн хост дээр байгааг тоолж,
хамгийн ховрыг нь эхэнд жагсаана. Хоёр удаа скан хийсэн хостыг хамгийн сүүлийн
сканаар нь нэг удаа тоолно.

## Хянасан шийдвэр

    python3 tools/tatar-review.py add reviewed.json --scan EVIDENCE_DIR --id TTR-F-007 --verdict good --note "my own scanner" --reviewer NAME
    python3 tools/tatar-review.py apply EVIDENCE_DIR --reviews reviewed.json [--all] [--json] [--fail-on-bad] [--fail-on-unreviewed]

Finding бол сэжүүр, шийдвэр биш. Энэ хэрэгсэл шинжээчийн өөрийн хариултыг түүний хажууд
`fingerprint`-ээр хадгалдаг тул тухайн хостын дараагийн бүх сканд дамжина.
Шийдвэрүүд нь `good` (харсан, хэвийн), `suspicious` (шийдээгүй) ба `bad` (батлагдсан);
бичилтгүй finding нь *unreviewed* байна. `add --scan` нь мөн finding-ийн `contentHash`-ийг
бүртгэдэг: дараа нь finding өөрчлөгдвөл (severity, confidence эсвэл detail), хяналтыг
*stale* гэж мэдээлж, finding дахин unreviewed болно, тиймээс `good` нь муудсан finding-ийг
хэзээ ч нуухгүй. `apply` скан-ыг шийдвэрээр нь бүлэглэнэ; `--fail-on-bad` ба
`--fail-on-unreviewed` скриптэд ашиглахад 2 кодоор гарна. `reviewed.json` нь энгийн JSON,
эрэмбэлэгдсэн, атомик байдлаар бичигддэг бөгөөд version control-д хадгалахад аюулгүй. Буруу
хэлбэртэй файлыг таамаглаж уншихгүй, run-ыг 1 кодоор зогсооно.

`tatar-diff.py --reviews` нь good гэж хянаснаа *шинэ* ба *өөрчлөгдсөн*-өөс нууж
(`reviewedGood`-д тоолно), үлдсэнийг `{bad}`, `{suspicious}` эсвэл `{stale}` гэж
тэмдэглэнэ; `--fail-on-new` дараа нь цэвэрлэгдсэнийг тоохгүй. `tatar-aggregate.py --reviews`
good-уудыг хасаж, `verdict` багана нэмнэ (хамгийн муу шийдвэр давамгайлна).

## SIEM экспорт

    python3 tools/tatar-siem.py PATH [PATH ...] [-o FILE] [--bulk INDEX] [--all] [--reviews reviewed.json]

Finding бүрт нэг ECS хэлбэрийн JSON объект, мөр бүрт нэг (NDJSON). `@timestamp` нь
finding-ийн `collected_at`; UTC биш цагийг хэзээ ч таамаглахгүй (скан-ы цагийг ашиглана,
тэр нь ч UTC биш бол finding-ийг алгасаж, тоолно). `event.*` нь id, dataset ба severity-г
(High 70, Review 40), `rule.id` нь finding-ийн `ruleId`-г (schema 1.11), `threat.*` нь ATT&CK technique id-уудыг, `file.path` нь finding-ийн
нэрлэсэн замуудыг, `tatar.*` нь бусад бүхнийг агуулна: fingerprint, contentHash,
confidence, artifact class, detail, recommendation, evidence болон `--reviews`-тэй үед
шийдвэр. `--bulk INDEX` нь fingerprint ба хостыг `_id` болгон Elasticsearch bulk хэлбэрээр
бичдэг тул нэг скан-ыг хоёр удаа импортолсон ч давхардахгүй. Гаралт нь цэвэр ASCII JSON:
хостоос ирсэн control ба bidirectional тэмдэгтүүд escape хийгдэж ирнэ. 2 код нь зарим
finding алгасагдсан гэсэн үг.

## ATT&CK Navigator layer

    python3 tools/tatar-navigator.py PATH [PATH ...] [-o layer.json] [--name NAME] [--all] [--reviews reviewed.json]

MITRE ATT&CK Navigator-т (enterprise матриц) layer файл бичнэ: finding-ийн нэрлэсэн
technique id бүрт нэг нүд, аль нэг finding нь High бол 100, бүгд Review бол 50 оноотой.
Нүдний тайлбарт finding-уудын тоо ба ангиллыг өгнө. Allowlist-ээр нуугдсан finding-ууд
орохгүй (`--all` тэдгээрийг оруулна); `--reviews`-тэй үед good гэж хянасан finding-ууд
орохгүй, bad-ууд тайлбарт тэмдэглэгдэнэ. Layer нь скан юуг зааж буйг харуулдаг,
юу батлагдсаныг биш. `T1234` эсвэл `T1234.567` хэлбэрийн бус id-уудыг үл тоож,
stderr дээр тоолно. 2 код нь оролт уншигдаагүй гэсэн үг.
Файлыг Navigator-ийн "Open existing layer"-ээр нээ.

## Мэдэгдсэн эмзэг driver (LOLDrivers)

    python3 tools/tatar-loldrivers.py drivers.json [-o ioc.json] [--category all|vulnerable|malicious] [--merge FEED]

LOLDrivers-ийн каталогийг (`https://www.loldrivers.io/api/drivers.json`, та өөрөө татна;
хэрэгсэл сүлжээнд гардаггүй) `-IOCFile` / `--ioc`-д зориулсан IOC feed болгоно. Мэдэгдсэн
sample бүрийн зөвхөн SHA-256-ийг авна: каталог өөрөө нэрс нь хайлтад зориулсан, тулгалтад
биш гэж заасан бөгөөд зөвхөн нэрээр тулгавал нэрээ сольсон хоргүй файлыг ч барина. Windows
хувилбар ажиллаж буй болон автоматаар эхэлдэг kernel driver бүрийг hash хийдэг тул
жагсаалтад байгаа driver хост дээр ачаалагдсан бол IOC-тэй таарч High болно. Таарсан нь
халдлагын нотолгоо биш: driver-ийг хэн, хэзээ суулгасныг ол. Сэнс, RGB гэрэл, overclock-ийн
хэрэгслүүд жагсаалтад орсон эмзэг driver-тэй ирдэг (MSI Afterburner-ийн RTCore64.sys,
Gigabyte-ийн gdrv.sys, ASUS-ийн AsIO.sys). Тиймээс ийм хэрэгсэл суулгасан
машин дээр `--category malicious`-ээр эхэлж, аль хэрэгсэл байх ёстойг
мэдсэнийхээ дараа эмзэг driver-уудыг нэм; эс бөгөөс тайлан тэдгээрийн High finding-аар дүүрнэ. `--merge` нь одоо байгаа
feed-ийн ips, domains, filenames-ийг хадгална. Feed-ийн тайлбарт каталогийн хамгийн шинэ
бичлэг болон каталог файлын SHA-256 бичигдэх тул хуучирсан feed-ийг ялгаж болно. Exit 1
нь каталогийг уншиж эсвэл feed-ийг бичиж чадаагүй, 2 нь нэг ч SHA-256 олдоогүй гэсэн үг.

## Recommendation (schema 1.8)

Finding бүр `recommendation`-тэй: ангиллаар нь сонгогдсон нэг тогтмол дараагийн алхам,
жишээ нь "Hash the file, check where it came from and when it was created, and compare it
with your allowlist before treating it as hostile." Энэ бол шинжээчид өгөх заавар,
шийдвэр биш, мөн finding-ийн агуулгаас хамаарч өөрчлөгддөггүй. Хоёр хувилбар ижил
текстийг агуулдаг; `tests/fixtures/recommendations.tsv` нь тестүүдийн шалгадаг нийтлэг
лавлагаа. Viewer үүнийг "Recommendation" гэж харуулна.

## Хэрэгслүүдийн дараа

Цуглуулсан аль файл шинжээчийн аль хэрэгслийн оролт болох вэ: [AFTER-COLLECTION.mn.md](AFTER-COLLECTION.mn.md).
