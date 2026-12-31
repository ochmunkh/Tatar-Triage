# Шаардлага ба ашиглах

[English](USAGE.md) · [← README](../README.mn.md)

## Шаардлага

- Windows 10 / 11 (Server 2016+ бас ажиллана) · PowerShell 5.1+ (PowerShell 7-г дэмжинэ)
- Linux: Debian/Ubuntu эсвэл RHEL/CentOS/Fedora (bash 4+, coreutils)
- Бүрэн цуглуулгад **Administrator / root** зөвлөж байна.

## Ашиглах

```powershell
# Windows
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force
.\Tatar.ps1 -All -OutputPath E:\Evidence -CaseId IR-2026-014 -Examiner "Enkhbat.O" -Compress
.\Tatar.ps1 -List          # модулиудыг харах
.\Tatar.ps1 -All -DryRun   # төлөвлөгөө харах: гаралтын зам, модулийн дараалал, feed-ийн бэлэн байдал (юу ч бичихгүй)
.\Tatar.ps1 -All -Silent   # автоматжуулалт (exit code буцаана)
```

```bash
# Linux
chmod +x tatar-linux.sh
sudo ./tatar-linux.sh --all --output /mnt/usb/evidence --caseid IR-2026-014 --examiner "Enkhbat.O"
./tatar-linux.sh --list
sudo ./tatar-linux.sh --all --dry-run   # төлөвлөгөө харах (юу ч бичихгүй)
```

### Флагууд

| Флаг | Тайлбар |
|--------|-------------|
| `-Quick` / `--quick` | Хамгийн хүчтэй дохио өгдөг модулиудын багц, ~10 сек. *"Энэ хост дээр ямар нэг зүйл буруу байна уу"* гэдэгт хариулна; `-All` нь *"яаж ийм байдалд хүрсэн бэ"* гэдэгт. Бүрэлдэхүүнийг **хэмжилтээр** сонгосон, `-List` түүнийг тэмдэглэнэ — жагсаалт нэг л газар, кодонд байна. Run нь **Verdict** мөрөөр төгсөнө (console болон `summary.txt`): идэвхтэй High finding-ийн тоотой *LOOK FURTHER*, эсвэл хэдэн модуль ажилласныг хэлсэн *no High finding in the quick profile*. Сүүлийнх нь хост цэвэр гэсэн баталгаа биш |
| `-All` / `--all` | Бүх модулийг ажиллуулна |
| `-Modules a,b,c` | Зөвхөн нэрлэсэн модулиудыг ажиллуулна |
| `-List` | Модулиудыг жагсаагаад гарна |
| `-Help` | Тусламж хэвлээд гарна |
| `-OutputPath <зам>` | Гаралтын үндсэн хавтас (default `C:\Forensic`; **гадаад дискийг илүүд үз**) |
| `-CaseId <id>` | Chain of custody-д бичих case / incident ID |
| `-Examiner <нэр>` | Chain of custody-д бичих шинжээчийн нэр |
| `-Compress` | Төгсгөлд нь гаралтыг zip болгож SHA-256 авна |
| `-CollectHives` | SAM/SECURITY/SYSTEM/SOFTWARE + NTUSER-ийг хадгална (credential материал; EDR сэрэмжлүүлэх боломжтой) |
| `-ExportEvtx` | Бүтэн `.evtx` лог экспортлоно |
| `-MemoryDump` | `tools\winpmem.exe`-ээр санах ойн raw image авна (EDR сэрэмжлүүлэх боломжтой) |
| `-Silent` / `-Quiet` | Консолын **бүх** гаралтыг дарна (banner, явц, төлөв). Файлууд — `tatar.log` ч мөн — хэвээр бичигдэнэ. WinRM / хуваарийн дагуу / автомат run-д зориулав |
| `-DryRun` / `-Preview` | Тодорхойлсон гаралтын хавтас, модулиудыг ажиллах дарааллаар нь, аль gated үйлдэл асаалттайг, allowlist / IOC feed уншигдаж байгаа эсэхийг хэвлээд `0`-ээр гарна — **юу ч үүсгэхгүй, юу ч бичихгүй** |
| `-Allowlist <json>` | Мэдэгдэж байгаа цэвэр finding-ийг зам, Authenticode нийтлэгч, SHA-256, эсвэл ruleId-аар (`rules[]`, шалгалтыг бүхэлд нь; `schema/rules.json`-ийг үз) нууна. Suppressed finding аудитад үлдэнэ, устдаггүй |
| `-IOCFile <json>` | Finding болон цуглуулсан нотолгоог офлайн IOC feed-тэй тулгана (hashes = зөвхөн SHA-256, ips, domains, filenames). Таарвал allowlist-ийг **давж**, High зэрэглэл болгож өсгөнө |
| `-FailOn High` / `--fail-on high` | Идэвхтэй (suppress хийгээгүй) High finding гарвал `3`-аар гарна; exit code-оор салаалдаг RMM / SOAR дуудагчид зориулав. Үүнгүйгээр доорх кодууд өөрчлөгдөхгүй |
| `-FailOn Correlated` / `--fail-on correlated` | Идэвхтэй High finding-ийг өөр finding баталсан үед л (корреляци эсвэл гинжин дүрэм холбосон, `relatedIds`) `3`-аар гарна: хүн дуудах дуудагчид цөөн боловч илүү хүчтэй дохио |
| `-NormalPriority` / `--normal-priority` | CPU-ийн (Linux дээр дискний ч) priority-г хэвийнээр нь үлдээнэ. Анхдагчаар цуглуулагч production хостын нөөцийг булаахгүйн тулд зөвхөн өөрийнхөө priority-г бууруулдаг; өөр юунд ч хүрэхгүй |

### Exit code

`0` = амжилт · `1` = fatal/usage алдаа · `2` = алдаатай дууссан (лог шалга). Заавал утга шаардах флаг (Windows дээр `-OutputPath`, Linux дээр `--output`) утгагүй байвал `1`.

| Code | Утга |
|------|---------|
| `0` | Цуглуулга амжилттай дууссан |
| `1` | Fatal / usage алдаа (юу ч сонгоогүй, утга шаардах флаг утгагүй, гаралтын хавтас үүсгэж чадаагүй, хүчинтэй модуль алга) |
| `2` | Цуглуулга дууссан ч нэг буюу хэд хэдэн алхам алдаа бүртгүүлсэн — `tatar.log`-ийг шалга. Уншигдахгүй `-Allowlist` / `-IOCFile` зам, танигдахгүй флаг, байхгүй модулийн нэр энэ кодоор гарна. |
| `3` | `-FailOn High`-тэй үед: идэвхтэй High finding гарсан; `-FailOn Correlated`-тэй үед: өөр finding баталсан идэвхтэй High (`2`-оос давуу) |

`3` нь алхам алдаа гаргасан эсэхийг хэлэхгүй. Хоёуланг нь мэдэх шаардлагатай бол `summary.txt`-ийн `Errors` мөр (эсвэл `summary.json`-ийн `errorsLogged`)-ийг уншина, энэ нь аль ч тохиолдолд бичигдэнэ.

Скриптийн хажууд `SHA256SUMS.txt` (release бүр хавсаргадаг) байвал цуглуулга эхлэхээс өмнө скриптийг түүнтэй тулгана: үр дүн нь `summary.txt`, `tatar.log`, dry run-ы `Self check` мөр бөгөөд таарахгүй бол алдаа болж бүртгэгдэнэ. Энэ бол бүрэн бүтэн байдлын шалгалт, гарын үсэг биш: гараар засагдсан, дамжуулах явцад эвдэрсэн, дундын флаш дээр солигдсон хуулбарыг илрүүлнэ, харин скриптийг сольж чадах хүн хажууд нь байгаа `SHA256SUMS.txt`-ийг ч сольж чадна. Release өөрөө жинхэнэ эсэхийг `gh attestation verify` харуулна ([SECURITY-TESTING.mn.md](SECURITY-TESTING.mn.md)). Нотолгоо бичих диск дээр 1 GB-аас бага зай байвал цуглуулгын өмнө консол дээр болон WHAT COULD NOT BE CHECKED хэсэгт нэрлэнэ.

## Түгээмэл асуултууд

### Disk image эсвэл memory dump дээр ажиллуулж болох уу?

Болохгүй. Tatar Triage нь ажиллаж буй Windows эсвэл Linux хостоос цуглуулдаг: процесс, холболт, account, registry, event log-ийн талаар ажиллаж буй системээс асуудаг тул хариулах үйлдлийн систем хэрэгтэй. Disk image (E01, dd, VHD) эсвэл memory dump бол файл, ажиллаж буй хост биш. Тэдгээрт зориулсан image авах, шинжлэх хэрэгслийг ашигла, жишээ нь disk image-д Autopsy эсвэл The Sleuth Kit, memory-д Volatility ([AFTER-COLLECTION.mn.md](AFTER-COLLECTION.mn.md), [COMPARISON.mn.md](COMPARISON.mn.md)).

Image доторх зүйлийг заавал ажиллуулах бол image-ийн хуулбарыг устгаж болох виртуал машинд ачаалж тэнд ажиллуул. Ингэхэд үр дүн анхны image-ийг биш, ачаалсан хуулбарыг тодорхойлно. Мөн хуулбарыг ачаалахад түүнд өөрчлөлт ордгийг анхаар.
