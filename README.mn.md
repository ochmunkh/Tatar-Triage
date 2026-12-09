<p align="center">
  <img src="banner.png" alt="TATAR Triage Toolkit" width="880">
</p>

<p align="center">
  <b>Windows (PowerShell) ба Linux (Bash)-д зориулсан хурдан, нэг файлтай DFIR triage: нотолгоог цуглуулж, дүгнэж, эхлээд хаашаа харахыг хэлнэ.</b>
</p>
<p align="center">
  <b><a href="README.md">English</a> · Монгол</b>
</p>

<p align="center">
  <img src="https://github.com/ochmunkh/Tatar-Triage/actions/workflows/ci.yml/badge.svg" alt="CI">
  <img src="https://img.shields.io/badge/version-1.17-blue" alt="v1.17">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0078D6" alt="Windows and Linux">
  <img src="https://img.shields.io/badge/modules-33-5eead4" alt="33 modules">
  <img src="https://img.shields.io/badge/license-MIT-brightgreen" alt="MIT">
</p>

---

Төгсгөлийн төхөөрөмж халдагдсан байж болзошгүй үед олон хэрэгсэл суулгахгүйгээр нотолгоог *хурдан* хадгалах шаардлагатай болдог. TATAR нь чухал түр зуурын болон тогтвортой артефактуудыг volatility-ийн дарааллаар нэг хэшлэгдсэн хавтаст цуглуулж, **review хийх сэжүүрүүдийн** (эцсийн дүгнэлт биш) нэг хуудас дүгнэлт үүсгэнэ.

> Хээрийн нөхцөлд, нэмэлт хамаарал багатай, triage логийг хурдан гаргах шаардлагатай эхний хариу арга хэмжээ авагч, шинжээчдэд зориулав.

> **Юу ч машинаас гардаггүй.** Tatar Triage сүлжээний дуудлага хийдэггүй, телеметри илгээдэггүй, акаунт шаарддаггүй (AV-01). Энгийн хэрэглэгчээр ажиллаж, шалгаж буй хост дээр юуг ч өөрчилдөггүй, юу ч суулгадаггүй (AV-07, AV-08); устгадаг богино хугацааны түр файлаас бусад нь зөвхөн таны заасан нотлох хавтсанд бичдэг. EDR юуг анзаарч болох, амлалт бүр хэрхэн шалгагддаг талаар: [аюулгүй байдлын загвар](docs/SECURITY-MODEL.mn.md).

<p align="center">
  <img src="docs/how-it-works.mn.png" alt="Хэрхэн ажилладаг вэ: цуглуулах, дүгнэх, тайлбарлах" width="880">
</p>

## Triage гэж юу вэ?

Triage гэдэг ойлголт эмнэлгээс гаралтай: эмч өвчтөнд хамгийн эхний үнэлгээг хурдан хийж, юунд тэргүүн ээлжид анхаарахыг шийддэг. Энэ хэрэгсэл мөн адил системийн одоогийн төлөвийг хурдан үнэлж, хамгийн чухал мэдээлэл болон эрсдэлийг ялган харуулна. Sandbox-д malware шинжилдэггүй, Volatility шиг memory dump задлахгүй, Autopsy шиг full-disk forensic хийдэггүй.

## Хурдан эхлэх

**Windows** (PowerShell 5.1+, Administrator эрхтэй ажиллуулахыг зөвлөж байна):

```powershell
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force
.\Tatar.ps1 -All -OutputPath E:\Evidence -CaseId IR-2026-014 -Examiner "Нэр" -Compress
```

Энэ тохиргоо зөвхөн тухайн PowerShell цонхонд үйлчилж, цонхоор хамт дуусна; машины execution policy өөрчлөгдөхгүй.

**Linux** (Bash, root санал болгоно):

```bash
chmod +x linux/tatar-linux.sh
sudo ./linux/tatar-linux.sh --all --output /mnt/usb/evidence --caseid IR-2026-014
```

`-List` / `--list` модулиудыг харуулна, `-DryRun` / `--dry-run` юу ч бичихгүйгээр төлөвлөгөөг шалгана. Run бүр exit code (0 цэвэр, 2 асуудалтай дууссан)-той дуусаж, [`viewer`](tools/viewer.html)-ээр offline нээх боломжтой хавтас үлдээнэ.

Өөрийн indicator байгаа юу? SHA-256 hash, IP, domain, файлын нэрээ [`ioc.sample.json`](ioc.sample.json)-ийн хэлбэртэй JSON файлд хийж `-IOCFile feed.json` (Linux: `--iocfile feed.json`) гэж нэмнэ; sample нь хуулж авах загвар бөгөөд collector өөрийн feed-ийг яг ижилхэн уншина. Таарсан зүйл allowlist-д цэвэрлэгдсэн байсан ч IOC тэмдэгтэй High finding болно. Энэ нь баталгаажуулах lead бөгөөд дүгнэлт биш; [таарцыг хэрхэн хийдэг](docs/MODULES.mn.md).

## Анхны triage

Ажиллуулаад нотлох хавтас дахь `summary.txt`-ийг нээ. Эхэнд finding-ууд хүчтэйгээсээ эхлэн жагсана, тус бүр модуль, ATT&CK техник, үндэслэсэн нотолгоотойгоо. Энэ хэсэг [VALIDATION.md](docs/VALIDATION.md)-ийн Windows Sandbox lab-аас авсан, тэнд stand-in-уудыг зориуд тарьсан:

```text
  [High] (drivers) [T1543.003,T1068] Kernel driver loads from a user-writable folder: tatarlabdrv
        C:\Users\Public\tatarlabdrv.sys | state Stopped, start Auto | Loading a driver needs administrator rights ...
  [High] (process) [T1059.001] Suspicious parent-child: winword.exe -> powershell.exe (PID 6504)
  [High] (indicators) [T1195,T1059.006] ML model file runs code when loaded (pickle calls posix.system): ...\Downloads\lab-model.pkl
  [Review] (process) [T1105] Command line carries a URL to a bare public IP address (9.9.9.9) in PowerShell history, line 2
```

Дараа нь `summary.json`-ийг офлайн [`viewer`](tools/viewer.html)-ээр нээж finding бүрийн дараагийн алхмыг хар, `tatar.log`-оос юу цуглуулж чадаагүйг унш. Finding бол шалгах lead, дүгнэлт биш: хэн ч халдаагүй машин дээр хэдэн Review finding гарах нь хэвийн, түгээмэл гардгийг нь [Цэвэр машин юу харуулдаг вэ](docs/EXPECTED.mn.md) жагсаасан.

## Юу өгдөг вэ

- **Windows 33 / Linux 18 модуль**, RFC 3227 volatility-ийн дарааллаар, нэг output contract (`schemaVersion 1.9`)-той.
- **Цаг биш, минут.** Туршсан Linux систем дээр бүтэн ажиллуулалт 10 секундээс 1 минут, Windows дээр 25 секундээс 3.5 минут үргэлжилсэн, хамгийн удаан нь том төслийн хавтастай хөгжүүлэгчийн машин; `-Quick` хэдхэн секунд ([туршсан орчин](docs/TESTED.mn.md)).
- **Read-only-first.** Хүнд, эсвэл хост дээр өөрчлөлт хийж болзошгүй үйлдлүүд (memory dump, hive save, бүтэн EVTX) анхдагчаар унтраалттай. Нууц үг задлахгүй, тайлахгүй.
- **Энгийн хэрэглэгч, offline, AV-д аюулгүй.** Сүлжээний дуудлага, обфускаци, AV/AMSI bypass үгүй. EDR-д мэдрэгдэж болох үйлдлүүд (`-CollectHives`, `-ExportEvtx`, `-MemoryDump`) таныг асуугаагүй цагт унтраалттай. [Амьд хост дээр юу хийдэг, юу хийдэггүй](docs/AV-SAFETY.md).
- **Баталгаажуулж болох нотолгоо.** Файл бүрийн SHA-256 manifest, chain of custody, release attestation.
- **Тогтвортой дугаартай finding.** Finding бүр тогтвортой `fingerprint`-тэй тул нэг хостын хоёр scan-ийг харьцуулж болно (доорх хэрэгслүүд).

<p align="center">
  <img src="docs/sample_summary.png" alt="Triage дүгнэлт" width="760">
</p>

## Бусад хэрэгсэлтэй харьцуулахад

Хэрэгсэл бүр өөр асуултад хариулдаг. 2026 оны 12-р сарын байдлаар төсөл бүрийн өөрийн хуудаснаас; эх сурвалж, бусад хэрэгсэл, тус бүр юугаараа илүү гэдгийг [харьцуулалт](docs/COMPARISON.md)-аас үзнэ үү (англи хэлээр).

| | KAPE | Velociraptor | UAC | Chainsaw · Hayabusa | **Tatar Triage** |
|---|---|---|---|---|---|
| Юу вэ | Windows цуглуулагч: target-аар файл хуулж, parser ажиллуулна | Сервертэй endpoint платформ; offline цуглуулагч ч үүсгэж чадна | Linux, macOS болон бусад Unix төст системийн цуглуулагч | Windows event log-ийг Sigma болон өөрийн дүрмээр хайна | Амьд triage: цуглуулж, дүгнэж, юуг эхэлж харахыг хэлнэ |
| Ажилладаг систем | Windows | Windows, Linux, macOS | Unix төст систем | Windows, Linux, macOS | Windows (PowerShell 5.1+), Linux (Bash) |
| Хэлбэр | Executable | Executable | Shell script | Executable | Уншиж болох script |
| Finding өгөх эсэх | Ажиллуулсан parser-ээрээ | Таны сонгосон query-гээр, тэр дундаа Sigma | Үгүй, цуглуулна | Тийм, дүрмийн таарал | Тийм, ATT&CK, итгэлцэл, нотолгоо, дараагийн алхамтай |
| Administrator, root-гүйгээр | Заагаагүй | Заагаагүй | Тийм, тугтай, бага цуглуулна | Өгсөн файлыг уншина | Тийм, анхдагчаар, юуг уншиж чадаагүйгээ хэлнэ |
| Олон хост | Хост бүр дээр ажиллуулна | Флотод зориулсан | Хост бүр дээр ажиллуулна | Hayabusa нь Velociraptor-оор дамжин | Хост бүр дээр; scan-уудыг offline харьцуулна |
| Лиценз | Дотоод хэрэглээнд үнэгүй, гуравдагч талын ажилд лиценз | AGPL-3.0 | Apache-2.0 | GPL-3.0 · AGPL-3.0 | MIT |

Тэд хамтран ажилладаг: Tatar Triage хост чухал эсэхийг шийдэж, цуглуулагч түүнийг бүрэн авч, event-log хайгч экспортолсон лог дээр ажиллана.

## Баталгаажуулалт товчоор

1.17.2 дээр хэмжсэн. Эдгээр нь лаб болон туршилтын машины үр дүн, бодит халдлагын илрүүлэлтийн хувь биш; илрүүлээгүй бүр ба шалтгаан нь [баталгаажуулалт](docs/VALIDATION.md)-д бий (англи хэлээр).

| Хэмжилт | Үр дүн |
|---|---|
| Commit бүрт автомат тест | 61 тест script. Windows contract 238, Linux contract 45; аюулгүй байдлын тест 66 (Linux) ба 50 (Windows); бүгд амжилттай |
| Зориуд суулгасан stand-in, Windows Sandbox | 50-аас 45 нь finding болсон; 2 зөвхөн тайланд, 2 илрээгүй (RDP идэвхтэй, Defender зогссон үеийн exclusion), 1 offline үед давтагдахгүй |
| Atomic Red Team, Windows, 60 тест | Ул мөр үлдээсэн 27-гоос: 16 finding, 4 тайланд, 7-г зориуд хамруулаагүй, учир нь тэр шалгалт олохоосоо их хуурамч дохио гаргана. 17 ул мөр үлдээгээгүй; 16 Sandbox-д ажиллаж чадаагүй (сүлжээ, Defender, домэйн байхгүй) |
| Atomic Red Team, Linux, 30 тест | Ул мөр үлдээсэн 8-аас: 4 finding, 4 тайланд. 10 ул мөр үлдээгээгүй; 12 ажиллаагүй эсвэл алгассан (нэг нь бүх файлын системийг устгадаг) |
| Юу ч суулгаагүй хост | 7 систем: High finding байхгүй, 17 Review, тус бүр ердийн зүйл ([цэвэр машин юу харуулдаг вэ](docs/EXPECTED.mn.md)) |
| Бодит систем | 7, Windows 11, Server 2019-өөс Ubuntu, Debian, Kali, Rocky, CentOS хүртэл ([туршсан орчин](docs/TESTED.mn.md)); 3 хуурамч дохио эсвэл цоорхой олдож засагдсан |

## Шинжилгээний хэрэгслүүд

`tools/viewer.html` нь run-ийг хөтчөөр offline уншина. Зөвхөн стандарт сан ашигладаг зургаан жижиг Python хэрэгсэл scan-ийг baseline-тай харьцуулж, timeline гаргаж, бусдаасаа ялгаатай хостыг олж, гаргасан шийдвэрээ тэмдэглэж, finding-ийг SIEM рүү илгээж, ATT&CK Navigator-ийн layer зурна ([шинжилгээний хэрэгслүүд](docs/TOOLS.mn.md)).

## Баримт бичиг

| Унших | Юуны тулд |
|---|---|
| [Ашиглах](docs/USAGE.mn.md) | Шаардлага, бүх сонголт, exit code |
| [Модуль ба ATT&CK](docs/MODULES.mn.md) | Модуль бүр юу цуглуулдаг, техникийн холбоос |
| [Гаралт](docs/OUTPUT.mn.md) | Дүгнэлт, finding, гүйцэтгэлийн лог, хавтасны бүтэц |
| [Нотлох баримтыг шинжлэх](docs/ANALYSIS.mn.md) | Хамаарал, Sigma руу шилжүүлэх, дараагийн алхам |
| [Нотлох баримт юу болох нь](docs/EVIDENCE.mn.md) | `artifactClass`, платформын ялгаа, known-answer шалгалт |
| [Архитектур](docs/ARCHITECTURE.mn.md) | Өгөгдлийн урсгал, finding загвар, allowlist ба IOC |
| [Хэрэглээ ба хязгаарлалт](docs/OPERATIONS.mn.md) | Анхаарах зүйл, AV, мэдэгдэж буй хязгаарлалт |
| [Мэдэгдсэн malware-ийн feed](docs/IOC-FEEDS.mn.md) | Мэдэгдсэн malware-ийг офлайнаар таних: feed юуг барьдаг, хэр том байж болох, хэрхэн бэлдэх |
| [Аюулгүй байдлын загвар](docs/SECURITY-MODEL.mn.md) | Юуг амладаг, амладаггүй, итгэлийн хил, өөрөө хэрхэн шалгах |
| [Цэвэр машин юу харуулдаг вэ](docs/EXPECTED.mn.md) | Халдлагагүй машины гаргадаг Review finding, тэдгээрийг хэрхэн батлах, нуух |
| [Хувийн мэдээлэл ба хадгалалт](docs/PRIVACY.mn.md) | Гаралтын аль нь хувийн мэдээлэл, бага цуглуулах, хаана очих, хэр удаан хадгалах |
| [Алхам алхмаар](docs/WALKTHROUGH.mn.md) · [Playbook](docs/PLAYBOOKS.mn.md) · [Тайлан](docs/REPORTING.mn.md) | Анхны шинжилгээ, finding бүртэй юу хийх, finding-ийг тайланд хэрхэн оруулах |
| [Linux хувилбар](linux/README.mn.md) | Bash цуглуулагч тусдаа |
| [Changelog](CHANGELOG.md) | Бүх release |
| [Аюулгүй байдлын тест](docs/SECURITY-TESTING.md) · [Баталгаажуулалт](docs/VALIDATION.md) · [Туршсан орчин](docs/TESTED.mn.md) | Хэрхэн тестлэгддэг, лабораторийн үр дүн, Atomic Red Team-ийн шалгалт, ажилласан системүүд (англи хэлээр) |
| [Хамрах хүрээ](docs/COVERAGE.md) · [Цуглуулсны дараа](docs/AFTER-COLLECTION.mn.md) · [Харьцуулалт](docs/COMPARISON.md) | Юу цуглуулдаг, юу цуглуулдаггүй, аль хэрэгсэл аль файлыг уншдаг, юугаараа ялгаатай (англи хэлээр) |

Баримт бүр англи хувьтай (`.md`).

## Холбоо барих

**Зохиогч:** Enkhbat.O, Security Analyst ·
[Facebook](https://www.facebook.com/enkhbat.o/) · [GitHub](https://github.com/ochmunkh)

Зөвхөн **зөвшөөрөлтэй** хэрэглээнд: өөрийн эзэмшлийн буюу бичгээр зөвшөөрөл авсан системд ашиглана уу.

Нотлох хавтас нь шалгаж буй хостын нууц мэдээлэл (хэрэглэгч, command line, сүлжээний холболт, файлын нэр) агуулна. Монгол Улсын Кибер аюулгүй байдлын тухай хуулийн 8.5, 9.6-д кибер аюулгүй байдлын эрсдэлийн үнэлгээ, мэдээллийн аюулгүй байдлын аудитын тайланг нууцлахаар заасан тул цуглуулалт эдгээрийн нэг хэсэг бол хавтсыг мөн адил хамгаална: шифрлэж хадгалж, эрх бүхий этгээдэд л дамжуулж, шалгаж буй хост дээр хуулбар үлдээхгүй.

Гаралт хувийн мэдээлэл агуулна. Юу агуулдаг, хэрхэн бага цуглуулах, танай байгууллагын хариулах ёстой хадгалалт ба хариуцлагын асуултууд (UK GDPR, EU GDPR, CCPA г.м.) [Хувийн мэдээлэл ба хадгалалт](docs/PRIVACY.mn.md)-д бий.

Хэрэгсэл дээр өөрөө аюулгүй байдлын асуудал олсон бол [`SECURITY.md`](SECURITY.md)-г үзээд нууцаар мэдэгдээрэй. Хувь нэмэр оруулахыг хүсвэл [`CONTRIBUTING.md`](CONTRIBUTING.md)-г үзнэ үү.

## Лиценз

MIT (`LICENSE`-г үзнэ үү).
