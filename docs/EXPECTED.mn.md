# Цэвэр машин юу харуулдаг вэ

[English](EXPECTED.md) · [← README](../README.mn.md) · [Туршсан орчин](TESTED.mn.md)

Хэн ч халдаагүй машин дээрх анхны ажиллуулалт хоосон гарах нь ховор. Доорх finding бүр юу ч суулгаагүй туршилтын машин дээр гарсан бөгөөд тус бүрийг ердийн зүйлтэй холбож тайлбарласан. Эдгээр нь High биш, Review бөгөөд эхний удаа нэг удаа нягталж харах хэрэгтэй: хүлээгээгүй газар гарвал ижил finding жинхэнэ сэжүүр болно. [Туршсан орчин](TESTED.mn.md)-д байгаа, юу ч суулгаагүй долоон систем дээр 1.17.1-ийн засварын дараа нэг ч High finding гараагүй.

## Linux

| Finding | Ихэвчлэн хаанаас | Батлах | Дараа нь нуух |
|---|---|---|---|
| `sudoers grants NOPASSWD in ...` | Cloud image (`90-cloud-init-users`), VM image (`/etc/sudoers` дахь `%sudo` эсвэл `%wheel`), Kali-гийн өөрийн пакет (`kali-grant-root`, `ospd-openvas`) | Мөрийг хэн, хэзээ нэмсэн; тэр бүртгэл нууц үггүй root авах ёстой эсэх | Файлыг пакет суулгасан бол allowlist-ийн `packageOwned`, эс бөгөөс файлын замыг `paths`-д |
| `root has authorized_keys` | Root-д түлхүүрээр тохируулсан cloud сервер | Түлхүүр бүр таны таних хүнийх эсэх | Файлын замыг `paths`-д |
| `Kernel module is out-of-tree or unsigned` / `N kernel modules are out-of-tree or unsigned` | VirtualBox Guest Additions, NVIDIA болон DKMS-ээр бүтээсэн бусад драйвер | Модулиудыг аль пакет эсвэл суулгагч авчирсан | Модулийн замыг `paths`-д. Нэг драйверийн пакет хэдэн модуль суулгадаг тул тэдгээрийг НЭГ finding болгож, тус бүрийг нэрлэнэ |
| `SUID binary outside standard paths` / `N SUID binaries outside standard paths` | `/opt` доорх VirtualBox Guest Additions | Файл бүр нэрлэгдсэн бүтээгдэхүүнийх эсэх | Файлын замыг `paths`-д. Нэг хавтаст хэд хэдэн байвал НЭГ finding болгож, зам бүрийг нэрлэнэ |
| `Running process from a deleted binary that its package has since replaced` | Service дахин эхлэхийг хүлээж буй шинэчлэл (ихэвчлэн unattended-upgrades) | Пакетын менежер шинэ файлыг баталсан; service-ийг дахин эхлүүл | Service-ийг дахин эхлүүлбэл алга болно |

## Windows

| Finding | Ихэвчлэн хаанаас | Батлах | Дараа нь нуух |
|---|---|---|---|
| `local Administrators member(s) besides the built-in account` | Машиныг тохируулсан бүртгэл; Windows Sandbox-ийн өөрийн бүртгэл | Гишүүн бүр таны таних хүн эсвэл service эсэх | Нэг хэрэглэгчтэй ихэнх машинд хэвийн; сануулга болгон үлдээ |
| `Enabled local account with NO password required` (Review) | Нууц үгтэй бүртгэл дээрх бодлогын туг | Detail дахь нууц үгийн огноо; `net user NAME /passwordreq:yes` | Тугийг тохируулбал алга болно |
| `Executable or container downloaded from the internet` | Downloads дахь суулгагч, хэрэгсэл | Хаанаас ирсэн, ажиллуулсан эсэх | Файлын замыг `paths`-д, эсвэл зөөх |
| `Suspicious pattern '...' in ...` | Төсөл, хэрэгсэл, temp хавтас дахь `eval`, `IEX`, `-EncodedCommand`-ийг зөв шалтгаанаар ашигладаг script | Хэний script вэ | Хавтсыг `paths`-д |
| `executable file(s) written to temp/appdata locations` | Өөрийгөө задалж буй суулгагч, шинэчлэгч | Detail-д нэрлэсэн хамгийн том хавтсууд | Ихэвчлэн үлдээ; нэг нэгтгэсэн finding |
| `Remote access / RMM tool present` | Хэн нэгний суулгасан AnyDesk, TeamViewer г.м. | Хэрэгсэл зөвшөөрөгдсөн эсэх | Хэрэгслийн хавтсыг `paths`-д |
| `Microsoft Defender detected ... and stopped it` | Defender аль хэдийн quarantine хийсэн зүйл | Хэрхэн ирсэн, Defender зогсоохоос өмнө ажилласан эсэх | Нуух шаардлагагүй: энэ бол түүх бөгөөд цаг хугацаа өнгөрөхөд логоос алга болно |
| `Microsoft Defender detected ...; its action is not on record` | 30 хоногоос хуучин, action event нь Defender-ийн логоос гарсан илрүүлэлт | Илрүүлэлтийн зам, огноо; файл одоо байгаа эсэх | Нуух зүйлгүй: энэ бол түүх |
| `NT SERVICE\... was added to ...` (event 4732) | Бүтээгдэхүүний суулгагч өөрийн service бүртгэлд бүлэг өгсөн, жишээ нь SQL Server writer-ээ Backup Operators-д нэмсэн | Service нь тухайн үед суулгасан програмынх эсэх | Суулгалт бүрт нэг удаа хүлээгдэнэ |
| `... hosts has N custom entries (0 redirect ..., N only block a name)` | Зар эсвэл tracking хаагч hosts файл | Аль ч мөр routable хаяг руу чиглүүлээгүй эсэх | Хэвээр үлдээ; зөвхөн чиглүүлдэг мөр чухал |

Энэ бүлэгт зориуд ороогүй: **командын мөр** дээрх Defender илрүүлэлт (`...; it stopped a command line that had already started`). Командыг Defender харахаас өмнө ажиллаж эхэлсэн тул хэн нэгэн эсвэл ямар нэг зүйл түүнийг эхлүүлсэн гэсэн үг. Ердийн хэрэглээний машин дээр энэ нь Win+R-д хуулж буулгасан ClickFix-ийн хууран мэхлэлт байсан.

## Юу finding биш вэ

`tatar.log` болон `moduleLimitations` доорх тэмдэглэлүүд ("logging gap on this host", "not running as root", "memory was NOT captured") ажиллуулалт юуг харж чадаагүйг хэлнэ. Эдгээр нь finding биш бөгөөд allowlist тэдгээрийг нуудаггүй. Allowlist-ийн тайлбар [архитектур](ARCHITECTURE.mn.md) болон [хэрэглээ](USAGE.mn.md)-д, жишээ нь `allowlist.sample.json`-д бий; ажиллуулалт бүр тухайн хостоос бүтээсэн ноорог `allowlist.suggested.json`-ийг ч бичдэг.
