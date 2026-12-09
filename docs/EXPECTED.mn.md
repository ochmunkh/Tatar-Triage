# Цэвэр машин юу харуулдаг вэ

[English](EXPECTED.md) · [← README](../README.mn.md) · [Туршсан орчин](TESTED.mn.md)

Хэн ч халдаагүй машин дээрх анхны ажиллуулалт хоосон гарах нь ховор. Доорх finding бүр юу ч суулгаагүй туршилтын машин дээр гарсан бөгөөд тус бүрийг ердийн зүйлтэй холбож тайлбарласан. Тэд High биш, Review бөгөөд эхний удаа нэг харах хэрэгтэй: хүлээгээгүй үед ижил finding жинхэнэ сэжүүр болно. [Туршсан орчин](TESTED.mn.md)-д байгаа, юу ч суулгаагүй долоон систем дээр 1.17.1-ийн засварын дараа нэг ч High finding гараагүй.

## Linux

| Finding | Ихэвчлэн хаанаас | Батлах | Дараа нь нуух |
|---|---|---|---|
| `sudoers grants NOPASSWD in ...` | Cloud image (`90-cloud-init-users`), VM image (`/etc/sudoers` дахь `%sudo` эсвэл `%wheel`), Kali-ийн өөрийн пакет (`kali-grant-root`, `ospd-openvas`) | Мөрийг хэн, хэзээ нэмсэн; тэр бүртгэл нууц үггүй root авах ёстой эсэх | Файлыг пакет суулгасан бол allowlist-ийн `packageOwned`, эс бөгөөс файлын замыг `paths`-д |
| `root has authorized_keys` | Root-д түлхүүрээр тохируулсан cloud сервер | Түлхүүр бүр таны таних хүнийх эсэх | Файлын замыг `paths`-д |
| `Kernel module is out-of-tree or unsigned` | VirtualBox Guest Additions, NVIDIA болон DKMS-ээр бүтээсэн бусад драйвер | Модулийг аль пакет эсвэл суулгагч авчирсан | Модулийн замыг `paths`-д |
| `SUID binary outside standard paths` | `/opt` доорх VirtualBox Guest Additions | Файл нэрлэгдсэн бүтээгдэхүүнийх эсэх | Файлын замыг `paths`-д |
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
| `Microsoft Defender detected ... and stopped it` | Defender аль хэдийн quarantine хийсэн зүйл | Хэрхэн ирсэн, Defender зогсоохоос өмнө ажилласан эсэх | Нуух зүйлгүй: энэ бол түүх, log-оос цаг өнгөрөхөд гарна |

## Юу finding биш вэ

`tatar.log` болон `moduleLimitations` доорх тэмдэглэлүүд ("logging gap on this host", "not running as root", "memory was NOT captured") ажиллуулалт юуг харж чадаагүйг хэлнэ. Тэд finding биш бөгөөд allowlist тэднийг нуудаггүй. Allowlist-ийн тайлбар [архитектур](ARCHITECTURE.mn.md) болон [хэрэглээ](USAGE.mn.md)-д, жишээ нь `allowlist.sample.json`-д бий; ажиллуулалт бүр тухайн хостоос бүтээсэн ноорог `allowlist.suggested.json`-ийг ч бичдэг.
