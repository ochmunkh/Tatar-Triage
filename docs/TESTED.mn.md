# Туршсан орчин

[English](TESTED.md) · [← README](../README.mn.md)

Эдгээр бүрт collector-ийг ажиллуулж, finding-ийг нь гараар шалгасан; дэлгэрэнгүй болон олдож засагдсан хуурамч дохиог [VALIDATION.md](VALIDATION.md)-д бичсэн (англи хэлээр). Халдлагагүйгээр эдгээр машинд гарсан Review finding, тэдгээрийг хэрхэн батлахыг [Цэвэр машин юу харуулдаг вэ](EXPECTED.mn.md)-д бичсэн.

**Төлөв:** PASS — ажиллаж, гараар шалгасан, нээлттэй асуудалгүй; PARTIAL — засагдсан алдаатай эсвэл шалгалт давтагдаагүй; FAIL — ажиллаагүй; хүснэгтэд ороогүй бол NOT TESTED.

| Систем | Төлөв | Эрх | Үр дүн |
|---|---|---|---|
| Windows 11 ажлын станц | PASS | Энгийн хэрэглэгч | 1.17.1-ийн засварын дараа цэвэр; үлдсэн Review бүр эзэмшигчийн өөрийн хэрэгсэл |
| Windows Server 2019 Datacenter, шинэчлэлгүй, PowerShell 5.1 | PASS | Administrator | Finding байхгүй, алдаа байхгүй |
| Windows Sandbox (Windows 11), 50 stand-in ба Atomic Red Team-ийн 60 тесттэй | PASS | Administrator | 50 stand-in-ийн 45 нь finding болсон |
| Docker-тэй Ubuntu 26.04 LTS cloud сервер | PASS | root ба энгийн хэрэглэгч | 1.17.1-ийн засварын дараа цэвэр |
| Debian 13 | PASS | root ба энгийн хэрэглэгч | Цэвэр; зөвхөн journal-д бичдэг хостын SSH-ийн цоорхой 1.17.2-т засагдсан |
| Kali 2026.2, Rocky Linux 9 (SELinux enforcing), CentOS Stream 8 | PASS | root ба энгийн хэрэглэгч | Цэвэр; зөвхөн image-ийн өөрийн `NOPASSWD` дүрэм ба VirtualBox драйвер, Review |
| SQL Server Express, Oracle Database XE, Laravel төсөл болон `npm install`-тай хөгжүүлэгчийн машин | PASS | Энгийн хэрэглэгч ба администратор | High байхгүй; SQL Server-ийн хоёр Review, 1.17.4-т засагдсан |
| openSUSE Leap 15.4 (AppArmor, zypper) | PASS | root ба энгийн хэрэглэгч | Цэвэр; `/etc/hosts`-ийн дистрибутивийн IPv6 мөр Review байсан, 1.17.4-т засагдсан |
| Artix Linux 2024 (OpenRC, systemd-гүй), Manjaro 22 (pacman) | PASS | root ба энгийн хэрэглэгч | 1.17.4 дээр цэвэр: pacman-ийн package жагсаагдсан, 18 модуль бүгд дууссан; `logs` нь image-д хадгалагдах лог байхгүйг үнэнээр мэдээлсэн; зөвхөн image-ийн `NOPASSWD` дүрэм ба VirtualBox-ийн SUID туслах файл, ихэвчлэн хэвийн (1.17.3 дээр dpkg, rpm байхгүй тул `apps` алдаатай байсан, засагдсан) |
| Commit бүрт CI: GitHub-ийн Windows (PowerShell 5.1 ба 7) ба Ubuntu runner | PASS | Хоёулаа | Бүх тест |

**Хараахан туршаагүй:** Windows 10, шалгагдах хост болох Windows Server 2016, 2022, 2025, domain controller ба домэйнд нэгдсэн машин, ARM дээрх Windows, Red Hat Enterprise Linux өөрөө, AlmaLinux, Fedora, Alpine. macOS дэмжигдэхгүй.

Pilot шинэ систем хүрэх бүрт энд нэмнэ. Жагсаалтад ороогүй систем дээр ажиллахгүй гэсэн үг биш; зүгээр л шалгаагүй.
