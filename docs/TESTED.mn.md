# Туршсан орчин

[English](TESTED.md) · [← README](../README.mn.md)

Эдгээр бүрт collector-ийг ажиллуулж, finding-ийг нь гараар шалгасан; дэлгэрэнгүй болон олдож засагдсан хуурамч дохиог [VALIDATION.md](VALIDATION.md)-д бичсэн (англи хэлээр). Халдлагагүйгээр эдгээр машинд гарсан Review finding, тэдгээрийг хэрхэн батлахыг [Цэвэр машин юу харуулдаг вэ](EXPECTED.mn.md)-д бичсэн.

| Систем | Эрх | Үр дүн |
|---|---|---|
| Windows 11 ажлын станц | Энгийн хэрэглэгч | 1.17.1-ийн засварын дараа цэвэр; үлдсэн Review бүр эзэмшигчийн өөрийн хэрэгсэл |
| Windows Server 2019 Datacenter, шинэчлэлгүй, PowerShell 5.1 | Administrator | Finding байхгүй, алдаа байхгүй |
| Windows Sandbox (Windows 11), 50 stand-in ба Atomic Red Team-ийн 60 тесттэй | Administrator | 50 stand-in-ийн 45 нь finding болсон |
| Docker-тэй Ubuntu 26.04 LTS cloud сервер | root ба энгийн хэрэглэгч | 1.17.1-ийн засварын дараа цэвэр |
| Debian 13 | root ба энгийн хэрэглэгч | Цэвэр; зөвхөн journal-д бичдэг хостын SSH-ийн цоорхой 1.17.2-т засагдсан |
| Kali 2026.2, Rocky Linux 9 (SELinux enforcing), CentOS Stream 8 | root ба энгийн хэрэглэгч | Цэвэр; зөвхөн image-ийн өөрийн `NOPASSWD` дүрэм ба VirtualBox драйвер, Review |
| Commit бүрт CI: GitHub-ийн Windows (PowerShell 5.1 ба 7) ба Ubuntu runner | Хоёулаа | Бүх тест |

**Хараахан туршаагүй:** Windows 10, шалгагдах хост болох Windows Server 2016, 2022, 2025, domain controller ба домэйнд нэгдсэн машин, ARM дээрх Windows, Red Hat Enterprise Linux өөрөө, AlmaLinux, Fedora, SUSE, Alpine. macOS дэмжигдэхгүй.

Pilot шинэ систем хүрэх бүрт энд нэмнэ. Жагсаалтад ороогүй систем дээр ажиллахгүй гэсэн үг биш; зүгээр л шалгаагүй.
