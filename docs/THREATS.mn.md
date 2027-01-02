# Аюулын төрлөөр юу илрүүлдэг вэ

[English](THREATS.md) · [← README](../README.mn.md)

Tatar Triage бол antivirus, EDR эсвэл хортой программ устгагч биш. Нэг машиныг нэг удаа, зөвхөн уншиж шалгаад, аюул тэр машин дээр үлдээсэн **ул мөрийг** мэдээлнэ: яаж орж ирсэн, яаж дахин асдаг, юуг өөрчилсөн, юу ажилласан. Энэ хуудас аюулын төрөл бүрийн хувьд тэр ул мөрийг хайх нь хэрэгслийн зорилго мөн эсэх, юуг шалгадаг, юуг харж чадахгүйг хэлнэ.

- **Илрүүлдэг** - энэ төрлийн ул мөрийг finding болгох зориулалттай.
- **Хэсэгчлэн** - зөвхөн уншдаг, нэг удаагийн шалгалтад ул мөрийн зарим нь л харагдана; цэвэр гарсан үр дүн бага зүйл хэлнэ.
- **Зорилгогүй** - хэрэгслийн хийдэг зүйл биш; оронд нь нэрлэсэн хэрэгслийг ашигла.

Аюулын төрөл finding-д байхгүй байгаа нь түүнийг байхгүйн нотолгоо **биш**. Эхлээд summary-ийн *What could not be checked* хэсгийг унш: эрх эсвэл өгөгдөл дутсан модуль тэнд үүнийгээ хэлдэг бөгөөд түүний хоосон хэсэг нь "цэвэр" биш, "шалгаагүй" гэсэн үг. Мөр бүрийн техникүүд [MITRE_ATTACK.md](MITRE_ATTACK.md#-монгол-хувилбар)-ийн монгол хэсэгт, модуль бүр юу уншдаг нь [MODULES.mn.md](MODULES.mn.md)-д бий.

## Илрүүлдэг

| Аюул | Модуль | Юу хайдаг | Юуг харж чадахгүй |
|---|---|---|---|
| Trojan, downloader, dropper | `indicators` `motw` `process` `useractivity` `eventlogs` | Downloads, Desktop, Public, Startup, temp дахь гарын үсэггүй эсвэл итгэлгүй программ; интернэтээс татсан гэж тэмдэглэгдсэн файл; `certutil`/`bitsadmin`-аар татах; shell-ээс эхлүүлсэн script ба давхар өргөтгөл; Microsoft Defender-ийн илрүүлсэн зүйл | Эдгээр ул мөрийн алийг ч үлдээгээгүй, гарын үсэгтэй эсвэл сайн нуугдсан payload |
| Хэрэглэгчээр ажиллуулдаг хууран мэхлэлт (ClickFix, хортой баримт, хуурамч installer) | `useractivity` `motw` `eventlogs` | Win+R-д бичсэн татаж-ажиллуулах команд (High); VBA macro-тэй Office баримт (байтаар уншина, хэзээ ч нээхгүй); командын мөр дээрх Defender илрүүлэлт; код татаж ажиллуулдаг богино PowerShell script block (event 4104), ижил хостын Win+R командтай холбогдоно (COR-03) | Хууран мэхлэлтийг авчирсан вэб хуудас эсвэл имэйл |
| Алсаас удирдах trojan, backdoor | `rmm` `network` `services` `persistence` `lateral` `process` `sshkeys` | Алсын хандалтын хэрэгсэл ба холболтын түүх; тогтсон холболтууд; ер бусын газар дахь service, autostart; WMI event subscription; reverse shell командын мөр (Linux); `root`-ийн SSH түлхүүр | Траффикийн агуулга; системийн өөрийн интерфейсээс нуугддаг backdoor |
| Persistence (хортой программын бэхлэгдэл) | `persistence` `services` `lateral` `drivers` `kernelmods` | Run key, Startup, scheduled task, service, IFEO, AppInit, Winlogon, LSA package, COM hijack, netsh helper, print monitor, BITS job, PowerShell profile; cron, systemd unit, `ld.so.preload`, shell-ийн эхлэлийн файл | Эдгээр байршлаас гадуурх механизм |
| Хамгаалалтыг сулруулах | `firewall` `persistence` `eventlogs` `drivers` | Defender-ийн real-time хамгаалалт унтарсан; эрсдэлтэй хавтсын exclusion; аюулгүй байдлын хэрэгслийг зогсоодог IFEO stub; цэвэрлэгдсэн Security болон бусад лог; driver blocklist унтарсан, test signing | Тохиргоог хэвээр нь үлдээсэн хөндлөнгийн оролцоо |
| Нууц үг таах (brute force) | `sessions` | Амжилтгүй нэвтрэлтийн тоо (event 4625); password spray, нэг эх үүсвэрээс олон бүртгэл (4625, 4771, 4768) эсвэл нэг session олон бүртгэл оролдох (4648); public хаягаас орсон Remote Desktop logon (4624 type 10); Linux дээр `lastb`, auth log, journal-аас эх хаягаар тоолно | Өөр машин руу хийсэн оролдлого |
| Зөвшөөрөлгүй эсвэл хэт эрхтэй бүртгэл | `users` | Нууц үг шаарддаггүй бүртгэл; нэмэлт администратор; эрх бүхий бүлэгт нэмэгдсэн гишүүн; хоёр дахь UID 0 эсвэл хоосон нууц үг (Linux); `sudo NOPASSWD` | Өөр газар удирддаг domain-ий бүртгэл; Active Directory-г өөрийг нь шалгадаггүй |
| Эрх нэмэгдүүлэх эмзэг байдал | `privesc` `suid` `users` | Хашилтгүй service зам, хэрэглэгч бичиж болох service binary, `AlwaysInstallElevated`, UAC тойрох handler; стандарт бус замд байгаа SUID/SGID файл; sudo caching | Exploit оролдсон эсэх |
| Хажуу тийш шилжих (lateral movement) | `rdp` `lateral` `useractivity` | RDP нэвтрэлт, клиентийн түүх; PsExec-ийн service ул мөр; SMB session, admin share; UNC замаар нээсэн файл | Зөвхөн бусад машин дээр харагдах шилжилт |
| Нэр шийдвэрлэлтийг хөндөх | `network` | `hosts`-ийн мөр; засгийн газар, цэрэг, банк эсвэл e-sign нэрийг redirect хийсэн бол High | Router эсвэл дээд DNS дээр өөрчлөгдсөн хариу |

## Хэсэгчлэн

| Аюул | Модуль | Юу хайдаг | Яагаад хэсэгчлэн |
|---|---|---|---|
| Файлгүй ба script-д суурилсан халдлага (LOLBins) | `process` `obfscan` `eventlogs` `pshistory` | Ажиллаж буй командын мөр (`-enc`, `IEX`, `DownloadString`, `mshta`, `rundll32`, `regsvr32`); диск дээрх обфускацитай script; event 4688, 4104; PowerShell-ийн түүх; base64-өөс decode хийж, задлаад нэг дор ажиллуулдаг script (High) | Зөвхөн одоо ажиллаж байгаа, диск дээр эсвэл лог дотор үлдсэн зүйл; script-block болон process-creation лог ихэвчлэн унтраалттай байдаг бөгөөд хэрэгсэл үүнийг хэлдэг |
| Нэвтрэх мэдээлэл хулгайлах (infostealer, LSASS dump) | `process` `persistence` `browser` `hives` | Нэвтрэх мэдээлэл dump хийх командын мөр (comsvcs MiniDump; LSASS-ийн эсрэг ProcDump, MiniDumpWriteDump эсвэл Out-Minidump); browser-ийн нууц үг экспортлогч (HackBrowserData, SharpChrome, WebBrowserPassView); нууц үг хадгалахаар тохируулсан WDigest; LSA package; ямар browser-ийн нэвтрэх мэдээллийн сан байгаа (зөвхөн мета) | Санах ойгоос уншаад командын мөр үлдээгээгүй stealer; хэрэгсэл нууц үг, cookie, token уншдаггүй |
| Домэйны халдлага (DCSync, Zerologon, Kerberoasting, AS-REP roasting) | `eventlogs` | Domain controller дээр: DC биш бүртгэлийн ашигласан replication эрх (4662), ANONYMOUS LOGON-оор өөрчилсөн computer бүртгэл (4742) болон Netlogon-ийн бүтэлгүйтэл (5805), хэрэглэгчийн service-ийн RC4 service ticket (4769), pre-authentication-гүй олгосон ticket (4768). Security log-ийг уншихад administrator хэрэгтэй | Эдгээр event-д хэрэгтэй audit-гүй DC (4662-д Directory Service Access); зөвхөн өөр DC дээр харагдсан халдлага |
| Мэдээлэл хулгайлах (шифрлэхийн өмнөх exfiltration) | `process` `pshistory` `bashhistory` `indicators` | Алсын storage руу хуулж буй rclone ба restic, нэрийг нь сольсон ч аргументаар нь; хэрэглэгч, temp эсвэл staging хавтас дахь rclone, restic болон бусад халдагчийн хэрэгсэл нэрээрээ | Хэр их хуулсан, хаашаа илгээсэн нь: энэ бол сүлжээний нотолгоо |
| Container-оос гарах | `containers` | Linux дээр: бүх хэрэглэгч бичиж чадах эсвэл container дотроос хүрч болох container runtime socket; privileged, host-ийн PID namespace-ийг хуваалцдаг, эсвэл host-ийн root болон Docker socket-ийг mount хийсэн ажиллаж буй container | Container-ууд юу ажиллуулсан нь: хэрэгсэл image бүрийг биш, host-ийг уншдаг |
| Халдлагад өртсөн сервер ба web shell | `process` `eventlogs` | Shell эсвэл тагнуулын хэрэгсэл эхлүүлсэн web эсвэл өгөгдлийн сангийн сервер (IIS, SQL Server, Tomcat, Apache, nginx, PHP), ажиллаж буй эсвэл 4688-д; амжилтгүй SQL Server нэвтрэлт (18456) | Үүнийг хийсэн request эсвэл query: энэ нь серверийн өөрийн логт байдаг бөгөөд хэрэгсэл түүнийг задлахгүй; нэг ажиллуулалтад ажиллаж буй ийм процесс аравтаас олон бол зөвхөн эхний арав нь гарна |
| Сүлжээнээс гарах tunnel | `process` `services` `pshistory` `bashhistory` | Command line, түүх, 4104, 4688, service-ийн зам дахь cloudflared (service болгосон ч), ngrok, ssh эсвэл plink -R, chisel, frp, ligolo маягийн agent | Илэрхий аргументгүй, энгийн хэрэгслээр хийсэн tunnel |
| Mining-ийн урсгал ба Tor | `network` `bashhistory` | DNS cache эсвэл shell түүх дэх mining pool, Tor-ийн нэр; mining pool-ийн порт руу холболт; сонсож буй Tor client | Жагсаалтад байхгүй нэр эсвэл порттой pool (тоглоомын серверүүд ашигладаг тул 7777-г оруулаагүй); аль хэдийн дууссан урсгал (DNS cache болон холболтын жагсаалт нь агшин зуурын зураг) |
| Windows доторх Linux (WSL) | `apps` | Хэрэглэгчийн бүртгэсэн WSL distro, хаана хадгалагдаж буй нь; WSL 1-ийн shell түүх | WSL 2-ийн файлын систем: ext4.vhdx-ийг нээхгүй бөгөөд run үүнийг тэмдэглэнэ |
| Удирдлагын суваг (C2), botnet | `network` `process` `indicators` | Цуглуулах үед нээлттэй холболт ба процесс; DNS cache; таны өгсөн IOC feed-тэй таарсан зүйл | Нэг агшны зураг, урт хугацааны траффик биш; шифрлэгдсэн агуулга; тогтмол дохио (beaconing) хэмждэггүй |
| Ransomware | `shadow` `eventlogs` `process` | Ямар shadow copy байгаа (ransomware ихэвчлэн эхлээд устгадаг); Defender илрүүлэлт; ажиллаж буй командын мөр | Олон файл шифрлэгдэж байгааг хэмждэггүй; backup устгах командыг илрүүлэх дүрэм байхгүй |
| Крипто майнер | `process` `persistence` `indicators` `useractivity` | Ер бусын хавтаснаас ажилладаг, persistence-тэй эсвэл shell-ээс эхлүүлсэн майнер | CPU, GPU ачааллыг хэмждэггүй; энгийн программ шиг суулгасан майнер энгийн мэт харагдана |
| Rootkit, bootkit | `drivers` `kernelmods` `process` | Хэрэглэгч бичиж болох хавтаснаас эсвэл хүчинтэй гарын үсэггүйгээр ачаалагдсан kernel driver; диск дээр файлгүй ачаалагдсан driver эсвэл module; binary нь устгагдсан, санах ойн файлаас ажилладаг эсвэл kernel thread-ийн нэртэй процесс (Linux) | Rootkit нь хэрэгслийн уншдаг интерфейсийг өөрөө удирддаг; boot-ийн өмнөх үе, firmware шалгагдахгүй |
| Keylogger, spyware | `persistence` `drivers` `process` | Ийм программд шаардлагатай autostart, driver, ер бусын байршил | Оролт барих hook-уудыг өөрсдийг нь шалгадаггүй |
| Нийлүүлэлтийн сүлжээ (машин сургалтын модель) | `indicators` | Байтаар уншсан модель файл: команд ажиллуулах функц дууддаг pickle, Python-ийн дотоод хэсэгт хүрдэг chat template | Нийлүүлэлтийн бусад зам (package, шинэчлэл) |

## Зорилгогүй

| Хийдэггүй | Оронд нь |
|---|---|
| Файлыг хортой программын signature-аар скан хийх, устгах, хорио цээрт оруулах | Antivirus эсвэл EDR |
| Бодит цагийн хяналт, сэрэмжлүүлэг, хариу арга хэмжээ | EDR эсвэл SIEM |
| Файл халдварладаг вирус, worm (файлын халдвар шалгах, тархалт мөшгөх) | Antivirus; сүлжээний хяналт |
| Wiper, ransomware-ийн шифрлэсэн файлыг тайлах | Backup; үйлдвэрлэгч эсвэл сэргээх үйлчилгээний decryptor |
| Санах ойн шинжилгээ (`-MemoryDump` зөвхөн image авна, сонголтоор) | Volatility, MemProcFS |
| Дискний image, устгасан файл сэргээх, шүүхэд бэлэн цуглуулалт | FTK Imager, KAPE, E01 урсгал |
| Сүлжээний траффик барих, шинжлэх | Zeek, Suricata, Wireshark |
| Phishing имэйлийн шинжилгээ | Имэйлийн платформын хэрэгсэл |
| Эмзэг байдлын скан, pentest | Эмзэг байдлын сканнер |
| Бүх логийг дүрмийн багцаар хайх | Chainsaw, Hayabusa |
| Олон машиныг нэг дор, байнга хянах | Velociraptor |
