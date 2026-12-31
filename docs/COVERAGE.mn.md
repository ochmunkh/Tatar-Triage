# ForensicArtifacts-ийн triage бүлгүүдтэй харьцуулсан хамрах хүрээ

[English](COVERAGE.md) · [← README](../README.mn.md) · [Баталгаажуулалт](VALIDATION.mn.md)

[ForensicArtifacts](https://github.com/ForensicArtifacts/artifacts) төсөл хост дээр нотлох
баримт хадгалдаг газруудын олон нийтийн жагсаалтыг хөтөлдөг бөгөөд хамгийн түрүүнд
цуглуулах нь зүйтэйг нь "triage" бүлэг болгон ангилдаг (`triage.yaml`). Энэ хуудас
тэдгээр бүлгийг Tatar Triage-ийн цуглуулдаг зүйлтэй зэрэгцүүлнэ. 2026-11-18-нд тэр
repository-ийн гүехэн хуулбараас (742 артефакт тодорхойлолт: Windows 394, Linux 252,
macOS 217, ESXi 16) бүлгийн нэрсийг уншиж, тус бүрийг `Tatar.ps1` болон
`linux/tatar-linux.sh`-тай тулгаж гаргасан. Зам бүрээр биш артефактаар харьцуулсан
бөгөөд энэ нь тест биш, кодыг уншиж гаргасан дүгнэлт юм.

Дөрвөн үг хэрэглэнэ:

- **Дүгнэдэг**: цуглуулагч үүнээс finding гаргадаг.
- **Тайлан**: агуулга нь тайлан эсвэл жагсаалтын файлд байдаг тул уншиж болно, гэхдээ finding гарахгүй.
- **Хуулбар**: түүхий файлыг offline хэрэгслээр задлуулахаар хуулдаг.
- **Үгүй**: цуглуулдаггүй.

**Үгүй** мөрүүдийн ихэнх нь анзаараагүйгээс биш, шийдвэр юм. Цуглуулагч энгийн
хэрэглэгчээр, offline, зөвхөн уншиж ажилладаг бөгөөд түгжигдсэн файлд хүрдэггүй тул
Administrator, shadow copy эсвэл volume-ийг шууд унших шаардлагатай зүйлийг acquisition
хэрэгсэлд үлдээдэг. Тэдгээрт юу ашиглахыг [AFTER-COLLECTION.mn.md](AFTER-COLLECTION.mn.md)-д бичсэн.

## Windows

| Triage бүлэг | Артефакт | Tatar |
|---|---|---|
| Execution | Prefetch | Тайлан: 60 хоногийн нэр, хэмжээ, цаг, мөн timeline-д; `.pf` файлыг хуулахгүй; Administrator шаардана, уншиж чадахгүй бол хэлнэ |
| Execution | Amcache.hve | Хуулбар, боломжоороо (ажиллаж буй хост дээр түгжигдсэн байдаг); задлахгүй |
| Execution | SRUM database, SuperFetch, recent file cache, CCM RUA, crash dump, Java cache, startup info | Үгүй (SRUM, Amcache нь энэ модулийн бусад хэсэгт төслийн татгалзсан админ эрх, shadow copy-ийн сонголт) |
| Execution | CIM repository | Үгүй (WMI event subscription-ийг шууд уншиж дүгнэдэг, энэ нь хамгийн чухал хэсэг нь) |
| Persistence | Scheduled task | Тайлан: Microsoft-ийн бус task; Дүгнэдэг, `\Microsoft\` доорх task-ийг оруулаад: task нь `Users\Public`, `Windows\Temp`, хэрэглэгчийн Temp эсвэл Downloads хавтас, Recycle Bin-ээс програм эхлүүлэх, эсвэл команд нь encoded PowerShell ажиллуулах, код татаж ажиллуулах, script шигтгэх (`javascript:`-тэй `mshta` / `rundll32`, `regsvr32 /i:http`) үед |
| Persistence | Startup хавтас, Run key, autoruns | Бичлэг нь `Users\Public`, `Windows\Temp`, хэрэглэгчийн Temp эсвэл Downloads хавтас, Recycle Bin-ээс програм эхлүүлэх, эсвэл команд нь encoded PowerShell ажиллуулах, код татаж ажиллуулах, script шигтгэх үед Дүгнэдэг, бусад үед Тайлан; Sysinternals Autoruns-ийн гаралт зөвхөн хэрэгслийг өгсөн үед |
| Persistence | WMI event subscription | Дүгнэдэг |
| Persistence | IFEO (debugger болон SilentProcessExit monitor), AppInit, Winlogon (HKLM болон хэрэглэгчийн HKCU), LSA security package (`Lsa`, `Lsa\OSConfig`), WDigest `UseLogonCredential` болон төстэй ASEP утга | Дүгнэдэг |
| Persistence | `RunOnceEx`; Startup хавтас дахь script | Дүгнэдэг: `RunOnceEx`-ийн бичлэг бүр, аль ч Startup хавтас дахь script бүр (`.vbs`, `.bat`, `.ps1` г.м.) сэжүүр болно |
| Privilege escalation | HKCU доорх shell handler (`ms-settings`, `mscfile`, `exefile`) | Дүгнэдэг: ямар ч override нь fodhelper / eventvwr UAC bypass |
| Persistence | BITS job (`Get-BitsTransfer`, одоогийн хэрэглэгч) | Job дуусахдаа програм ажиллуулах үед Дүгнэдэг; BITS service аль хэдийн ажиллаж байгаа үед л уншина (зогссон service-ээс асуувал эхлүүлчихнэ); queue database-ийг өөрийг нь хуулахгүй |
| Persistence | PowerShell profile | Татах, decode хийх хэв маягаар Дүгнэдэг |
| Persistence | Group policy-ийн startup болон logon script | Тайлан |
| Persistence | Shim database, `autoexec.bat`, `winstart.bat` | Үгүй |
| Interactive activity | Jump List | Файл бүрээр Тайлан, сүлжээгээр нээсэн зүйлийг Дүгнэдэг; application ID-г тайлахгүй |
| Interactive activity | Recent files | Хуулбар |
| Interactive activity | Recycle Bin | Тайлан (`recyclebin.csv`) |
| Interactive activity | UserAssist, MUICache, RunMRU, mark-of-the-web | Тайлан, мөн Дүгнэдэг (зөвхөн одоогийн хэрэглэгч): shell-ээс эхлүүлсэн script эсвэл ер бусын executable (UserAssist), дискэнд байхгүй болсон executable (MUICache), Run цонхонд бичсэн команд (RunMRU), интернэтээс ирсэн executable (mark-of-the-web) |
| Interactive activity | VBA macro-тай Office баримт (Downloads, Desktop, Documents, Temp, startup хавтас) | Байтаас нь Дүгнэдэг (`vbaProject.bin`, `_VBA_PROJECT`); хэзээ ч нээхгүй |
| System configuration | Kernel driver (ажиллаж буй болон автоматаар эхэлдэг) | Дүгнэдэг: хэрэглэгч бичих эрхтэй эсвэл хуваалцсан хавтаснаас ачаалагдсан, хүчинтэй гарын үсэггүй, файл нь байхгүй; test signing, идэвхгүй integrity check, идэвхгүй vulnerable-driver blocklist; мэдэгдэж буй эмзэг driver-ийн feed-тэй тулгахаар hash хийнэ |
| Interactive activity | Downloads, Desktop, Public, Startup хавтас болон temp дахь binary | Гарын үсэггүй, өөрөө гарын үсэг зурсан эсвэл итгэлгүй Authenticode гарын үсгээр Дүгнэдэг (дээд тал нь 150 файл) |
| Applications | Machine learning model файл (Downloads, Desktop, Hugging Face, Ollama, LM Studio cache) | Байтаас нь Дүгнэдэг: команд ажиллуулах функц дууддаг pickle, Python-ийн дотоод бүтэц рүү хүрдэг эсвэл командын текст агуулсан chat template; хэзээ ч ачаалахгүй |
| Interactive activity | Windows Timeline (activities cache), Search index, RDP bitmap cache, Office autosave | Үгүй |
| External media | USB төхөөрөмжийн түүх (USBSTOR) | Тайлан |
| External media | `setupapi` лог | Үгүй |
| File system | NTFS volume-ийн мэдээлэл, USN journal-ийн төлөв | Тайлан |
| File system | `$MFT` болон `$LogFile` | Үгүй (offline хэрэгсэл image эсвэл shadow copy-оос уншина) |
| Network | hosts файл, firewall-ийн дүрэм | Тайлан, hosts override-ийг Дүгнэдэг |
| Network | DNS cache, холболт | Тайлан, мөн DNS cache дахь mining pool, Telegram bot API ба файл байршуулах сайт, tunnel endpoint, Tor, mining pool-ийн порт руу холболт, сонсож буй Tor client-ийг Дүгнэдэг |
| Applications | WSL distro | Тайлан, мөн хэрэглэгчийн хавтаснаас гадна хадгалсан distro-г Дүгнэдэг; WSL 1-ийн shell түүхийг text дүрмээр шалгана; WSL 2-ийн `ext4.vhdx`-ийг нээхгүй |
| Network | Firewall лог | Үгүй |
| Security agents | Microsoft Defender-ийн илрүүлэлт (event 1116-аас 1119) | Дүгнэдэг: аюул, файл тус бүрд нэг finding, Defender зогсоож чадаагүй бол High, quarantine хийсэн, устгасан, цэвэрлэсэн эсвэл хаасан бол Review; бүгд `evt_defender_detections.csv`-д |
| Security agents | Бусад антивирусын лог, Defender quarantine-ийн агуулга | Үгүй |
| System configuration | Registry hive (SAM, SECURITY, SYSTEM, SOFTWARE, NTUSER) | Хуулбар, зөвхөн `-CollectHives`-тай (нууц үгийн материал; EDR-ийг сэрэмжлүүлж болзошгүй); transaction log, backup-ийг цуглуулахгүй |
| System logs | Event log | Тайлан: run бүрт сонгосон event ID, мөн лог цэвэрлэлт (1102, 104), амжилтгүй нэвтрэлт, shell ажиллуулдаг эсвэл хэрэглэгч бичих эрхтэй хавтаснаас эхэлдэг суулгасан service (7045), эрх бүхий бүлэгт нэмэгдсэн гишүүн (4728, 4732, 4756), password spray (4625, 4771, 4768, 4648), public хаягаас орсон Remote Desktop logon (4624 type 10), мөн domain controller дээр Zerologon (4742, 5805), DCSync (4662), Kerberoasting (4769), AS-REP roasting (4768), shell эхлүүлсэн web эсвэл өгөгдлийн сангийн сервер (4688), амжилтгүй SQL Server нэвтрэлт (18456) зэргийг Дүгнэдэг; бүтэн `.evtx` зөвхөн `-ExportEvtx`-тай |
| System logs | User Access Logging | Үгүй |
| History | PowerShell түүх | Тайлан, мөн credential dump, ransomware-ийн бэлтгэл команд, exfiltration хэрэгсэл, tunnel, hex эсвэл base64-өөр бичсэн URL, ил public IP хаяг руу чиглэсэн URL-ийг Дүгнэдэг |
| Browser | Түүх, extension | Тайлан: зөвхөн metadata, тайлахгүй |
| Memory | (triage бүлэг биш) | Сонголтоор, `-MemoryDump`, таны өгсөн `winpmem`-ээр |

## Linux

| Triage бүлэг | Артефакт | Tatar |
|---|---|---|
| Persistence | cron table болон `cron.d` | Тайлан, мөн татаж ажиллуулах хэв маяг болон `/tmp`, `/dev/shm`, `/var/tmp`-ээс эхэлсэн програмыг Дүгнэдэг (тэнд бичигдсэн лог биш) |
| Persistence | systemd service болон timer | Тайлан, мөн temp хавтаснаас програм эхлүүлдэг эсвэл тэнд байгаа script-ийг shell-д өгдөг unit-ийг Дүгнэдэг |
| Persistence | `rc.local`, shell profile script | Тайлан (profile script: агуулга биш, нэр, цаг) |
| Persistence | `at` job, anacron, XDG autostart, SysV init | Үгүй |
| History | Shell түүх (bash, zsh, ash) | Тайлан, мөн сэжигтэй команд, алсын storage руу хуулж буй rclone эсвэл restic, tunnel, ил public IP хаяг руу чиглэсэн URL-ийг Дүгнэдэг |
| Applications | Machine learning model файл (Downloads, Desktop, Hugging Face, Ollama, LM Studio cache) | Байтаас нь Дүгнэдэг: команд ажиллуулах функц дууддаг pickle, Python-ийн дотоод бүтэц рүү хүрдэг эсвэл командын текст агуулсан chat template; хэзээ ч ачаалахгүй |
| History | viminfo, Python, MySQL болон бусад хэрэгслийн түүх | Үгүй |
| User configuration | `authorized_keys` | Тайлан, root-д Дүгнэдэг |
| User configuration | Shell-ийн эхлэлийн файл (`.bashrc`, `.profile`, `/etc/profile.d`) | Татаж ажиллуулах, reverse shell-ийн хэв маягаар Дүгнэдэг |
| User configuration | `known_hosts` | Тайлан: home тус бүрийн бичлэгийн тоо |
| User configuration | ssh хэрэглэгчийн тохиргоо | Үгүй |
| System configuration | passwd, group, `sshd_config` | Тайлан (sshd-ийн гол тохиргоонууд л) |
| System configuration | sudoers | `NOPASSWD`, 0-ээс бага `timestamp_timeout`, `!tty_tickets`-ийг Дүгнэдэг; root-гүйгээр уншигдахгүй бол тэмдэглэлд хэлнэ |
| System configuration | shadow | Хоосон нууц үгийг Дүгнэдэг; хуулахгүй |
| System configuration | Kernel module | Тайлан (`lsmod`), мөн `/proc/sys/kernel/tainted`, `/proc/modules`-оос Дүгнэдэг: хүчээр ачаалсан, out-of-tree эсвэл гарын үсэггүй module, эсвэл `/lib/modules` дотор файлгүй module |
| System configuration | `ld.so.preload` | Library нэрлэсэн бол Дүгнэдэг (High) |
| System configuration | PAM, sysctl, fstab, package-ийн эх сурвалж, kernel module-ийн хязгаарлалт | Үгүй |
| System configuration | Чухал файлын бүрэн бүтэн байдал | passwd, shadow, group, sudoers, crontab, `sshd_config`-ийн SHA-256 |
| System logs | auth, secure, syslog, messages, wtmp, btmp, cron | Хуулбар |
| System logs | systemd journal | Тайлан: хязгаартай хэсэглэл |
| System logs | lastlog | Тайлан |
| System logs | utmp, audit лог, kernel лог | Үгүй (wtmp-ийг хуулдаг) |
| Network | hosts, resolver, socket, route, neighbour | Тайлан, hosts override-ийг Дүгнэдэг; mining pool-ийн порт руу холболт, сонсож буй Tor client-ийг Дүгнэдэг |
| Network | Firewall-ийн тохиргооны файл (ufw, nftables, iptables-persistent, firewalld) | Тайлан, account унших эрхтэй хэмжээгээр; цуглуулагч firewall удирдах програм ажиллуулдаггүй тул live ruleset-ээс асуухгүй |
| Network | Forwarding болон redirect тохиргоо | Үгүй |
| Applications | Container runtime-ийн socket болон ажиллаж буй container | Дүгнэдэг: бүх хэрэглэгч бичиж чадах эсвэл container дотроос хүрч болох runtime socket; privileged, host-ийн PID namespace-ийг хуваалцдаг, эсвэл host-ийн root болон Docker socket-ийг mount хийсэн ажиллаж буй container (daemon-оос асуухад root эсвэл docker бүлэг хэрэгтэй) |
| Applications | Web server, database, container-ийн лог болон тохиргоо | Зөвхөн container, cloud-ийн контекст |
| Other | SUID болон SGID файл | Дүгнэдэг |

## Windows ба Linux зэрэгцүүлбэл

Хоёр хувилбар нэг асуултад платформ бүрийн хадгалдаг зүйлээр хариулна. Мөрөнд "байхгүй" гэж бичсэн бол шалтгаан нь сүүлийн баганад байна.

| Хэсэг | Windows | Linux | Яагаад ялгаатай вэ |
|---|---|---|---|
| Процесс, сүлжээ, session, хэрэглэгч | `process`, `network`, `sessions`, `users` | `process`, `network`, `sessions`, `users` | |
| Service болон эхлэл | `services`, `autoruns`, `persistence` | `services`, `persistence` | Linux-ийн эхлэлийг (cron, systemd, shell profile) бүгдийг `persistence` уншина |
| Суулгасан програм | `apps` | `apps` | |
| Kernel driver болон module | `drivers` | `kernelmods` | |
| Эрх нэмэгдүүлэх зам | `privesc` | `suid`, `sshkeys` | |
| Командын түүх | `pshistory` | `bashhistory` | |
| Script болон файлын шинж тэмдэг | `obfscan`, `indicators`, `motw` | `indicators` | Linux файлд Mark-of-the-Web байдаггүй |
| Лог | `eventlogs` | `logs` | |
| Hash болон timeline | `hashes`, `timeline` | `hashes`, `timeline` | |
| Алсаас хандах хэрэгсэл | `rmm` | байхгүй | Linux-ийн remote-access agent-ийг `process`, `services` жагсаадаг ч дүгнэхгүй |
| Хэрэглэгчийн үйлдэл | `useractivity`, `browser`, `prefetch`, `usb`, `rdp` | байхгүй | Linux UserAssist, Prefetch, Jump List хадгалдаггүй |
| Lateral movement болон share | `lateral`, `shares` | байхгүй | Зөвхөн Windows-ийн сангаас уншдаг (SMB share, WinRM, PsExec-ийн ул мөр) |
| Файлын системийн артефакт | `fsartifacts`, `deleted`, `shadow`, `mft` | байхгүй | NTFS болон Volume Shadow Copy-ийн бүтэц |
| Санах ой болон registry hive | `memory`, `hives` (хоёулаа сонголтоор) | байхгүй | |
| Firewall | `firewall` | байхгүй | Linux-ийн хадгалсан firewall файлуудыг (ufw, nftables, iptables) `indicators` тайланд хуулна |
| Container болон package-ийн бүрэн бүтэн байдал | байхгүй | `containers`, `integrity` | Windows-д тулгах package manager байхгүй |

## Үүнээс юу харагдах вэ

Цуглуулагч "энэ хост дээр одоо юу болж байна, reboot хийсний дараа юу буцааж
ажиллуулах вэ" гэдэгт сайн хариулдаг бөгөөд "сүүлийн хэдэн долоо хоногт юу болсон бэ"
гэдгийг хуулсан эсвэл экспортолсон файлуудад үлдээдэг. Бага зардалтай, эрх шаардахгүй
тул хаах нь зүйтэй цоорхой цөөхөн:

1. Дараагийн хувилбарт хийгдсэн: Linux-ийн `ld.so.preload`, `at` job, `known_hosts`-ийн тоо, shell-ийн эхлэлийн файл, firewall-ийн тохиргооны файл, `lastlog`; Windows-ийн PowerShell profile, group policy script, BITS job, firewall-ийн логийн тохиргоо.
2. Аль хэдийн жагсааж буй зүйлийг дүгнэх: хэрэглэгч бичих эрхтэй хавтас доорх autostart болон task-ийн зорилт, ийм хавтас дээрх Defender exclusion (зөвхөн Administrator-оор уншигдана), network-level authentication-гүй идэвхжсэн RDP, temp хавтаснаас эхэлдэг cron болон systemd unit, sudoers дахь `NOPASSWD`, reverse shell шиг харагдах процессын командын мөр.
3. Domain controller дээр хэрэгсэл бусад газрын адил ажиллаж, үүнийгээ тайланд хэлнэ: account, бүлгийн жагсаалт нь domain-ийг тодорхойлох бөгөөд Active Directory-г өөрийг нь (объект, replication, directory database) шалгахгүй. Энэ нь цоорхой биш, санаатай хязгаар: directory-г уншихад triage цуглуулагчийн хүсдэггүй эрх хэрэгтэй.
4. Нээлттэй хэвээр: Linux-ийн ssh хэрэглэгчийн тохиргоо болон `utmp`, PAM, sysctl, BITS queue database, shim database.

Нэмэлт бүрийг бодит хост дээр хуурамч дохионы шалгалтаар тус тусад нь шалгасан ([VALIDATION.mn.md](VALIDATION.mn.md)-г үз). AppData болон ProgramData-г autostart-ийн дүрмээс санаатайгаар хассан: OneDrive, Teams, updater, тоглоомын launcher тэндээс эхэлдэг.
