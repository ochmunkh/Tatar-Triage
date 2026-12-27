# Tatar Triage бусад цуглуулагчаас юугаараа ялгаатай вэ

[English](COMPARISON.md) · [← README](../README.mn.md) · [Хамрах хүрээ](COVERAGE.mn.md)

Tatar Triage бол ажиллаж буй хостоос нотлох баримт цуглуулдаг үнэгүй хэрэгслүүдийн нэг.
Эдгээр нь өрсөлдөгч гэхээсээ илүү "эхний арван минутад надад юу хэрэгтэй, би юуг
ажиллуулах эрхтэй вэ?" гэсэн асуултад өөр өөрөөр хариулдаг. Энэ хуудас ялгааг энгийнээр
тайлбарлана. Бусад хэрэгслийн тайлбарыг 2026 оны 12-р сарын байдлаар тэдний нийтэд
нээлттэй баримтаас бидний ойлгосноор авсан (эх сурвалж төгсгөлд). Төсөл бүр өөрчлөгддөг
тул аль нэг мөрөнд найдахаасаа өмнө тэдний баримтыг шалгаж, буруу мөр олдвол бидэнд
мэдэгд. Бид тэдгээрийн аль нэгийг ч хэмжилтээр харьцуулаагүй.

| Хэрэгсэл | Платформ | Голчлон юунд зориулагдсан |
|---|---|---|
| KAPE | Windows | "Target"-аар файлыг хурдан цуглуулж, тэдгээр дээр parser ("module") ажиллуулах |
| DFIR ORC | Windows | ANSSI-ийн хөгжүүлдэг, тохируулдаг артефакт цуглуулагч (LGPL-2.1+); цуглуулах төлөвлөгөөг та бичнэ |
| CyLR | Windows, Linux, macOS | Стандарт форензик файлуудыг нэг архив руу хурдан хуулах (GPL-3.0; админ эрх шаарддаг) |
| FastIR Collector | Windows | Артефактуудыг шалгахад зориулж текст, CSV файл болгон цуглуулах |
| IREC | Windows | Wizard-тай цуглуулагч, дискний түвшний болон санах ойн acquisition-тэй |
| UAC (Unix-like Artifacts Collector) | Linux, macOS болон бусад Unix төст систем | Артефактын жагсаалтаар тодорхойлсон файл, командын гаралтыг shell-ээр цуглуулах |
| unix_collector | Linux болон бусад Unix төст систем | Команд, файл цуглуулдаг ганц shell script |
| Velociraptor | Windows, Linux, macOS | Олон хостоос query хийж цуглуулах сервертэй endpoint платформ; бие даасан offline цуглуулагч ч үүсгэж чадна |
| Chainsaw | Windows, Linux, macOS дээр ажиллана; Windows артефакт уншина | Аль хэдийн цуглуулсан event log болон бусад Windows артефакт дотроос Sigma болон өөрийн дүрмээр хайх |
| Hayabusa | Windows event log уншина | Windows event log-оос Sigma-д суурилсан threat hunting, хурдан timeline; нэг эсвэл олон хост дээр |
| **Tatar Triage** | Windows (PowerShell 5.1+), Linux (Bash) | Triage: цуглуулах, дүгнэх, эхлээд юуг харахыг хэлэх |

## Товч харьцуулалт

2026 оны 12-р сарын байдлаар төсөл бүрийн өөрийн хуудаснаас; хуудас нь ямар нэг зүйлийг заагаагүй бол хүснэгт таамаглахын оронд "заагаагүй" гэж бичнэ.

| | KAPE | Velociraptor | DFIR ORC | CyLR | UAC | **Tatar Triage** |
|---|---|---|---|---|---|---|
| Юу вэ | Windows цуглуулагч: target-аар файл хуулж, parser ажиллуулна | Сервертэй endpoint платформ; offline цуглуулагч ч үүсгэж чадна | Windows артефакт цуглуулагч (ANSSI): юуг хуулахыг та тохируулна | Live response цуглуулагч: форензик файлуудыг zip руу хуулна | Linux, macOS болон бусад Unix төст системийн цуглуулагч | Live triage: цуглуулж, дүгнэж, эхлээд юуг харахыг хэлнэ |
| Ажилладаг систем | Windows | Windows, Linux, macOS | Windows | Windows, Linux, macOS | Unix төст систем | Windows (PowerShell 5.1+), Linux (Bash) |
| Хэлбэр | Executable | Executable | Executable | Executable (.NET, бие даасан) | Shell script | Уншиж болох script |
| Finding өгөх эсэх | Ажиллуулсан parser-ээрээ | Таны сонгосон query-гээр, тэр дундаа Sigma | Үгүй, цуглуулна | Үгүй, цуглуулна | Үгүй, цуглуулна | Тийм, ATT&CK, итгэлцэл, нотолгоо, дараагийн алхамтай |
| Administrator, root-гүйгээр | Заагаагүй | Заагаагүй | Заагаагүй | Үгүй: админ эрх шаарддаг | Тийм, тугтай, бага цуглуулна | Тийм, анхдагчаар, юуг уншиж чадаагүйгээ хэлнэ |
| Олон хост | Хост бүр дээр ажиллуулна | Флотод зориулсан | Хост бүр дээр, таны тохируулсан build-ээр | Хост бүр дээр ажиллуулна | Хост бүр дээр ажиллуулна | Хост бүр дээр; scan-уудыг offline харьцуулна |
| Лиценз | Дотоод хэрэглээнд үнэгүй, гуравдагч талын ажилд лиценз | AGPL-3.0 | LGPL-2.1+ | GPL-3.0 | Apache-2.0 | MIT |

## Чухал ялгаанууд

**Цуглуулахаас гадна дүгнэдэг.** Дээрх хэрэгслүүдийн ихэнх нь файл цуглуулаад зогсож,
уншихыг танд эсвэл өөр хэрэгсэлд үлдээдэг. Tatar Triage мөн finding гаргадаг. Finding бүр
тогтвортой хурууны хээ, гарсан нотолгоо, ATT&CK техник, шалтгаантай итгэлцэл, санал
болгох дараагийн алхамтай тул нэг хостын хоёр scan-ыг харьцуулж, аль хэдийн цэвэрлэсэн
зүйл цэвэрлэгдсэн хэвээр үлдэнэ ([TOOLS.mn.md](TOOLS.mn.md)). Finding бол сэжүүр, шийдвэр биш.

**Боломжтой газар эрхгүйгээр ажилладаг.** Түгжигдсэн файл хуулдаг эсвэл дискийг шууд
уншдаг цуглуулагчид Administrator эсвэл root хэрэгтэй. Tatar Triage энгийн хэрэглэгчээр
ажиллаж, үүний улмаас юу алдагдсаныг тайлан болон `tatar.log`-д хэлж, эрх шаардах
хэсгүүдийг зөвхөн та хүсвэл хийнэ (`-CollectHives`, `-ExportEvtx`, `-MemoryDump`).

**Зөвхөн уншдаг, offline, нотолгоо нь hash-тай.** Сүлжээний холболт хийхгүй, хост дээр
юу ч өөрчлөхгүй, цуглуулсан бүх зүйлийн SHA-256 manifest-ийг chain-of-custody бүртгэлийн
хамт бичнэ.

**Антивирусыг давахаар бүтээгдсэн.** Уншиж болох script, аюултай зүйл задлахгүй,
анхдагчаар driver эсвэл executable дагалддаггүй ([AV-SAFETY.md](AV-SAFETY.md#мэдэгдлүүд)).

**Санаатайгаар жижиг, ихэнхдээ гүехэн.** Цуглуулалт өргөн боловч гүн биш: дискийг
хуулахгүй, MFT задлахгүй, SRUM уншихгүй, carving хийхгүй. Дээрх хэрэгсэл файлыг
цуглуулж, Tatar Triage түүнийг жагсааж байгаа бол энэ нь сонголтын үнэ юм
([COVERAGE.mn.md](COVERAGE.mn.md)).

## Бусад нь юугаараа илүү вэ

- **Гүн ба acquisition.** KAPE, DFIR ORC, CyLR файлуудыг өөрсдийг нь, түгжигдсэнийг ч хуулж, төлөвшсөн parser-ээр гүн шинжилгээ хийх боломж өгдөг; Tatar Triage ихэнхийг нь жагсаадаг.
- **Олон хост.** Velociraptor нэг серверээс мянга мянган endpoint-оос шууд query хийж цуглуулдаг; Tatar Triage нэг удаад нэг хост дээр ажиллаж, үр дүнг offline харьцуулдаг.
- **Event log-ийн hunting.** Chainsaw, Hayabusa бүтэн event log дээр мянга мянган Sigma дүрэм хэрэглэдэг; Tatar Triage тогтсон event ID-уудыг уншиж, цөөхөнийг нь дүгнэдэг.
- **Санах ой.** UAC өөрийн ажиллуулдаг хэрэгслээр Linux-ийн санах ойг авч чадна; Tatar Triage үүнийг зөвхөн Windows дээр, таны өгсөн `winpmem`-ээр хийдэг.
- **Платформ.** UAC нь macOS, BSD, Solaris, AIX, ESXi-г хамардаг; Tatar Triage нь Windows, Linux-ийг хамардаг.

## Хэзээ өөр хэрэгсэл ашиглах вэ

Administrator байх эрхтэй, хост холбоотой нь аль хэдийн тодорхой, гүн шинжилгээнд
файлууд өөрсдөө хэрэгтэй үед түүхий acquisition хийдэг цуглуулагч (KAPE, DFIR ORC, CyLR)
ашигла. Хост чухал эсэх нь хараахан тодорхойгүй, удирдах эрхгүй машин дээр энгийн
хэрэглэгчийн session-тэй, эсвэл олон хостыг хурдан харьцуулах хэрэгтэй үед эхлээд
Tatar Triage ашигла. Олон баг хоёуланг нь хэрэглэнэ: Tatar Triage-ээр шийдэж, цуглуулагчаар
авна. Файл бүрийг дараа нь юу хийхийг [AFTER-COLLECTION.mn.md](AFTER-COLLECTION.mn.md)-д бичсэн.

## Эх сурвалж

2026 оны 12-р сард уншсан. Хуудас нь ямар нэг зүйлийг заагаагүй бол дээрх "Товч харьцуулалт" хүснэгт таамаглахын оронд "заагаагүй" гэж бичнэ.

- KAPE: [Kroll-ийн KAPE хуудас](https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor-kape) (лиценз, зориулалт)
- Velociraptor: [repository](https://github.com/Velocidex/velociraptor), [лиценз](https://github.com/Velocidex/velociraptor/blob/master/LICENSE), [баримт](https://docs.velociraptor.app/), [offline цуглуулалт](https://docs.velociraptor.app/docs/deployment/offline_collections/)
- UAC: [repository](https://github.com/tclahr/uac), [баримт](https://tclahr.github.io/uac-docs/) (`--run-as-non-root`)
- Chainsaw: [repository](https://github.com/WithSecureOpenSource/chainsaw)
- Hayabusa: [repository](https://github.com/Yamato-Security/hayabusa)
- DFIR ORC: [repository](https://github.com/DFIR-ORC/dfir-orc) (тайлбар, LGPL-2.1+ лиценз, 2026 оны 12-р сард уншсан)
- CyLR: [repository](https://github.com/orlikoski/CyLR) (платформ, админ эрх, GPL-3.0 лиценз, 2026 оны 12-р сард уншсан)
