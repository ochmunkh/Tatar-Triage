# Finding-ээс тайлан хүртэл

[English](REPORTING.md) · [← README](../README.mn.md)

Tatar Triage таны тайланг бичдэггүй. Эх сурвалж руу нь буцааж шалгаж болох нотлох баримт өгдөг. Энэ хуудас юуг иш татах, finding-ийн төрөл бүр тайлангийн аль хэсэгт ихэвчлэн орох, хязгаарыг хэрхэн илэрхийлэхийг тайлбарлана. Тайлангийн хэсэгт холбох нь зохиогчийн санал, стандарт биш.

## Юуг иш татах вэ

| Зүйл | Хаана байдаг | Яагаад иш татах вэ |
|---|---|---|
| Case, шинжээч, эхлэх ба дуусах цаг, цагийн бүс, ажилласан скриптийн хэш | `chain_of_custody.txt` | Хэн, хэзээ, ямар build-ээр юу цуглуулсныг харуулна |
| Цуглуулсан файл бүрийн болон manifest-ийн өөрийн хэш | `manifest_sha256.txt`, `manifest_sha256.txt.sha256` | Уншигч файлууд хөндөгдөөгүйг баталгаажуулна |
| Хэрэгслийн хувилбар | `summary.json` дахь `version` | Ямар дүрэм finding-үүдийг гаргасныг уншигчид хэлнэ |
| Finding id (`TTR-F-NNN`) | `summary.txt`, `findings.json` | Нэг run доторх finding-ийг нэрлэнэ; run-уудын хооронд тогтвортой биш |
| `fingerprint` | `findings.json` | Finding юу болохыг нэрлэнэ; нэг хост дээр скан бүрт ижил |
| `contentHash` | `findings.json` | Ноцтой байдал, итгэлцэл эсвэл дэлгэрэнгүй өөрчлөгдөхөд өөрчлөгдөнө |
| `evidence[]` | `findings.json` | Finding гарсан тайлангийн файл ба хэсэг |
| Юу цуглуулаагүй | `tatar.log` | Цуглуулалтын хязгаарыг хэлнэ |

## Finding ихэвчлэн хаашаа орох вэ

| Finding-ийн ангилал | Ихэвчлэн дэмждэг тайлангийн хэсэг |
|---|---|
| `process` | Ажиллаж буй програм хангамж |
| `persistence` | Persistence |
| `privesc` | Эрх ахиулах сул тал |
| `lateral`, `sessions` | Хажуугийн хөдөлгөөн ба logon |
| `rmm` | Remote-access хэрэгслүүд |
| `useractivity`, `motw` | Хэрэглэгчийн үйл ажиллагаа ба татаж авсан зүйлс |
| `obfscan`, `indicators` | Сэжигтэй файл ба скрипт |
| `network` | Сүлжээний тохиргоо |
| `users` | Account-ууд |
| `eventlogs` | Лог ба түүнд хөндлөнгөөс оролцсон байдал |
| `ioc` | Өөрийн indicator жагсаалттай таарсан зүйлс |
| `suid`, `sshkeys`, `bashhistory`, `context` (Linux) | Linux-д хамаарах finding |

## Нэг finding-ийг хэрхэн бичих вэ

Finding-ийг хэл, нотлох баримтыг заа, өөрийн дүгнэлтийг тусад нь өг. Ингэвэл уншигч аль хэсэг нь хэрэгслээс, аль нь таных гэдгийг харна:

```text
Finding TTR-F-007, fingerprint 0123456789abcdef, severity Review (tool 1.17.11).
Evidence: TATAR_Report_HOST_2026-11-19_10-00-00.txt, the section named in the finding.
Observation: the hosts file maps a login address to an unexpected IP address.
Assessment (analyst): not approved by the owner; reason for escalation.
```

Fingerprint-тэй мөр нь дараагийн тайланд тухайн finding-ийг дахин тайлбарлахгүйгээр "ижил finding одоо ч байна" гэж хэлэх боломж олгоно.

## Хязгаараа хэл

- Finding бол шалгах сэжүүр, шийдвэр биш. Хост халдлагад өртсөнийг нотлоогүй бол "цуглуулагч мэдээлсэн", "би үнэлсэн" гэж бич.
- Run эрхтэй байсан эсэхийг хэл. Administrator эсвэл root-гүй run бүгдийг уншиж чадахгүй бөгөөд дүгнэлт үүнийг хэлдэг.
- `tatar.log`-оос юу цуглуулаагүй, логийн ямар сохор цэг байгааг хэл. Цэвэр үр дүн хост цэвэр гэдгийг батлахгүй.
- Цагийн тэмдэглэлийг хэл: `chain_of_custody.txt` цагийн бүсийг тэмдэглэж, хостын цагийг гадны цагтай тулгаагүй гэж заадаг. Өөрийнхөө хэмжсэн зөрүүг бич.

## Хянан үзэж, гарын үсэг зурах

Хяналтаа нотлох хавтсанд биш, өөрийн тайландаа бич: тэнд байгаа бүх файл `manifest_sha256.txt`-д бүртгэлтэй тул өөрчилбөл manifest-ийн шалгалт амжилтгүй болно. Цуглуулалт бүрт нэг ийм блок ихэнх тайлан, аудитад хангалттай:

```text
Collection    : HOST_2026-12-07_09-14-00 (tool 1.17.11), manifest checked: yes / no
Reviewed by   :
Role          :
Date (UTC)    :
Conclusion    : no evidence of compromise / leads to investigate / compromise confirmed
Limits stated : privileged run yes / no; logging gaps listed in tatar.log
Signature     :
```

## Chain of custody

`chain_of_custody.txt`-ийн зүйлсийг тайланд хуул, өөрийн бичилтүүдийг нэм (хавтсыг хэн, хэзээ, хаашаа хуулсан), хуулбар дээр ажиллахын өмнө ба дараа хийсэн manifest шалгалтаа тэмдэглэ. Эдгээр нь ISO/IEC 27037-ийн chain-of-custody бүртгэлд хүлээгддэг зүйлсийн төрөл. Хэрэгсэл тэдгээрийг бүртгэнэ, таны процессыг стандартад нийцүүлдэггүй ([SECURITY-TESTING.mn.md](SECURITY-TESTING.mn.md)). Дууссан тайлан нь нотлох хавтастай адил нууц ([README](../README.mn.md)-ийн нотлох хавтасны нууцлалын тухай догол мөрийг үз).
