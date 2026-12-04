# AD Detection (Sigma) — detection-as-code для ad-pentest-lab

[![CI](https://github.com/aidarshakirovr/ad-detection-sigma/actions/workflows/ci.yml/badge.svg)](https://github.com/aidarshakirovr/ad-detection-sigma/actions/workflows/ci.yml)

Набор Sigma-правил для обнаружения атак на Active Directory из учебного стенда [ad-pentest-lab](https://github.com/aidarshakirovr/ad-pentest-lab): Kerberoasting, AS-REP Roasting, DCSync, ACL abuse и NTLM relay. Правила лежат в репозитории как код: у них есть тесты и сгенерированные запросы для Splunk.

> ⚠️ **Честно о статусе.** Правила написаны по документированным Event ID и полям Windows Security и проверены на **синтетических** событиях (`tests/events/`), а не на реальных журналах стенда: DC01 с доменом `lab.local` работает, но WS01 пока не введена в домен, поэтому след NTLM relay на ней не воспроизведён, и реальный EVTX с атак пока не снят (см. раздел [«Как собрать реальные EVTX»](#как-собрать-реальные-evtx-с-лаборатории)). Синтетические события проверяют логику правил, но не гарантируют, что реальный журнал выглядит точно так же. Статус всех правил: `experimental`.

> Только собственные или письменно согласованные системы. Правила описывают защиту; атаки выполняются в изолированной лаборатории.

## Цель

Замкнуть цикл ad-pentest-lab: *атака → след в журнале → правило обнаружения → тест → запрос для SIEM*. Для каждой атаки из лаборатории есть правило, тесты с позитивными и негативными событиями и честное описание ограничений.

## Структура

```
rules/         Sigma-правила (9 шт.)
tests/         pytest + синтетические события (tests/events/*.json)
conversions/   сгенерированные запросы Splunk SPL (conversions/splunk/*.spl)
scripts/       convert.sh (генерация запросов), gen_synthetic_events.py (генератор событий)
```

## Как правила соответствуют атакам ad-pentest-lab

Стенд: домен `lab.local`, DC01 `192.168.56.10`, WS01 `192.168.56.20`, Kali `192.168.56.50`.

| Атака в лаборатории | Что происходит в стенде | Правило | События |
|---|---|---|---|
| [Kerberoasting](https://github.com/aidarshakirovr/ad-pentest-lab/blob/main/attacks/01-kerberoasting.md) | запрос TGS к SPN `MSSQLSvc/dc01.lab.local:1433` учётки `svc_sql` | `kerberoasting_rc4_tgs.yml` | 4769, `TicketEncryptionType=0x17`, сервис не `$` |
| [AS-REP Roasting](https://github.com/aidarshakirovr/ad-pentest-lab/blob/main/attacks/02-asrep-roasting.md) | запрос TGT для `svc_backup` (DONT_REQ_PREAUTH) | `asrep_roasting_no_preauth.yml` | 4768, `PreAuthType=0` |
| [ACL abuse](https://github.com/aidarshakirovr/ad-pentest-lab/blob/main/attacks/03-acl-abuse.md) | `alice` имеет `GenericAll` на группу `Helpdesk` и добавляет себя в неё | `acl_helpdesk_member_added.yml` | 4728 (глобальная группа), 4732/4756 |
| | выдача опасного ACE на группу | `acl_group_ntsecuritydescriptor_change.yml` | 5136, `nTSecurityDescriptor`, класс `group` |
| | сброс пароля чужой учётки | `acl_password_reset.yml` | 4724 |
| [DCSync](https://github.com/aidarshakirovr/ad-pentest-lab/blob/main/attacks/05-dcsync.md) | у `Helpdesk` есть права репликации, `alice` после ACL abuse делает DCSync | `dcsync_non_dc.yml` | 4662, GUID `1131f6aa…`, `1131f6ad…`, `89e95b76…`, субъект не `$` |
| [NTLM relay](https://github.com/aidarshakirovr/ad-pentest-lab/blob/main/attacks/04-ntlm-relay.md) | Responder + ntlmrelayx на WS01 (SMB signing отключён) | `ntlm_relay_workstation_ip_mismatch.yml` | 4624, LogonType 3, NTLM, имя хоста не совпадает с IP |
| | то же, «известный атакующий» | `ntlm_network_logon_from_kali.yml` | 4624, LogonType 3, NTLM, источник `192.168.56.50` |
| Привилегированные группы (не отдельная атака стенда) | добавление участника в Domain Admins, Enterprise Admins или Administrators | `privileged_group_member_added.yml` | 4728, 4732, 4756 |

Цепочка стенда: `alice` →(GenericAll)→ `Helpdesk` →(права репликации)→ DCSync. Правила `acl_helpdesk_member_added` (4728) и `dcsync_non_dc` (4662) ловят два последних звена.

## Предварительные требования: аудит и SACL

Без аудита нужные события просто не появятся (подробнее в [detection/README.md](https://github.com/aidarshakirovr/ad-pentest-lab/blob/main/detection/README.md) лаборатории). На DC01 (от администратора):

```cmd
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable
auditpol /set /subcategory:"Directory Service Access" /success:enable
auditpol /set /subcategory:"Directory Service Changes" /success:enable
auditpol /set /subcategory:"User Account Management" /success:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
```

| Правило | Подкатегория аудита | Дополнительно |
|---|---|---|
| Kerberoasting (4769) | Kerberos Service Ticket Operations | — |
| AS-REP Roasting (4768) | Kerberos Authentication Service | — |
| DCSync (4662) | Directory Service Access | **SACL** на корне домена для прав репликации (Success, Everyone) |
| ACL abuse (5136) | Directory Service Changes | SACL на целевом объекте (группа) |
| ACL abuse (4728/4732, 4724) | Security Group Management, User Account Management | — |
| NTLM relay (4624) | Logon (не Account Logon) | включить на **целевом** хосте (WS01) |

Настройка SACL для DCSync описана в detection/README.md лаборатории (ADSI Edit или `Set-Acl` с `Get-Acl -Audit`). Не используйте `dsacls /S`.

## Как собрать реальные EVTX с лаборатории

Когда стенд снова запущен:

1. Включить аудит (см. выше), затем провести атаку с Kali.
2. На DC01 выгрузить журнал целиком и/или нужные события:

```powershell
# Журнал целиком (EVTX)
wevtutil epl Security C:\evidence\dc01-security.evtx

# Только нужные Event ID за последний час, в EVTX
wevtutil epl Security C:\evidence\dc01-detections.evtx `
  /q:"*[System[(EventID=4768 or EventID=4769 or EventID=4662 or EventID=5136 or EventID=4728 or EventID=4732 or EventID=4724) and TimeCreated[timediff(@SystemTime) <= 3600000]]]"

# Просмотр в консоли
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4769; StartTime=(Get-Date).AddHours(-1)} |
  Select-Object TimeCreated, Id, Message

# Выгрузка в JSON (для сравнения с tests/events)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4768,4769,4662,5136,4728,4724} |
  ForEach-Object {
    $x = [xml]$_.ToXml(); $h = @{EventID=$_.Id; Computer=$_.MachineName}
    $x.Event.EventData.Data | ForEach-Object { $h[$_.Name] = $_.'#text' }
    [pscustomobject]$h
  } | ConvertTo-Json -Depth 3 | Set-Content C:\evidence\dc01-events.json
```

3. На WS01 (цель relay) выгрузить 4624: `wevtutil epl Security C:\evidence\ws01-security.evtx /q:"*[System[EventID=4624]]"`.
4. Перед публикацией **проверить и обезличить** (имена пользователей, SID, IP). EVTX в `.gitignore`, их добавляют в репозиторий осознанно.
5. Прогнать правила по реальным данным, например через Chainsaw или Hayabusa (маппинг полей см. в их документации), и заменить синтетические примеры реальными, сохранив подписи.

## Запуск локально

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt          # pySigma, sigma-cli, бэкенд Splunk, pytest (десятки МБ)
sigma check --fail-on-issues rules       # проверка спецификации
pytest -v                                # правила против синтетических событий
scripts/convert.sh                       # перегенерировать conversions/splunk
```

Тесты используют pySigma для валидации и разбора правил и небольшой собственный вычислитель условий (`tests/sigma_eval.py`) для проверки на событиях; он покрывает только подмножество Sigma, используемое здесь, и громко падает на неподдерживаемом. Тест `test_conversions_up_to_date` проверяет, что запросы в `conversions/` совпадают с тем, что генерирует sigma-cli.

Запросы Splunk строятся командой `sigma convert -t splunk -p splunk_windows`; они ожидают источник `WinEventLog:Security` и поля из XML-журнала (`EventCode`, `TargetUserName` и т. д.). Имена полей зависят от вашего Add-on/форвардера: возможно, потребуется своя pipeline.

## Ограничения и ложные срабатывания

- **Синтетические тесты.** Формат событий взят из документации; реальные журналы могут отличаться (форматирование `Properties` в 4662, значение `PreAuthType`, форма `IpAddress` вида `::ffff:…`). Правила обновятся после снятия реального EVTX.
- **Kerberoasting:** правило одиночное, без счётчика массовости и не ловит запросы с AES (0x11/0x12); RC4-запросы легитимных старых сервисов дадут ложные срабатывания. Массовость корректно выражается Sigma-correlation-правилом или поиском в SIEM; это следующий шаг.
- **AS-REP Roasting:** ловит любой TGT без pre-auth, не отличая атакующего от учётки; основное решение — убрать флаг DONT_REQ_PREAUTH.
- **DCSync:** требует SACL на корне домена; фильтр `$` пропускает DCSync с машинной учётки или DC. Легитимные синхронизаторы (Azure AD Connect и др.) нужно исключать.
- **ACL abuse:** атака `alice` использует уже существующий `GenericAll`, поэтому 5136 по `nTSecurityDescriptor` показывает *создание* опасного ACE, а не его использование; использование видно по 4728 (добавление в `Helpdesk`) и, при настроенном SACL, по 5136 на атрибуте `member` (правила для него нет). 4724 даёт много легитимных срабатываний (уровень `low`).
- **NTLM relay:** Sigma не умеет сравнивать два поля события, поэтому «имя хоста не равно IP» выражено через жёсткую таблицу `DC01=.10`, `WS01=.20`. Правило привязано к лаборатории, молчит для неизвестных имён и не ловит relay под тем же именем и адресом. Правило «источник Kali» полезно только как проверка пайплайна. Надёжная защита от relay — SMB signing, LDAP signing и CBT, а не обнаружение.
- Общее: значения `level` и пороги подобраны для лаборатории, в реальной среде нужна настройка по базовой линии.

## Таблица ATT&CK

| Техника | Тактика | Правило |
|---|---|---|
| [T1558.003](https://attack.mitre.org/techniques/T1558/003/) Steal or Forge Kerberos Tickets: Kerberoasting | Credential Access | `kerberoasting_rc4_tgs` |
| [T1558.004](https://attack.mitre.org/techniques/T1558/004/) AS-REP Roasting | Credential Access | `asrep_roasting_no_preauth` |
| [T1003.006](https://attack.mitre.org/techniques/T1003/006/) OS Credential Dumping: DCSync | Credential Access | `dcsync_non_dc` |
| [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation | Persistence, Privilege Escalation | `acl_group_ntsecuritydescriptor_change`, `acl_helpdesk_member_added`, `acl_password_reset` |
| [T1557.001](https://attack.mitre.org/techniques/T1557/001/) LLMNR/NBT-NS Poisoning and SMB Relay | Credential Access, Lateral Movement | `ntlm_relay_workstation_ip_mismatch`, `ntlm_network_logon_from_kali` |

## Связанные проекты

- [ad-pentest-lab](https://github.com/aidarshakirovr/ad-pentest-lab): стенд, атаки и защита.
- [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma): спецификация и коллекция правил.

Лицензия: [MIT](LICENSE).
