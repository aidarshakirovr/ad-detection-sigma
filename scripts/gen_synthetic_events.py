import json, copy
NOTE = ("СИНТЕТИЧЕСКИЕ события: составлены вручную по документированной структуре полей "
        "Windows Security (Microsoft Learn, 'Audit ...' / Event ID), а не сняты с реального стенда. "
        "Они проверяют логику правила, а не реальное поведение журнала. "
        "Реальный EVTX с ad-pentest-lab см. README.")
def w(name, title, pos, neg):
    d = {"synthetic": True, "note": NOTE, "rule": f"rules/{name}.yml",
         "positive": [{"name": n, "event": e} for n, e in pos],
         "negative": [{"name": n, "event": e} for n, e in neg]}
    json.dump(d, open(f"tests/events/{name}.json", "w"), ensure_ascii=False, indent=2)
    open(f"tests/events/{name}.json", "a").write("\n")

# 4769
k = {"EventID": 4769, "Channel": "Security", "Computer": "DC01.lab.local",
     "TargetUserName": "alice@LAB.LOCAL", "TargetDomainName": "LAB.LOCAL",
     "ServiceName": "svc_sql", "ServiceSid": "S-1-5-21-1111111111-2222222222-3333333333-1105",
     "TicketOptions": "0x40810000", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:192.168.56.50",
     "IpPort": "49812", "Status": "0x0", "LogonGuid": "{00000000-0000-0000-0000-000000000000}",
     "TransmittedServices": "-"}
def mod(b, **kw):
    e = copy.deepcopy(b); e.update(kw); return e
w("kerberoasting_rc4_tgs", "", 
  [("RC4 TGS к svc_sql (SPN MSSQLSvc/dc01.lab.local:1433)", k)],
  [("AES256 TGS к svc_sql (0x12): ограничение правила, Kerberoasting с AES не ловится", mod(k, TicketEncryptionType="0x12")),
   ("RC4 TGS к компьютерной учётке (WS01$)", mod(k, ServiceName="WS01$")),
   ("Билет к krbtgt (обычный TGT-refresh)", mod(k, ServiceName="krbtgt", TicketEncryptionType="0x17")),
   ("RC4 TGS, но Status != 0x0 (ошибка)", mod(k, Status="0x1b"))])
# 4768
a = {"EventID": 4768, "Channel": "Security", "Computer": "DC01.lab.local",
     "TargetUserName": "svc_backup", "TargetDomainName": "LAB.LOCAL",
     "TargetSid": "S-1-5-21-1111111111-2222222222-3333333333-1106", "ServiceName": "krbtgt",
     "ServiceSid": "S-1-5-21-1111111111-2222222222-3333333333-502", "TicketOptions": "0x40810010",
     "Status": "0x0", "TicketEncryptionType": "0x17", "PreAuthType": "0",
     "IpAddress": "::ffff:192.168.56.50", "IpPort": "49920"}
w("asrep_roasting_no_preauth", "",
  [("TGT для svc_backup без pre-auth (AS-REP roasting из Kali)", a),
   ("PreAuthType как число", mod(a, PreAuthType=0))],
  [("Обычный вход alice с pre-auth (PreAuthType 2, PA-ENC-TIMESTAMP)", mod(a, TargetUserName="alice", PreAuthType="2")),
   ("Компьютерная учётка WS01$ с PreAuthType 0", mod(a, TargetUserName="WS01$")),
   ("PreAuthType 0, но Status != 0x0", mod(a, Status="0x6"))])
# 4662
G1, G2, G3 = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "89e95b76-444d-4c62-991a-0facbeda640c"
d = {"EventID": 4662, "Channel": "Security", "Computer": "DC01.lab.local",
     "SubjectUserSid": "S-1-5-21-1111111111-2222222222-3333333333-1104", "SubjectUserName": "alice",
     "SubjectDomainName": "LAB", "SubjectLogonId": "0x1a2b3c", "ObjectServer": "DS",
     "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "ObjectName": "%{aabbccdd-0000-0000-0000-000000000000}",
     "OperationType": "Object Access", "HandleId": "0x0", "AccessMask": "0x100",
     "Properties": f"%%7688\n\t\t{{{G2}}}\n\t{{19195a5b-6da0-11d0-afd3-00c04fd930c9}}",
     "AdditionalInfo": "-", "AdditionalInfo2": ""}
w("dcsync_non_dc", "",
  [("Get-Changes-All от alice (после добавления в Helpdesk)", d),
   ("Get-Changes от alice", mod(d, Properties=f"%%7688\n\t\t{{{G1}}}")),
   ("Get-Changes-In-Filtered-Set от alice", mod(d, Properties=f"%%7688\n\t\t{{{G3}}}"))],
  [("Репликация с DC02$ (учётка контроллера)", mod(d, SubjectUserName="DC02$")),
   ("4662 с другим GUID (не репликация)", mod(d, Properties="%%7684\n\t\t{bf967a86-0de6-11d0-a285-00aa003049e2}")),
   ("Другое событие (4663)", mod(d, EventID=4663))])
# 5136
s = {"EventID": 5136, "Channel": "Security", "Computer": "DC01.lab.local",
     "SubjectUserSid": "S-1-5-21-1111111111-2222222222-3333333333-500", "SubjectUserName": "Administrator",
     "SubjectDomainName": "LAB", "SubjectLogonId": "0x3e7a1", "DSName": "lab.local", "DSType": "%%14676",
     "ObjectDN": "CN=Helpdesk,CN=Users,DC=lab,DC=local", "ObjectGUID": "{11111111-2222-3333-4444-555555555555}",
     "ObjectClass": "group", "AttributeLDAPDisplayName": "nTSecurityDescriptor",
     "AttributeSyntaxOID": "2.5.5.15", "AttributeValue": "O:DAG:DAD:AI(A;;GA;;;S-1-5-21-1111111111-2222222222-3333333333-1104)",
     "OperationType": "%%14674", "OpCorrelationID": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
     "AppCorrelationID": "-"}
w("acl_group_ntsecuritydescriptor_change", "",
  [("Добавлен ACE на группу Helpdesk (GenericAll для alice)", s)],
  [("Изменён другой атрибут группы (description)", mod(s, AttributeLDAPDisplayName="description", AttributeValue="Help desk")),
   ("nTSecurityDescriptor у пользователя, не у группы", mod(s, ObjectClass="user", ObjectDN="CN=bob,CN=Users,DC=lab,DC=local")),
   ("Изменение атрибута member (ограничение: правило его не ловит)", mod(s, AttributeLDAPDisplayName="member"))])
# 4728
m = {"EventID": 4728, "Channel": "Security", "Computer": "DC01.lab.local",
     "MemberName": "CN=alice,CN=Users,DC=lab,DC=local", "MemberSid": "S-1-5-21-1111111111-2222222222-3333333333-1104",
     "TargetUserName": "Helpdesk", "TargetDomainName": "LAB",
     "TargetSid": "S-1-5-21-1111111111-2222222222-3333333333-1107",
     "SubjectUserSid": "S-1-5-21-1111111111-2222222222-3333333333-1104", "SubjectUserName": "alice",
     "SubjectDomainName": "LAB", "SubjectLogonId": "0x1a2b3c", "PrivilegeList": "-"}
w("acl_helpdesk_member_added", "",
  [("alice добавила себя в глобальную Helpdesk (4728)", m),
   ("Добавление в локальную группу Helpdesk (4732)", mod(m, EventID=4732))],
  [("Добавление в другую группу (Domain Users)", mod(m, TargetUserName="Domain Users")),
   ("Событие удаления из группы (4729)", mod(m, EventID=4729))])
# 4724
p = {"EventID": 4724, "Channel": "Security", "Computer": "DC01.lab.local",
     "TargetUserName": "svc_backup", "TargetDomainName": "LAB",
     "TargetSid": "S-1-5-21-1111111111-2222222222-3333333333-1106",
     "SubjectUserSid": "S-1-5-21-1111111111-2222222222-3333333333-1104", "SubjectUserName": "alice",
     "SubjectDomainName": "LAB", "SubjectLogonId": "0x1a2b3c", "PrivilegeList": "-"}
w("acl_password_reset", "",
  [("alice сбросила пароль svc_backup", p)],
  [("Сброс от имени машинной учётки (WS01$)", mod(p, SubjectUserName="WS01$")),
   ("Смена пароля самим пользователем (4723, не 4724)", mod(p, EventID=4723))])
# 4624
n = {"EventID": 4624, "Channel": "Security", "Computer": "WS01.lab.local",
     "SubjectUserSid": "S-1-0-0", "SubjectUserName": "-", "SubjectDomainName": "-", "SubjectLogonId": "0x0",
     "TargetUserSid": "S-1-5-21-1111111111-2222222222-3333333333-1104", "TargetUserName": "alice",
     "TargetDomainName": "LAB", "TargetLogonId": "0x5a6b7c", "LogonType": "3",
     "LogonProcessName": "NtLmSsp", "AuthenticationPackageName": "NTLM",
     "WorkstationName": "DC01", "LmPackageName": "NTLM V2", "KeyLength": "128",
     "IpAddress": "192.168.56.50", "IpPort": "40222", "ImpersonationLevel": "%%1833"}
w("ntlm_relay_workstation_ip_mismatch", "",
  [("Relay: WorkstationName=DC01, но источник Kali 192.168.56.50", n),
   ("Relay: WorkstationName=WS01 с адреса Kali", mod(n, WorkstationName="WS01"))],
  [("Легитимный NTLM с DC01 с её адреса", mod(n, IpAddress="192.168.56.10")),
   ("Легитимный NTLM с WS01 с её адреса", mod(n, WorkstationName="WS01", IpAddress="192.168.56.20")),
   ("Kerberos-вход (не NTLM)", mod(n, AuthenticationPackageName="Kerberos", LmPackageName="-")),
   ("Интерактивный вход (LogonType 2)", mod(n, LogonType="2")),
   ("Неизвестное имя хоста (ограничение: вне таблицы правило молчит)", mod(n, WorkstationName="KALI"))])
w("ntlm_network_logon_from_kali", "",
  [("NTLM network logon с 192.168.56.50", n)],
  [("NTLM network logon с WS01 (.20)", mod(n, IpAddress="192.168.56.20")),
   ("Kerberos network logon с Kali", mod(n, AuthenticationPackageName="Kerberos")),
   ("NTLM с адреса 192.168.56.150 (граница endswith: не должен совпасть с .50)", mod(n, IpAddress="192.168.56.150"))])
