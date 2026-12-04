# SOC-03: SIEM Detection Rule Pack with Tuning Metrics

A set of 8 custom detection rules written in Kibana (Elastic Security) for a Windows lab machine. Each rule is mapped to MITRE ATT&CK, triggered with a safe simulation, and then tuned to remove a false positive. For every rule I recorded how many alerts it produced before and after tuning.

## Lab setup

- **SIEM:** Elastic Stack (Elasticsearch + Kibana) on an Ubuntu VM
- **Endpoint:** Windows VM sending Security and Sysmon logs to the SIEM
- **Data used:** Windows Security log (failed logons, account changes) and Sysmon Event ID 1 (process creation)
- **Rule type:** Threshold rule for Rule 1, custom KQL query rules for Rules 2 to 8
- **Schedule:** every rule runs every 5 minutes with a 1 minute look-back

## How each rule was built

1. Run a safe simulation on the Windows VM using built-in one-line commands (no external tools, no scripts).
2. Find the resulting event in Kibana Discover and confirm which fields hold the data.
3. Write the rule query, set severity, tags and ATT&CK mapping.
4. Trigger it once with an attack simulation and once with a harmless "normal admin" action, and record the alert count (**before tuning**).
5. Tune the query to exclude the normal action, re-run both tests, and record the alert count (**after tuning**).

## Commands used in the Windows lab (plain English)

I did not write any scripts. Every test used a built-in Windows command typed on one line, or a normal action like typing a wrong password. These commands are the "attacks" I simulated. They are safe, they only touch a throwaway lab machine, and each one was cleaned up straight after the test. Commands that change the system need an administrator window, and I note that below.

### Rule 1: failed logons (no command, a normal action)
- **What I did:** locked the screen with Windows + L and typed a wrong password several times.
- **What it does:** Windows records a failed logon (Event ID 4625) every time. Many failures in a short time look like someone guessing a password.
- **Tests:** 5 and 6 wrong passwords as the "attack", 3 wrong passwords as a normal user mistyping.

### Rule 2: creating and promoting a user account (admin window)
| Command | What it does |
|---|---|
| `net user soctest <test-password> /add` | Creates a new local user account called `soctest`. An attacker does this to keep a hidden way back into the machine. |
| `net localgroup Administrators soctest /add` | Makes that account an administrator, which gives it full control. This is the dangerous part. |
| `net localgroup "Remote Desktop Users" soctest /add` | Adds the account to a low-risk group. I used this as the harmless "normal" change to test the false positive. |
| `net user soctest /delete` | Deletes the test account. This is the clean-up. |

I used the same commands a second time with an account called `soctest2` to test the tuned rule. `<test-password>` stands for a throwaway password I made up for the lab. Both accounts were deleted.

### Rule 3: discovery commands (normal Command Prompt)
| Command | What it does |
|---|---|
| `whoami` | Shows which user account is logged in. Attackers run it first to learn who they are on the machine. |
| `net user` | Lists the user accounts on the machine. Attackers use it to find accounts to target. |

Nothing is created or changed. Typing `net user` also starts a second background program called `net1.exe`, which is why one command made two events.

### Rule 4: hidden PowerShell command (normal PowerShell window)
```
$c=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'soc03 test'")); powershell.exe -EncodedCommand $c
```
- **First half:** turns the text `Write-Output 'soc03 test'` into Base64, a scrambled-looking text format. It only prepares the test.
- **Second half:** starts PowerShell and gives it the scrambled text with `-EncodedCommand`. PowerShell decodes it and runs it. The test command only prints a line of text.
- **Why it matters:** attackers use `-EncodedCommand` to hide what their script does from a person reading the logs.
- **Tests:** one command was the "attack", a second one with a different message was the simulated IT job.

### Rule 5: scheduled task (normal Command Prompt)
| Command | What it does |
|---|---|
| `schtasks /create /tn "soc03attack" /tr "notepad.exe" /sc once /st 23:59` | Creates a scheduled task named `soc03attack` that would open Notepad once at 23:59. Attackers use scheduled tasks to run their program again later, even after a reboot. |
| `schtasks /delete /tn "soc03attack" /f` | Deletes the task. This is the clean-up. |

I ran the same pair for a second task called `ITBackupNightly`, which stood in for a normal IT backup job. Parts of the command: `/tn` is the task name, `/tr` is the program to run, `/sc once` means a single time, `/st` is the start time, `/f` means "do it without asking".

### Rule 6: clearing a Windows log (admin window)
| Command | What it does |
|---|---|
| `wevtutil cl Application` | Clears (deletes) all entries in the Windows Application log. Attackers clear logs to hide what they did. |
| `wevtutil cl Setup` | Does the same for the Setup log. I used this as the harmless "normal clean-up". |

`cl` means "clear". Clearing a log cannot be undone, so I only cleared the Application and Setup logs, which I did not need. I never cleared the Security or Sysmon logs, which the rules depend on.

### Rule 7: Run key in the registry (normal Command Prompt)
| Command | What it does |
|---|---|
| `reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v soc03attack /t REG_SZ /d "notepad.exe" /f` | Adds an entry to the Windows "Run" list for the current user. Anything in that list starts automatically every time the user logs in, so attackers use it to keep their program running. |
| `reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v soc03attack /f` | Removes the entry. This is the clean-up. |

Parts of the command: `reg` edits the Windows registry (a settings database), `/v` is the name of the entry, `/d` is the program it starts, `/f` means "do it without asking". I ran the same pair for `ITBackupAgent`, which stood in for a normal backup program.

### Rule 8: Windows service (admin window)
| Command | What it does |
|---|---|
| `sc create soc03attack binPath= "C:\Windows\System32\notepad.exe"` | Creates a Windows service named `soc03attack` that points at Notepad. Services start with Windows and run in the background, so attackers use them to keep access. The service was never started. |
| `sc delete soc03attack` | Deletes the service. This is the clean-up. |

`sc` is the Service Control tool, and `binPath=` is the program the service would run. The space after `=` is required. I ran the same pair for `ITBackupSvc`, which stood in for a normal backup service.

### Everything I created, and what happened to it
| Rule | Test items created | Removed afterwards? |
|---|---|---|
| 1 | Failed logon events only | Nothing to remove |
| 2 | User accounts `soctest` and `soctest2` | Yes, both deleted |
| 3 | Nothing | Nothing to remove |
| 4 | Nothing on disk, only text printed | Nothing to remove |
| 5 | Tasks `soc03test`, `soc03attack`, `soc03attack2`, `ITBackupNightly` | Yes, all deleted |
| 6 | Cleared the Application and Setup logs | The old entries in those two logs are gone, which was fine for the lab |
| 7 | Run entries `soc03test`, `soc03attack`, `soc03attack2`, `ITBackupAgent` | Yes, all deleted |
| 8 | Services `soc03test`, `soc03attack`, `soc03attack2`, `ITBackupSvc` | Yes, all deleted |

## Results summary

| # | Rule | ATT&CK | Severity | Before tuning | After tuning |
|---|------|--------|----------|---------------|--------------|
| 1 | Failed Logon Burst (5+ in 5 min) | T1110 | Medium | 2 alerts (1 real, 1 false positive) | 1 alert (real attack only) |
| 2 | New Local Account or Admin Group Addition | T1136.001, T1098 | High | 3 alerts (2 real, 1 false positive) | 2 alerts (real only) |
| 3 | Discovery Commands (whoami, net) | T1033, T1087.001 | Low | 3 alerts for one pair of commands | 2 alerts for one pair of commands |
| 4 | Encoded PowerShell Command | T1059.001 | High | 2 alerts (1 real, 1 false positive) | 1 alert (real only) |
| 5 | Scheduled Task Created | T1053.005 | Medium | 2 alerts (1 real, 1 false positive) | 1 alert (real only) |
| 6 | Windows Event Log Cleared | T1070.001 | High | 2 alerts (1 real, 1 false positive) | 1 alert (real only) |
| 7 | Registry Run Key Persistence | T1547.001 | Medium | 2 alerts (1 real, 1 false positive) | 1 alert (real only) |
| 8 | New Windows Service Created | T1543.003 | Medium | 2 alerts (1 real, 1 false positive) | 1 alert (real only) |

## Rule details

### Rule 1: Failed Logon Burst (T1110, Credential Access)
- **Detects:** repeated failed Windows logons for one account, a sign of password guessing.
- **Data:** Security log, Event ID 4625.
- **Type:** Threshold rule grouped by `winlog.event_data.TargetUserName`.
- **Simulation:** wrong password entered at the Windows lock screen.
- **Tuning:** threshold raised from 3 to 5. Three mistyped passwords (normal user behavior) produced an alert before tuning and none after. A burst of 5 or 6 failures still fires.

### Rule 2: New Local Account or Admin Group Addition (T1136.001, T1098, Persistence)
- **Detects:** a local account being created, or being added to the Administrators group.
- **Data:** Security log, Event ID 4720 (account created) and 4732 (member added to a local group).
- **Simulation:** `net user` to create a test account, then `net localgroup Administrators` to elevate it.
- **Tuning:** the first version alerted on every local group change. The query now alerts on 4732 only when the group is `Administrators`. Changes to other groups (for example Remote Desktop Users) no longer alert.
- **Final query:**
```
winlog.channel : "Security" and (event.code : "4720" or (event.code : "4732" and winlog.event_data.TargetUserName : "Administrators"))
```

### Rule 3: Discovery Commands (T1033, T1087.001, Discovery)
- **Detects:** `whoami` and `net user`, commands an attacker runs after getting access.
- **Data:** Sysmon Event ID 1 (process creation).
- **Simulation:** `whoami` and `net user` in a normal Command Prompt.
- **Tuning:** typing `net user` also launches `net1.exe` in the background, so one command produced two alerts. Excluding `net1.exe` removes the duplicate.
- **Final query:**
```
winlog.channel : "Microsoft-Windows-Sysmon/Operational" and event.code : "1" and message : ("whoami.exe" or "net.exe") and not message : "net1.exe"
```

### Rule 4: Encoded PowerShell Command (T1059.001, Execution)
- **Detects:** `powershell.exe` started with `-EncodedCommand`, which attackers use to hide what a script does.
- **Data:** Sysmon Event ID 1.
- **Simulation:** two harmless encoded commands that only print text, one as the "attack" and one as a simulated IT job.
- **Tuning:** the simulated IT job's exact encoded string was excluded, so only the attack command alerts.

### Rule 5: Scheduled Task Created (T1053.005, Persistence)
- **Detects:** `schtasks /create`, used to keep access after a reboot.
- **Data:** Sysmon Event ID 1.
- **Simulation:** two scheduled tasks created and deleted straight away. One was the "attack", the other a simulated nightly IT backup task.
- **Tuning:** the IT backup task name was excluded.
- **Final query:**
```
winlog.channel : "Microsoft-Windows-Sysmon/Operational" and event.code : "1" and message : ("schtasks /create" or "schtasks.exe /create") and not message : "ITBackupNightly"
```

### Rule 6: Windows Event Log Cleared (T1070.001, Defense Evasion)
- **Detects:** `wevtutil cl`, used to wipe logs and hide activity.
- **Data:** Sysmon Event ID 1.
- **Simulation:** the harmless Application log was cleared as the "attack", and the Setup log as a simulated maintenance clean-up.
- **Tuning:** clearing the Setup log was excluded.
- **Note:** Kibana's built-in ATT&CK list had no sub-technique entry for this under the newer Stealth tactic, so the rule uses technique T1070 (Indicator Removal) and records T1070.001 in a tag and in the description.
- **Final query:**
```
winlog.channel : "Microsoft-Windows-Sysmon/Operational" and event.code : "1" and message : ("wevtutil cl" or "wevtutil.exe cl") and not message : ("wevtutil cl Setup" or "wevtutil.exe cl Setup")
```

### Rule 7: Registry Run Key Persistence (T1547.001, Persistence)
- **Detects:** `reg add` on the Run key, which starts a program at every login.
- **Data:** Sysmon Event ID 1.
- **Simulation:** two test values added to the current user's Run key and deleted straight away. One was the "attack", the other a simulated IT backup agent.
- **Tuning:** the IT backup agent value name was excluded.
- **Final query:**
```
winlog.channel : "Microsoft-Windows-Sysmon/Operational" and event.code : "1" and message : "reg add" and message : "CurrentVersion\\Run" and not message : "ITBackupAgent"
```

### Rule 8: New Windows Service Created (T1543.003, Persistence)
- **Detects:** `sc create`, used to run a program as a service.
- **Data:** Sysmon Event ID 1.
- **Simulation:** two services created and deleted straight away, pointing at Notepad. They never started. One was the "attack", the other a simulated IT backup service.
- **Tuning:** the IT backup service name was excluded.
- **Final query:**
```
winlog.channel : "Microsoft-Windows-Sysmon/Operational" and event.code : "1" and message : ("sc create" or "sc.exe create") and not message : "ITBackupSvc"
```

## What I learned

- Check the fields in Discover before writing a rule. The Sysmon events in this lab arrive with the process details inside the `message` text, not in separate parsed fields, so the rules match on the message text.
- A rule that fires is not the same as a good rule. Each one produced a false positive until I tuned it.
- A single command can create several events. `net user` creates both a `net.exe` and a `net1.exe` event, which doubled the alerts until I excluded the second one.
- Alert timing matters. A rule runs on a schedule, so alerts appear after the next run, not instantly.

## Limitations

- The "false positives" are simulated by me, so the counts show that the tuning works in this lab, not how often it would help in production.
- Several exclusions are allow-lists by name (a task, service or registry value name). An attacker can reuse a trusted-looking name, so a production rule should also check the parent process, the file path and the user.
- Excluding the Setup log from Rule 6 is acceptable here, but a production rule should always alert on clearing the Security and System logs.
- Everything was tested with built-in Windows commands on one lab machine. There was no real attacker tooling.

## Screenshots

The `screenshots/` folder holds the rule details page and the alert list for each rule.
