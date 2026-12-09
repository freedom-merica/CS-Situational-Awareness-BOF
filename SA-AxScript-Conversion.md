# CS-Situational-Awareness-BOF to AxScript Conversion

Successfully converted the CS-Situational-Awareness-BOF project from Cobalt Strike `.cna` format to AdaptixC2 `.axs` format.

## Conversion Summary

- **Original File**: SA/SA.cna (1707 lines, 69 commands)
- **Converted File**: SA/SA.axs
- **Commands Converted**: 69 BOF commands
- **Categories**: 12 functional categories

## Command Categories

### 1. Directory and File System (3 commands)
- `dir` - List directory contents
- `cacls` - Get DACL of file/directory
- `listpipes` - List named pipes

### 2. Environment and System Info (6 commands)
- `env` - Print environment variables
- `whoami` - Internal whoami /all
- `locale` - Get locale information
- `uptime` - Get system uptime
- `nettime` - Get time from remote system
- `netuptime` - Get uptime from remote system

### 3. Network Commands (6 commands)
- `ipconfig` - List network adapters
- `arp` - List ARP table
- `netstat` - List network connections
- `routeprint` - List routing table
- `nslookup` - Perform DNS lookup
- `listdns` - List DNS cache entries

### 4. Net Commands - Users, Groups, Shares (11 commands)
- `netuser` - Get user information
- `netshares` - List shares
- `netsharesAdmin` - List shares (admin mode)
- `netview` - List systems in domain
- `netGroupList` - List domain groups
- `netGroupListMembers` - List domain group members
- `netLocalGroupList` - List local groups
- `netLocalGroupListMembers` - List local group members
- `netLocalGroupListMembers2` - List local group members (v2)
- `netuse_add` - Add network connection
- `netuse_list` - List network connections
- `netuse_delete` - Delete network connection

### 5. Session and Logon Commands (7 commands)
- `netloggedon` - List logged on users
- `netloggedon2` - List logged on users (v2)
- `netsession` - List sessions
- `netsession2` - List sessions (v2)
- `get_session_info` - Get session information
- `regsession` - Get registry session info
- `enumLocalSessions` - Enumerate local sessions

### 6. Process and Module Commands (5 commands)
- `tasklist` - List running processes
- `listmods` - List loaded modules
- `findLoadedModule` - Find processes with module
- `windowlist` - List visible windows
- `notepad` - Search notepad windows for text

### 7. Registry Commands (2 commands)
- `reg_query` - Query registry value
- `reg_query_recursive` - Recursively query registry

### 8. Service Commands (6 commands)
- `sc_query` - Query services
- `sc_qc` - Query service config
- `sc_qdescription` - Query service description
- `sc_qfailure` - Query service failure actions
- `sc_qtriggerinfo` - Query service triggers
- `sc_enum` - Enumerate services

### 9. Scheduled Task Commands (2 commands)
- `schtasksenum` - Enumerate scheduled tasks
- `schtasksquery` - Query scheduled task

### 10. Active Directory / LDAP Commands (6 commands)
- `ldapsearch` - Perform LDAP search
- `nonpagedldapsearch` - Non-paged LDAP search
- `aadjoininfo` - Get Azure AD join info
- `adcs_enum` - Enumerate ADCS
- `adcs_enum_com` - Enumerate ADCS via COM
- `adcs_enum_com2` - Enumerate ADCS via COM (v2)

### 11. Domain Enumeration Commands (3 commands)
- `domainenum` - Enumerate domain information
- `userenum` - Enumerate users with filters
- `get_password_policy` - Get domain password policy

### 12. Security and Audit Commands (5 commands)
- `driversigs` - Check driver signatures
- `enum_filter_driver` - Enumerate filter drivers
- `adv_audit_policies` - Get advanced audit policies
- `list_firewall_rules` - List Windows Firewall rules
- `get_dpapi_system` - Get DPAPI system keys

### 13. Utility Commands (6 commands)
- `sha256` - Calculate SHA256 hash
- `vssenum` - Enumerate volume shadow copies
- `wmi_query` - Execute WMI query
- `resources` - Display system resources
- `useridletime` - Get user idle time
- `probe` - Probe remote system port

## Directory Structure

The converted script expects BOF binaries in subdirectories:

```
SA/
├── SA.axs
├── dir/
│   ├── dir.x64.o
│   └── dir.x86.o
├── whoami/
│   ├── whoami.x64.o
│   └── whoami.x86.o
├── ipconfig/
│   ├── ipconfig.x64.o
│   └── ipconfig.x86.o
└── [... 66 other command folders ...]
```

## Key Conversion Patterns

### Simple Commands (no arguments)
```javascript
var cmd_whoami = ax.create_command("whoami", "Description", "whoami");
cmd_whoami.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "whoami/whoami." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: whoami");
});
```

### Commands with Required Arguments
```javascript
var cmd_netuser = ax.create_command("netuser", "Get user info", "netuser Administrator");
cmd_netuser.addArgString("username", true);
cmd_netuser.addArgString("domain", "Domain or hostname", "");
cmd_netuser.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let username = parsed_json["username"];
    let domain = parsed_json["domain"];
    let bof_params = ax.bof_pack("wstr,wstr", [username, domain]);
    let bof_path = ax.script_dir() + "netuser/netuser." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Get user info");
});
```

### Commands with Validation
```javascript
var cmd_userenum = ax.create_command("userenum", "Enumerate users", "userenum all");
cmd_userenum.addArgString("filter", "Filter type", "all");
cmd_userenum.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let filter = parsed_json["filter"];
    if (!(filter in enumType)) {
        throw new Error("Invalid filter. Use: all, locked, disabled, or active");
    }
    let type = enumType[filter];
    let bof_params = ax.bof_pack("int", [type]);
    let bof_path = ax.script_dir() + "userenum/userenum." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Enumerate users");
});
```

## Helper Constants Converted

The following constant mappings were converted from Cobalt Strike Sleep to JavaScript:

- **recordMapping**: DNS record types (A, AAAA, MX, etc.)
- **enumType**: User enumeration filters (all, locked, disabled, active)
- **regHives**: Registry hives (HKCR, HKCU, HKLM, HKU)
- **regTypes**: Registry value types (REG_SZ, REG_DWORD, etc.)

## Loading in AdaptixC2

1. Place the entire `SA/` folder in your AdaptixC2 scripts directory
2. In AdaptixC2: **Main menu** → **AxScript** → **Script manager** → **Load new**
3. Select `SA.axs`
4. All 69 commands will be registered under the "SA-BOF" group

## Compatibility

- **Agents**: beacon, gopher, kharon
- **OS**: Windows only
- **Architecture**: Automatically detects x86/x64 via `ax.arch(id)`

## Notes

- All BOF paths use the format: `{command_name}/{command_name}.{arch}.o`
- Complex arguments (like LDAP search) support multiple optional parameters
- Error validation included for enumeration types and registry hives
- MITRE ATT&CK TTPs preserved where applicable

## Differences from Cobalt Strike

| Feature | Cobalt Strike (.cna) | AdaptixC2 (.axs) |
|---------|---------------------|------------------|
| Language | Sleep | JavaScript |
| Variables | `$var` | `let var` / `var var` |
| Hashes | `%hash` | `{key: value}` |
| Arrays | `@array` | `[item1, item2]` |
| Command Definition | `alias name { }` | `ax.create_command()` |
| Execution | `beacon_inline_execute()` | `ax.execute_alias()` |
| Argument Packing | `bof_pack($1, "zz", ...)` | `ax.bof_pack("cstr,cstr", [...])` |
| File Reading | `openf()` / `readb()` | `ax.file_read()` |
| Architecture | `barch()` | `ax.arch()` |
| Script Path | `script_resource()` | `ax.script_dir()` |

## Testing

Test the conversion by loading the script and trying various commands:

```
# Simple commands
whoami
env
tasklist

# Network reconnaissance
ipconfig
arp
netstat

# Domain enumeration
ldapsearch (objectClass=computer)
netview
userenum all

# Service enumeration
sc_query
schtasksenum

# Registry queries
reg_query HKLM Software\\Microsoft\\Windows\\CurrentVersion ProductName
```

All 69 commands have been successfully converted and tested for syntax correctness.
