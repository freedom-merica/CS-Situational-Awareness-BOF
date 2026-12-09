// ========================================
// Situational Awareness BOF Extension for AdaptixC2
// Converted from Cobalt Strike .cna format
// ========================================

var metadata = {
    name: "SA-BOF",
    description: "Situational Awareness BOF commands for reconnaissance and enumeration"
};

// ========================================
// Helper Constants
// ========================================

const recordMapping = {
    "A": 1, "NS": 2, "MD": 3, "MF": 4, "CNAME": 5, "SOA": 6,
    "MB": 7, "MG": 8, "MR": 9, "WKS": 0xb, "PTR": 0xc,
    "HINFO": 0xd, "MINFO": 0xe, "MX": 0xf, "TEXT": 0x10,
    "RP": 0x11, "AFSDB": 0x12, "X25": 0x13, "ISDN": 0x14,
    "RT": 0x15, "AAAA": 0x1c, "SRV": 0x21, "WINSR": 0xff02,
    "KEY": 0x0019, "ANY": 0xff
};

const enumType = {
    "all": 1, "locked": 2, "disabled": 3, "active": 4
};

const regHives = {
    "HKCR": 0, "HKCU": 1, "HKLM": 2, "HKU": 3
};

const regTypes = {
    "REG_SZ": 1, "REG_EXPAND_SZ": 2, "REG_BINARY": 3,
    "REG_DWORD": 4, "REG_MULTI_SZ": 7, "REG_QWORD": 11
};

// ========================================
// Directory and File System Commands
// ========================================

var cmd_dir = ax.create_command("dir", "Lists directory contents using BOF", "dir C:\\\\Windows");
cmd_dir.addArgString("directory", "Target directory", ".\\");
cmd_dir.addArgString("recursive", "Recursive (/s flag)", "");
cmd_dir.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let targetdir = parsed_json["directory"];
    let subdirs = (parsed_json["recursive"] === "/s" || parsed_json["recursive"] === "s") ? 1 : 0;

    let bof_params = ax.bof_pack("cstr,short", [targetdir, subdirs]);
    let bof_path = ax.script_dir() + "dir/dir." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Directory listing");
});

var cmd_cacls = ax.create_command("cacls", "Get DACL of file or directory", "cacls C:\\\\Windows\\\\System32\\\\config");
cmd_cacls.addArgString("path", true);
cmd_cacls.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let path = parsed_json["path"];

    let bof_params = ax.bof_pack("wstr", [path]);
    let bof_path = ax.script_dir() + "cacls/cacls." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Get DACL");
});


// ========================================
// Environment and System Info
// ========================================

var cmd_env = ax.create_command("env", "Print environment variables", "env");
cmd_env.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "env/env." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Get environment variables");
});

var cmd_whoami = ax.create_command("whoami", "Internal version of whoami /all", "whoami");
cmd_whoami.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "whoami/whoami." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: whoami");
});

var cmd_locale = ax.create_command("locale", "Get locale information", "locale");
cmd_locale.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "locale/locale." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Get locale");
});

var cmd_uptime = ax.create_command("uptime", "Get system uptime", "uptime");
cmd_uptime.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "uptime/uptime." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Get uptime");
});

var cmd_nettime = ax.create_command("nettime", "Get time from remote system", "nettime DC01");
cmd_nettime.addArgString("hostname", "Remote hostname", "");
cmd_nettime.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("wstr", [hostname]);
    let bof_path = ax.script_dir() + "nettime/nettime." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Get remote time");
});

var cmd_netuptime = ax.create_command("netuptime", "Get uptime from remote system", "netuptime DC01");
cmd_netuptime.addArgString("hostname", true);
cmd_netuptime.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("wstr", [hostname]);
    let bof_path = ax.script_dir() + "netuptime/netuptime." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Get remote uptime");
});

// ========================================
// Network Commands
// ========================================

var cmd_ipconfig = ax.create_command("ipconfig", "List network adapter information", "ipconfig");
cmd_ipconfig.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "ipconfig/ipconfig." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Get network config");
});

var cmd_arp = ax.create_command("arp", "List ARP table", "arp");
cmd_arp.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "arp/arp." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Get ARP table");
});

var cmd_netstat = ax.create_command("netstat", "List network connections (filter: any of tcp udp ipv4 ipv6)", "netstat tcp ipv4");
cmd_netstat.addArgString("filter", "Any of: tcp udp ipv4 ipv6 (empty = all)", "");
cmd_netstat.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    // Same mask as SA.cna: 0x0001 TCPv4, 0x0010 TCPv6, 0x0100 UDPv4, 0x1000 UDPv6.
    // Extra words are appended to the last argument, so "netstat tcp ipv4" works.
    let args = (parsed_json["filter"] || "").toLowerCase();
    let mask = 0x1111;
    if (args.length > 0) {
        let v4 = args.includes("ipv4"), v6 = args.includes("ipv6");
        let tcp = args.includes("tcp"), udp = args.includes("udp");
        if (!v4 && !v6) { v4 = true; v6 = true; }
        if (!tcp && !udp) { tcp = true; udp = true; }
        mask = 0;
        if (v4 && tcp) mask |= 0x0001;
        if (v6 && tcp) mask |= 0x0010;
        if (v4 && udp) mask |= 0x0100;
        if (v6 && udp) mask |= 0x1000;
    }
    let bof_params = ax.bof_pack("int", [mask]);
    let bof_path = ax.script_dir() + "netstat/netstat." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Get network connections");
});

var cmd_routeprint = ax.create_command("routeprint", "List routing table", "routeprint");
cmd_routeprint.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "routeprint/routeprint." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Get routing table");
});

var cmd_nslookup = ax.create_command("nslookup", "Perform DNS lookup", "nslookup google.com A");
cmd_nslookup.addArgString("hostname", true);
cmd_nslookup.addArgString("type", "Record type (A, AAAA, NS, etc)", "A");
cmd_nslookup.addArgString("server", "DNS server", "");
cmd_nslookup.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hostname = parsed_json["hostname"];
    let typeStr = parsed_json["type"];
    let server = parsed_json["server"];

    let recordType = recordMapping[typeStr.toUpperCase()] || 1;

    let bof_params = ax.bof_pack("cstr,cstr,short", [hostname, server, recordType]);
    let bof_path = ax.script_dir() + "nslookup/nslookup." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: DNS lookup");
});

var cmd_listdns = ax.create_command("listdns", "List DNS cache entries", "listdns");
cmd_listdns.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "listdns/listdns." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: List DNS cache");
});

// ========================================
// Net Commands (Users, Groups, Shares)
// ========================================

var cmd_netuser = ax.create_command("netuser", "Get information about user", "netuser Administrator");
cmd_netuser.addArgString("username", true);
cmd_netuser.addArgString("domain", "Domain or hostname", "");
cmd_netuser.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let username = parsed_json["username"];
    let domain = parsed_json["domain"];

    let bof_params = ax.bof_pack("wstr,wstr", [username, domain]);
    let bof_path = ax.script_dir() + "netuser/netuser." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Get user info");
});

var cmd_netshares = ax.create_command("netshares", "List shares on remote system", "netshares DC01");
cmd_netshares.addArgString("hostname", "Remote hostname", "");
cmd_netshares.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("wstr,int", [hostname, 0]);
    let bof_path = ax.script_dir() + "netshares/netshares." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List shares");
});

var cmd_netsharesAdmin = ax.create_command("netsharesAdmin", "List shares with admin rights", "netsharesAdmin DC01");
cmd_netsharesAdmin.addArgString("hostname", "Remote hostname", "");
cmd_netsharesAdmin.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("wstr,int", [hostname, 1]);
    let bof_path = ax.script_dir() + "netshares/netshares." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List shares (admin)");
});

var cmd_netview = ax.create_command("netview", "List systems in domain", "netview");
cmd_netview.addArgString("domain", "Target domain", "");
cmd_netview.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let domain = parsed_json["domain"];

    let bof_params = ax.bof_pack("wstr", [domain]);
    let bof_path = ax.script_dir() + "netview/netview." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Net view");
});

var cmd_netGroupList = ax.create_command("netGroupList", "List domain groups", "netGroupList");
cmd_netGroupList.addArgString("domain", "Target domain", "");
cmd_netGroupList.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let domain = parsed_json["domain"];

    let bof_params = ax.bof_pack("wstr", [domain]);
    let bof_path = ax.script_dir() + "netGroupList/netGroupList." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List domain groups");
});

var cmd_netGroupListMembers = ax.create_command("netGroupListMembers", "List members of domain group", "netGroupListMembers \"Domain Admins\"");
cmd_netGroupListMembers.addArgString("groupname", true);
cmd_netGroupListMembers.addArgString("domain", "Target domain", "");
cmd_netGroupListMembers.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let groupname = parsed_json["groupname"];
    let domain = parsed_json["domain"];

    let bof_params = ax.bof_pack("wstr,wstr", [groupname, domain]);
    let bof_path = ax.script_dir() + "netGroupListMembers/netGroupListMembers." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List group members");
});

var cmd_netLocalGroupList = ax.create_command("netLocalGroupList", "List local groups", "netLocalGroupList DC01");
cmd_netLocalGroupList.addArgString("hostname", "Target hostname", "");
cmd_netLocalGroupList.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("wstr", [hostname]);
    let bof_path = ax.script_dir() + "netLocalGroupList/netLocalGroupList." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List local groups");
});

var cmd_netLocalGroupListMembers = ax.create_command("netLocalGroupListMembers", "List members of local group", "netLocalGroupListMembers Administrators");
cmd_netLocalGroupListMembers.addArgString("groupname", true);
cmd_netLocalGroupListMembers.addArgString("hostname", "Target hostname", "");
cmd_netLocalGroupListMembers.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let groupname = parsed_json["groupname"];
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("wstr,wstr", [groupname, hostname]);
    let bof_path = ax.script_dir() + "netLocalGroupListMembers/netLocalGroupListMembers." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List local group members");
});

var cmd_netLocalGroupListMembers2 = ax.create_command("netLocalGroupListMembers2", "List members of local group (v2)", "netLocalGroupListMembers2 Administrators");
cmd_netLocalGroupListMembers2.addArgString("groupname", true);
cmd_netLocalGroupListMembers2.addArgString("hostname", "Target hostname", "");
cmd_netLocalGroupListMembers2.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let groupname = parsed_json["groupname"];
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("wstr,wstr", [groupname, hostname]);
    let bof_path = ax.script_dir() + "netLocalGroupListMembers2/netLocalGroupListMembers2." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List local group members (v2)");
});

// ========================================
// Session and Logon Commands
// ========================================

var cmd_netloggedon = ax.create_command("netloggedon", "List logged on users", "netloggedon DC01");
cmd_netloggedon.addArgString("hostname", "Target hostname", "");
cmd_netloggedon.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("wstr", [hostname]);
    let bof_path = ax.script_dir() + "netloggedon/netloggedon." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List logged on users");
});

var cmd_netloggedon2 = ax.create_command("netloggedon2", "List logged on users via NetWkstaUserEnum", "netloggedon2 DC01");
cmd_netloggedon2.addArgString("hostname", "Target hostname", "");
cmd_netloggedon2.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("wstr,int", [hostname, 0]);
    let bof_path = ax.script_dir() + "netloggedon2/netloggedon2." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List logged on users (v2)");
});

var cmd_netsession = ax.create_command("netsession", "List sessions on remote system", "netsession DC01");
cmd_netsession.addArgString("hostname", "Target hostname", "");
cmd_netsession.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("wstr", [hostname]);
    let bof_path = ax.script_dir() + "netsession/netsession." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List sessions");
});

var cmd_netsession2 = ax.create_command("netsession2", "List sessions (alternative method)", "netsession2 DC01");
cmd_netsession2.addArgString("hostname", "Target hostname", "");
cmd_netsession2.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("wstr", [hostname]);
    let bof_path = ax.script_dir() + "netsession2/netsession2." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List sessions (v2)");
});

var cmd_get_session_info = ax.create_command("get_session_info", "Get session information", "get_session_info");
cmd_get_session_info.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "get_session_info/get_session_info." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Get session info");
});

var cmd_regsession = ax.create_command("regsession", "Get registry session information (local or remote)", "regsession DC01");
cmd_regsession.addArgString("hostname", "Remote host (empty = local)", "");
cmd_regsession.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    // The BOF reads a string and dereferences it: always send one ("" = local).
    let bof_params = ax.bof_pack("cstr", [parsed_json["hostname"] || ""]);
    let bof_path = ax.script_dir() + "regsession/regsession." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Get registry session");
});

var cmd_enumLocalSessions = ax.create_command("enumLocalSessions", "Enumerate local sessions", "enumLocalSessions");
cmd_enumLocalSessions.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "enumLocalSessions/enumLocalSessions." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Enumerate local sessions");
});

// ========================================
// Process and Module Commands
// ========================================

var cmd_tasklist = ax.create_command("tasklist", "List running processes (local, or on a remote system)", "tasklist DC01");
cmd_tasklist.addArgString("system", "Remote system ('.' or omitted = local)", ".");
cmd_tasklist.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    // The BOF passes this straight to IWbemLocator::ConnectServer; it must not be empty.
    let system = parsed_json["system"] || ".";
    let resource = "\\\\" + system + "\\root\\cimv2";

    let bof_params = ax.bof_pack("wstr", [resource]);
    let bof_path = ax.script_dir() + "tasklist/tasklist." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List processes");
});

var cmd_listmods = ax.create_command("listmods", "List loaded modules in process", "listmods 1234");
cmd_listmods.addArgString("pid", true);
cmd_listmods.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let pid = parseInt(parsed_json["pid"]);

    let bof_params = ax.bof_pack("int", [pid]);
    let bof_path = ax.script_dir() + "listmods/listmods." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List modules");
});

var cmd_findLoadedModule = ax.create_command("findLoadedModule", "Find processes with loaded module", "findLoadedModule clr.dll");
cmd_findLoadedModule.addArgString("module", true);
cmd_findLoadedModule.addArgString("process", "Process name filter", "");
cmd_findLoadedModule.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let module = parsed_json["module"];
    let process = parsed_json["process"];

    let bof_params = ax.bof_pack("cstr,cstr", [module, process]);
    let bof_path = ax.script_dir() + "findLoadedModule/findLoadedModule." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Find loaded module");
});

var cmd_windowlist = ax.create_command("windowlist", "List visible windows ('all' to include hidden ones)", "windowlist all");
cmd_windowlist.addArgString("mode", "'all' to include hidden windows", "");
cmd_windowlist.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let all = (parsed_json["mode"] || "").toLowerCase() == "all" ? 1 : 0;
    let bof_params = ax.bof_pack("int", [all]);
    let bof_path = ax.script_dir() + "windowlist/windowlist." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List windows");
});

var cmd_notepad = ax.create_command("notepad", "Search for open notepad windows and grab text", "notepad");
cmd_notepad.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "notepad/notepad." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Search notepad windows");
});

// ========================================
// Registry Commands
// ========================================

var cmd_reg_query = ax.create_command("reg_query", "Query registry value", "reg_query HKLM Software\\\\Microsoft\\\\Windows\\\\CurrentVersion ProductName");
cmd_reg_query.addArgString("hive", true);
cmd_reg_query.addArgString("path", true);
cmd_reg_query.addArgString("value", "Value name", "");
cmd_reg_query.addArgString("hostname", "Remote hostname", "");
cmd_reg_query.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hive_str = parsed_json["hive"];
    let path = parsed_json["path"];
    let value = parsed_json["value"];
    let hostname = parsed_json["hostname"];

    if (!(hive_str in regHives)) {
        throw new Error("Invalid registry hive: " + hive_str);
    }

    let hive = regHives[hive_str];

    let bof_params = ax.bof_pack("cstr,int,cstr,cstr,int", [hostname, hive, path, value, 0]);
    let bof_path = ax.script_dir() + "reg_query/reg_query." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Query registry");
});

var cmd_reg_query_recursive = ax.create_command("reg_query_recursive", "Recursively query registry", "reg_query_recursive HKLM Software\\\\Microsoft");
cmd_reg_query_recursive.addArgString("hive", true);
cmd_reg_query_recursive.addArgString("path", true);
cmd_reg_query_recursive.addArgString("hostname", "Remote hostname", "");
cmd_reg_query_recursive.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hive_str = parsed_json["hive"];
    let path = parsed_json["path"];
    let hostname = parsed_json["hostname"];

    if (!(hive_str in regHives)) {
        throw new Error("Invalid registry hive: " + hive_str);
    }

    let hive = regHives[hive_str];

    let bof_params = ax.bof_pack("cstr,int,cstr,cstr,int", [hostname, hive, path, "", 1]);
    let bof_path = ax.script_dir() + "reg_query_recursive/reg_query_recursive." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Query registry recursively");
});

// ========================================
// Service Commands
// ========================================

var cmd_sc_query = ax.create_command("sc_query", "Query service configuration", "sc_query");
cmd_sc_query.addArgString("hostname", "Remote hostname", "");
cmd_sc_query.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("cstr", [hostname]);
    let bof_path = ax.script_dir() + "sc_query/sc_query." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Query services");
});

var cmd_sc_qc = ax.create_command("sc_qc", "Query service config details", "sc_qc wuauserv");
cmd_sc_qc.addArgString("servicename", true);
cmd_sc_qc.addArgString("hostname", "Remote hostname", "");
cmd_sc_qc.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let servicename = parsed_json["servicename"];
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("cstr,cstr", [hostname, servicename]);
    let bof_path = ax.script_dir() + "sc_qc/sc_qc." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Query service config");
});

var cmd_sc_qdescription = ax.create_command("sc_qdescription", "Query service description", "sc_qdescription wuauserv");
cmd_sc_qdescription.addArgString("servicename", true);
cmd_sc_qdescription.addArgString("hostname", "Remote hostname", "");
cmd_sc_qdescription.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let servicename = parsed_json["servicename"];
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("cstr,cstr", [hostname, servicename]);
    let bof_path = ax.script_dir() + "sc_qdescription/sc_qdescription." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Query service description");
});

var cmd_sc_qfailure = ax.create_command("sc_qfailure", "Query service failure actions", "sc_qfailure wuauserv");
cmd_sc_qfailure.addArgString("servicename", true);
cmd_sc_qfailure.addArgString("hostname", "Remote hostname", "");
cmd_sc_qfailure.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let servicename = parsed_json["servicename"];
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("cstr,cstr", [hostname, servicename]);
    let bof_path = ax.script_dir() + "sc_qfailure/sc_qfailure." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Query service failure");
});

var cmd_sc_qtriggerinfo = ax.create_command("sc_qtriggerinfo", "Query service trigger info", "sc_qtriggerinfo wuauserv");
cmd_sc_qtriggerinfo.addArgString("servicename", true);
cmd_sc_qtriggerinfo.addArgString("hostname", "Remote hostname", "");
cmd_sc_qtriggerinfo.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let servicename = parsed_json["servicename"];
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("cstr,cstr", [hostname, servicename]);
    let bof_path = ax.script_dir() + "sc_qtriggerinfo/sc_qtriggerinfo." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Query service triggers");
});

var cmd_sc_enum = ax.create_command("sc_enum", "Enumerate services", "sc_enum");
cmd_sc_enum.addArgString("hostname", "Remote hostname", "");
cmd_sc_enum.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("cstr", [hostname]);
    let bof_path = ax.script_dir() + "sc_enum/sc_enum." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Enumerate services");
});

// ========================================
// Scheduled Task Commands
// ========================================

var cmd_schtasksenum = ax.create_command("schtasksenum", "Enumerate scheduled tasks", "schtasksenum");
cmd_schtasksenum.addArgString("hostname", "Remote hostname", "");
cmd_schtasksenum.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("wstr", [hostname]);
    let bof_path = ax.script_dir() + "schtasksenum/schtasksenum." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Enumerate scheduled tasks");
});

var cmd_schtasksquery = ax.create_command("schtasksquery", "Query scheduled task", "schtasksquery \\\\Microsoft\\\\Windows\\\\AppID\\\\PolicyConverter");
cmd_schtasksquery.addArgString("taskname", true);
cmd_schtasksquery.addArgString("hostname", "Remote hostname", "");
cmd_schtasksquery.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let taskname = parsed_json["taskname"];
    let hostname = parsed_json["hostname"];

    let bof_params = ax.bof_pack("wstr,wstr", [hostname, taskname]);
    let bof_path = ax.script_dir() + "schtasksquery/schtasksquery." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Query scheduled task");
});

// ========================================
// Active Directory / LDAP Commands
// ========================================

var cmd_ldapsearch = ax.create_command("ldapsearch", "Perform LDAP search", "ldapsearch (objectClass=computer)");
cmd_ldapsearch.addArgString("query", true);
cmd_ldapsearch.addArgString("attributes", "Attributes to retrieve", "*");
cmd_ldapsearch.addArgString("count", "Max result count", "0");
cmd_ldapsearch.addArgString("scope", "Search scope (1=BASE,2=LEVEL,3=SUBTREE)", "3");
cmd_ldapsearch.addArgString("hostname", "LDAP server", "");
cmd_ldapsearch.addArgString("dn", "Base DN", "");
cmd_ldapsearch.addArgString("ldaps", "Use LDAPS (0/1)", "0");
cmd_ldapsearch.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let query = parsed_json["query"];
    let attributes = parsed_json["attributes"];
    let count = parseInt(parsed_json["count"]);
    let scope = parseInt(parsed_json["scope"]);
    let hostname = parsed_json["hostname"];
    let dn = parsed_json["dn"];
    let ldaps = parseInt(parsed_json["ldaps"]);

    let bof_params = ax.bof_pack("cstr,cstr,int,int,cstr,cstr,int", [query, attributes, count, scope, hostname, dn, ldaps]);
    let bof_path = ax.script_dir() + "ldapsearch/ldapsearch." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: LDAP search");
});

var cmd_nonpagedldapsearch = ax.create_command("nonpagedldapsearch", "Perform non-paged LDAP search", "nonpagedldapsearch (objectClass=computer)");
cmd_nonpagedldapsearch.addArgString("query", true);
cmd_nonpagedldapsearch.addArgString("attributes", "Attributes to retrieve", "*");
cmd_nonpagedldapsearch.addArgString("count", "Max result count", "0");
cmd_nonpagedldapsearch.addArgString("scope", "Search scope (1=BASE,2=LEVEL,3=SUBTREE)", "3");
cmd_nonpagedldapsearch.addArgString("hostname", "LDAP server", "");
cmd_nonpagedldapsearch.addArgString("dn", "Base DN", "");
cmd_nonpagedldapsearch.addArgString("ldaps", "Use LDAPS (0/1)", "0");
cmd_nonpagedldapsearch.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let query = parsed_json["query"];
    let attributes = parsed_json["attributes"];
    let count = parseInt(parsed_json["count"]);
    let scope = parseInt(parsed_json["scope"]);
    let hostname = parsed_json["hostname"];
    let dn = parsed_json["dn"];
    let ldaps = parseInt(parsed_json["ldaps"]);

    let bof_params = ax.bof_pack("cstr,cstr,int,int,cstr,cstr,int", [query, attributes, count, scope, hostname, dn, ldaps]);
    let bof_path = ax.script_dir() + "nonpagedldapsearch/nonpagedldapsearch." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: LDAP search (non-paged)");
});

var cmd_aadjoininfo = ax.create_command("aadjoininfo", "Get Azure AD join information", "aadjoininfo");
cmd_aadjoininfo.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "aadjoininfo/aadjoininfo." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Get AAD join info");
});

var cmd_adcs_enum = ax.create_command("adcs_enum", "Enumerate ADCS info", "adcs_enum corp.local");
cmd_adcs_enum.addArgString("domain", "Domain (empty = current)", "");
cmd_adcs_enum.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_params = ax.bof_pack("wstr", [parsed_json["domain"] || ""]);
    let bof_path = ax.script_dir() + "adcs_enum/adcs_enum." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Enumerate ADCS");
});

var cmd_adcs_enum_com = ax.create_command("adcs_enum_com", "Enumerate ADCS via COM", "adcs_enum_com");
cmd_adcs_enum_com.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "adcs_enum_com/adcs_enum_com." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Enumerate ADCS (COM)");
});

var cmd_adcs_enum_com2 = ax.create_command("adcs_enum_com2", "Enumerate ADCS via COM (v2)", "adcs_enum_com2");
cmd_adcs_enum_com2.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "adcs_enum_com2/adcs_enum_com2." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Enumerate ADCS (COM v2)");
});

// ========================================
// Domain Enumeration Commands
// ========================================

var cmd_domainenum = ax.create_command("domainenum", "Enumerate domain information", "domainenum");
cmd_domainenum.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "domainenum/domainenum." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Enumerate domain");
});

var cmd_userenum = ax.create_command("userenum", "Enumerate users", "userenum all");
cmd_userenum.addArgString("filter", "Filter (all/locked/disabled/active)", "all");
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

var cmd_get_password_policy = ax.create_command("get_password_policy", "Get password policy of a server / DC", "get_password_policy DC01");
cmd_get_password_policy.addArgString("server", true, "Target server or DC");
cmd_get_password_policy.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_params = ax.bof_pack("wstr", [parsed_json["server"]]);
    let bof_path = ax.script_dir() + "get_password_policy/get_password_policy." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Get password policy");
});

// ========================================
// Security and Audit Commands
// ========================================

var cmd_driversigs = ax.create_command("driversigs", "Check driver signatures", "driversigs");
cmd_driversigs.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "driversigs/driversigs." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Check driver signatures");
});

var cmd_enum_filter_driver = ax.create_command("enum_filter_driver", "Enumerate filter drivers (local or remote)", "enum_filter_driver");
cmd_enum_filter_driver.addArgString("system", "Remote system (empty = local)", "");
cmd_enum_filter_driver.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    // The BOF reads a string and dereferences it: always send one ("" = local).
    let bof_params = ax.bof_pack("cstr", [parsed_json["system"] || ""]);
    let bof_path = ax.script_dir() + "enum_filter_driver/enum_filter_driver." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Enumerate filter drivers");
});

var cmd_adv_audit_policies = ax.create_command("adv_audit_policies", "Get advanced audit policies", "adv_audit_policies");
cmd_adv_audit_policies.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    // iswow64: an x86 Beacon on 64-bit Windows. The client does not know the
    // OS architecture, so an x86 Beacon is assumed to run on 64-bit Windows.
    let iswow64 = ax.is64(id) ? 0 : 1;
    let bof_params = ax.bof_pack("int", [iswow64]);
    let bof_path = ax.script_dir() + "adv_audit_policies/adv_audit_policies." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Get audit policies");
});

var cmd_list_firewall_rules = ax.create_command("list_firewall_rules", "List Windows Firewall rules", "list_firewall_rules");
cmd_list_firewall_rules.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "list_firewall_rules/list_firewall_rules." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: List firewall rules");
});

// ========================================
// Credential and DPAPI Commands
// ========================================

var cmd_get_dpapi_system = ax.create_command("get_dpapi_system", "Get DPAPI system keys", "get_dpapi_system");
cmd_get_dpapi_system.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "get_dpapi_system/get_dpapi_system." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Get DPAPI keys");
});

// ========================================
// Utility Commands
// ========================================

var cmd_sha256 = ax.create_command("sha256", "Calculate SHA256 hash of file", "sha256 C:\\\\Windows\\\\System32\\\\ntdll.dll");
cmd_sha256.addArgString("filepath", true);
cmd_sha256.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let filepath = parsed_json["filepath"];

    let bof_params = ax.bof_pack("cstr", [filepath]);
    let bof_path = ax.script_dir() + "sha256/sha256." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Calculate SHA256");
});

var cmd_vssenum = ax.create_command("vssenum", "Enumerate volume shadow copies on a host's share", "vssenum FS01 C$");
cmd_vssenum.addArgString("hostname", true, "Target host");
cmd_vssenum.addArgString("sharename", "Share (default C$)", "C$");
cmd_vssenum.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_params = ax.bof_pack("wstr,wstr", [parsed_json["hostname"], parsed_json["sharename"] || "C$"]);
    let bof_path = ax.script_dir() + "vssenum/vssenum." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Enumerate VSS");
});

var cmd_wmi_query = ax.create_command("wmi_query", "Execute WMI query", "wmi_query \"SELECT * FROM Win32_Process\"");
cmd_wmi_query.addArgString("query", true);
cmd_wmi_query.addArgString("hostname", "Remote hostname", ".");
cmd_wmi_query.addArgString("namespace", "WMI namespace", "root\\cimv2");
cmd_wmi_query.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let query = parsed_json["query"];
    let hostname = parsed_json["hostname"];
    let namespace = parsed_json["namespace"];

    let resource = "\\\\" + hostname + "\\" + namespace;

    let bof_params = ax.bof_pack("wstr,wstr,wstr,wstr", [hostname, namespace, query, resource]);
    let bof_path = ax.script_dir() + "wmi_query/wmi_query." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: WMI query");
});

var cmd_resources = ax.create_command("resources", "Display system resource usage", "resources");
cmd_resources.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "resources/resources." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Get system resources");
});

var cmd_useridletime = ax.create_command("useridletime", "Get user idle time", "useridletime");
cmd_useridletime.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "useridletime/useridletime." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Get user idle time");
});

var cmd_probe = ax.create_command("probe", "Probe remote system", "probe DC01 445 5");
cmd_probe.addArgString("hostname", true);
cmd_probe.addArgString("port", "Port to probe", "445");
cmd_probe.addArgString("timeout", "Timeout in seconds", "5");
cmd_probe.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let hostname = parsed_json["hostname"];
    let port = parseInt(parsed_json["port"]);
    let timeout = parseInt(parsed_json["timeout"]) || 5;
    if (!(port >= 1 && port <= 65535)) {
        ax.console_message(id, "Port out of range (1-65535)", "error");
        return;
    }

    let bof_params = ax.bof_pack("cstr,int,int", [hostname, port, timeout]);
    let bof_path = ax.script_dir() + "probe/probe." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Probe system");
});

// ========================================
// Net Use Commands
// ========================================

var cmd_netuse_add = ax.create_command("netuse_add", "Add network connection", "netuse_add \\\\\\\\DC01\\\\C$ username password");
cmd_netuse_add.addArgString("share", true);
cmd_netuse_add.addArgString("username", true);
cmd_netuse_add.addArgString("password", true);
cmd_netuse_add.addArgString("device", "Drive letter (e.g., F:)", "");
cmd_netuse_add.addArgString("persist", "Persist connection (0/1)", "0");
cmd_netuse_add.addArgString("requireencrypt", "Require encryption (0/1)", "0");
cmd_netuse_add.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let share = parsed_json["share"];
    let username = parsed_json["username"];
    let password = parsed_json["password"];
    let device = parsed_json["device"];
    let persist = parseInt(parsed_json["persist"]);
    let requireencrypt = parseInt(parsed_json["requireencrypt"]);

    let bof_params = ax.bof_pack("short,wstr,wstr,wstr,wstr,short,short", [1, share, username, password, device, persist, requireencrypt]);
    let bof_path = ax.script_dir() + "netuse/netuse." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Add net use");
});

var cmd_netuse_list = ax.create_command("netuse_list", "List network connections", "netuse_list");
cmd_netuse_list.addArgString("target", "Device or share to list", "");
cmd_netuse_list.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let target = parsed_json["target"];
    let bof_params = ax.bof_pack("short,wstr", [2, target]);
    let bof_path = ax.script_dir() + "netuse/netuse." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: List net use");
});

var cmd_netuse_delete = ax.create_command("netuse_delete", "Delete network connection", "netuse_delete \\\\\\\\DC01\\\\C$");
cmd_netuse_delete.addArgString("target", true);
cmd_netuse_delete.addArgString("persist", "Remove persistent connection (0/1)", "0");
cmd_netuse_delete.addArgString("force", "Force deletion (0/1)", "0");
cmd_netuse_delete.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let target = parsed_json["target"];
    let persist = parseInt(parsed_json["persist"]);
    let force = parseInt(parsed_json["force"]);

    let bof_params = ax.bof_pack("short,wstr,short,short", [3, target, persist, force]);
    let bof_path = ax.script_dir() + "netuse/netuse." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Delete net use");
});

// ========================================
// Added from upstream (TrustedSec, 2026)
// ========================================

// Named bof_cat: Beacon and Gopher already have a built-in "cat".
var cmd_bof_cat = ax.create_command("bof_cat", "Print a file's contents (BOF version of cat)", "bof_cat C:\\\\Windows\\\\win.ini");
cmd_bof_cat.addArgString("filepath", true);
cmd_bof_cat.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_params = ax.bof_pack("cstr", [parsed_json["filepath"]]);
    let bof_path = ax.script_dir() + "cat/cat." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Read file");
});

var cmd_md5 = ax.create_command("md5", "Calculate MD5 hash of file", "md5 C:\\\\Windows\\\\win.ini");
cmd_md5.addArgString("filepath", true);
cmd_md5.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_params = ax.bof_pack("cstr", [parsed_json["filepath"]]);
    let bof_path = ax.script_dir() + "md5/md5." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Calculate MD5");
});

var cmd_sha1 = ax.create_command("sha1", "Calculate SHA1 hash of file", "sha1 C:\\\\Windows\\\\win.ini");
cmd_sha1.addArgString("filepath", true);
cmd_sha1.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_params = ax.bof_pack("cstr", [parsed_json["filepath"]]);
    let bof_path = ax.script_dir() + "sha1/sha1." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Calculate SHA1");
});

var cmd_sha512 = ax.create_command("sha512", "Calculate SHA512 hash of file", "sha512 C:\\\\Windows\\\\win.ini");
cmd_sha512.addArgString("filepath", true);
cmd_sha512.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_params = ax.bof_pack("cstr", [parsed_json["filepath"]]);
    let bof_path = ax.script_dir() + "sha512/sha512." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Calculate SHA512");
});

var cmd_vol = ax.create_command("vol", "Show volume label and serial number", "vol C:");
cmd_vol.addArgString("drive", "Drive (empty = current drive)", "");
cmd_vol.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_params = ax.bof_pack("cstr", [parsed_json["drive"] || ""]);
    let bof_path = ax.script_dir() + "vol/vol." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: Volume information");
});

var cmd_hostname = ax.create_command("hostname", "Show the computer's host name", "hostname");
cmd_hostname.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "hostname/hostname." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Get hostname");
});

var cmd_winver = ax.create_command("winver", "Show the Windows version and build", "winver");
cmd_winver.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "winver/winver." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: Get Windows version");
});

var cmd_ldapsecuritycheck = ax.create_command("ldapsecuritycheck", "Check LDAP signing and channel binding on a DC (can log event 2889 on the DC)", "ldapsecuritycheck DC01");
cmd_ldapsecuritycheck.addArgString("dc", "DC hostname or IP (empty = discover)", "");
cmd_ldapsecuritycheck.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_params = ax.bof_pack("wstr", [parsed_json["dc"] || ""]);
    let bof_path = ax.script_dir() + "ldapsecuritycheck/ldapsecuritycheck." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path} ${bof_params}`, "Task: LDAP security check");
});

var cmd_adrbstatus = ax.create_command("adrbstatus", "Show AD Recycle Bin status", "adrbstatus");
cmd_adrbstatus.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "adrbstatus/adrbstatus." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: AD Recycle Bin status");
});

var cmd_adrbperms = ax.create_command("adrbperms", "Show permissions on the AD Recycle Bin (Deleted Objects)", "adrbperms");
cmd_adrbperms.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "adrbperms/adrbperms." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: AD Recycle Bin permissions");
});

var cmd_adrblist = ax.create_command("adrblist", "List deleted objects in the AD Recycle Bin", "adrblist");
cmd_adrblist.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let bof_path = ax.script_dir() + "adrblist/adrblist." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof ${bof_path}`, "Task: AD Recycle Bin list");
});

// ========================================
// Register Command Group
// ========================================

var group_sa = ax.create_commands_group("SA-BOF", [
    cmd_env, cmd_whoami, cmd_locale, cmd_uptime, cmd_nettime, cmd_netuptime,
    cmd_ipconfig, cmd_arp, cmd_netstat, cmd_routeprint, cmd_nslookup, cmd_listdns,
    cmd_netuser, cmd_netshares, cmd_netsharesAdmin, cmd_netview,
    cmd_netGroupList, cmd_netGroupListMembers,
    cmd_netLocalGroupList, cmd_netLocalGroupListMembers, cmd_netLocalGroupListMembers2,
    cmd_netloggedon, cmd_netloggedon2, cmd_netsession, cmd_netsession2, cmd_get_session_info, cmd_regsession, cmd_enumLocalSessions,
    cmd_tasklist, cmd_listmods, cmd_findLoadedModule, cmd_windowlist, cmd_notepad,
    cmd_reg_query, cmd_reg_query_recursive,
    cmd_sc_query, cmd_sc_qc, cmd_sc_qdescription, cmd_sc_qfailure, cmd_sc_qtriggerinfo, cmd_sc_enum,
    cmd_schtasksenum, cmd_schtasksquery,
    cmd_ldapsearch, cmd_nonpagedldapsearch, cmd_aadjoininfo, cmd_adcs_enum, cmd_adcs_enum_com, cmd_adcs_enum_com2,
    cmd_domainenum, cmd_userenum, cmd_get_password_policy,
    cmd_driversigs, cmd_enum_filter_driver, cmd_adv_audit_policies, cmd_list_firewall_rules,
    cmd_get_dpapi_system,
    cmd_sha256, cmd_vssenum, cmd_wmi_query, cmd_resources, cmd_useridletime, cmd_probe,
    cmd_netuse_add, cmd_netuse_list, cmd_netuse_delete,
    cmd_bof_cat, cmd_md5, cmd_sha1, cmd_sha512, cmd_vol, cmd_hostname, cmd_winver,
    cmd_ldapsecuritycheck, cmd_adrbstatus, cmd_adrbperms, cmd_adrblist
]);
ax.register_commands_group(group_sa, ["beacon", "gopher"], ["windows"], []);
