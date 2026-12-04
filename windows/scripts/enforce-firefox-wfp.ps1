param(
  [Parameter(Mandatory=$true)][string]$FirefoxPath,
  [string[]]$Allow = @(),
  [switch]$CleanupOnly
)

$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$p = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Administrator PowerShell required.'
}
if (-not (Test-Path $FirefoxPath)) { throw "Firefox not found: $FirefoxPath" }
$FirefoxPath = (Resolve-Path $FirefoxPath).Path

$src = @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.IO;

public static class PrivacyFoxWfp {
    const uint RPC_C_AUTHN_WINNT = 10;
    const uint FWPM_SESSION_FLAG_DYNAMIC = 0x00000001;
    const uint FWP_ACTION_BLOCK = 0x00000001 | 0x00001000;
    const uint FWP_ACTION_PERMIT = 0x00000002 | 0x00001000;
    const uint FWP_UINT64 = 8;
    const uint FWP_UINT32 = 6;
    const uint FWP_UINT16 = 4;
    const uint FWP_EMPTY = 0;
    const uint FWP_MATCH_EQUAL = 0;

    static Guid ProviderKey = new Guid("d6f5d8b1-7d6a-4c8e-8d33-8d9d2c5b1001");
    static Guid SublayerKey = new Guid("d6f5d8b1-7d6a-4c8e-8d33-8d9d2c5b1002");
    static Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    static Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    static Guid FWPM_CONDITION_ALE_APP_ID = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    static Guid FWPM_CONDITION_IP_REMOTE_ADDRESS = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    static Guid FWPM_CONDITION_IP_REMOTE_PORT = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");

    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct FWPM_DISPLAY_DATA0 { public string name; public string description; }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct FWPM_SESSION0 { public Guid sessionKey; public FWPM_DISPLAY_DATA0 displayData; public uint flags; public uint txnWaitTimeoutInMSec; public uint processId; public IntPtr sid; public string username; public int kernelMode; }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct FWPM_PROVIDER0 { public Guid providerKey; public FWPM_DISPLAY_DATA0 displayData; public uint flags; public IntPtr providerData; public string serviceName; }
    [StructLayout(LayoutKind.Sequential)] struct FWP_BYTE_BLOB { public uint size; public IntPtr data; }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct FWPM_SUBLAYER0 { public Guid subLayerKey; public FWPM_DISPLAY_DATA0 displayData; public uint flags; public IntPtr providerKey; public FWP_BYTE_BLOB providerData; public ushort weight; }
    [StructLayout(LayoutKind.Explicit)] struct FWP_VALUE0_UNION { [FieldOffset(0)] public byte uint8; [FieldOffset(0)] public ushort uint16; [FieldOffset(0)] public uint uint32; [FieldOffset(0)] public ulong uint64; [FieldOffset(0)] public IntPtr ptr; }
    [StructLayout(LayoutKind.Sequential)] struct FWP_VALUE0 { public uint type; public uint reserved; public FWP_VALUE0_UNION value; }
    [StructLayout(LayoutKind.Explicit)] struct FWP_COND_VALUE_UNION { [FieldOffset(0)] public byte uint8; [FieldOffset(0)] public ushort uint16; [FieldOffset(0)] public uint uint32; [FieldOffset(0)] public ulong uint64; [FieldOffset(0)] public IntPtr ptr; }
    [StructLayout(LayoutKind.Sequential)] struct FWP_CONDITION_VALUE0 { public uint type; public uint reserved; public FWP_COND_VALUE_UNION value; }
    [StructLayout(LayoutKind.Sequential)] struct FWPM_FILTER_CONDITION0 { public Guid fieldKey; public uint matchType; public FWP_CONDITION_VALUE0 conditionValue; }
    [StructLayout(LayoutKind.Sequential)] struct FWPM_ACTION0 { public uint type; public Guid filterType; }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct FWPM_FILTER0 {
        public Guid filterKey; public FWPM_DISPLAY_DATA0 displayData; public uint flags; public IntPtr providerKey; public FWP_BYTE_BLOB providerData; public Guid layerKey; public Guid subLayerKey;
        public FWP_VALUE0 weight; public uint numFilterConditions; public IntPtr filterCondition; public FWPM_ACTION0 action; public Guid rawContext; public IntPtr providerContextKey; public Guid reserved; public ulong filterId; public FWP_VALUE0 effectiveWeight;
    }

    [DllImport("fwpuclnt.dll", CharSet=CharSet.Unicode)] static extern uint FwpmEngineOpen0(string serverName, uint authnService, IntPtr authIdentity, ref FWPM_SESSION0 session, out IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll", CharSet=CharSet.Unicode)] static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref FWPM_PROVIDER0 provider, IntPtr sd);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);
    [DllImport("fwpuclnt.dll", CharSet=CharSet.Unicode)] static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);
    [DllImport("fwpuclnt.dll")] static extern void FwpmFreeMemory0(ref IntPtr p);
    [DllImport("fwpuclnt.dll", CharSet=CharSet.Unicode)] static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);

    static IntPtr engine = IntPtr.Zero;
    static IntPtr appIdBlobPtr = IntPtr.Zero;

    public static string Install(string appPath, string[] allow) {
        var session = new FWPM_SESSION0();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.displayData = new FWPM_DISPLAY_DATA0 { name = "privacyfox", description = "privacyfox dynamic WFP session" };
        uint r = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out engine);
        if (r != 0) return "FwpmEngineOpen0 failed: 0x" + r.ToString("x8");

        var provider = new FWPM_PROVIDER0();
        provider.providerKey = ProviderKey;
        provider.displayData = new FWPM_DISPLAY_DATA0 { name = "privacyfox-provider", description = "privacyfox" };
        r = FwpmProviderAdd0(engine, ref provider, IntPtr.Zero);
        if (r != 0 && r != 0x80320009) return "FwpmProviderAdd0 failed: 0x" + r.ToString("x8");

        var sub = new FWPM_SUBLAYER0();
        sub.subLayerKey = SublayerKey;
        sub.displayData = new FWPM_DISPLAY_DATA0 { name = "privacyfox-sublayer", description = "privacyfox" };
        sub.weight = 0x4000;
        r = FwpmSubLayerAdd0(engine, ref sub, IntPtr.Zero);
        if (r != 0 && r != 0x80320009) return "FwpmSubLayerAdd0 failed: 0x" + r.ToString("x8");

        r = FwpmGetAppIdFromFileName0(appPath, out appIdBlobPtr);
        if (r != 0) return "FwpmGetAppIdFromFileName0 failed: 0x" + r.ToString("x8");

        // allow specific v4 ip:port
        foreach (var item in allow) {
            var s = (item ?? "").Trim(); if (s.Length == 0) continue;
            int idx = s.LastIndexOf(':'); if (idx <= 0) continue;
            string ip = s.Substring(0, idx); ushort port = ushort.Parse(s.Substring(idx+1));
            string err = AddFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, ip, port, "allow "+ip+":"+port);
            if (err != null) return err;
        }
        // default block v4/v6 for this app (DNS included because only allowed endpoints permitted)
        var e1 = AddFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK, null, 0, "block v4 app");
        if (e1 != null) return e1;
        var e2 = AddFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_BLOCK, null, 0, "block v6 app");
        if (e2 != null) return e2;
        return "OK";
    }

    static string AddFilter(Guid layer, uint actionType, string ip, ushort port, string name) {
        var conds = new List<FWPM_FILTER_CONDITION0>();
        // app id
        var c0 = new FWPM_FILTER_CONDITION0();
        c0.fieldKey = FWPM_CONDITION_ALE_APP_ID;
        c0.matchType = FWP_MATCH_EQUAL;
        c0.conditionValue.type = 9; // FWP_BYTE_BLOB_TYPE
        c0.conditionValue.value.ptr = appIdBlobPtr;
        conds.Add(c0);

        if (!string.IsNullOrEmpty(ip)) {
            uint ipNum = IpToUintBE(ip);
            var c1 = new FWPM_FILTER_CONDITION0();
            c1.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            c1.matchType = FWP_MATCH_EQUAL;
            c1.conditionValue.type = FWP_UINT32;
            c1.conditionValue.value.uint32 = ipNum;
            conds.Add(c1);
            var c2 = new FWPM_FILTER_CONDITION0();
            c2.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
            c2.matchType = FWP_MATCH_EQUAL;
            c2.conditionValue.type = FWP_UINT16;
            c2.conditionValue.value.uint16 = port;
            conds.Add(c2);
        }

        int sz = Marshal.SizeOf(typeof(FWPM_FILTER_CONDITION0));
        IntPtr arr = Marshal.AllocHGlobal(sz * conds.Count);
        try {
            for (int i=0;i<conds.Count;i++) Marshal.StructureToPtr(conds[i], arr + i*sz, false);
            var f = new FWPM_FILTER0();
            f.displayData = new FWPM_DISPLAY_DATA0 { name = name, description = "privacyfox" };
            f.layerKey = layer;
            f.subLayerKey = SublayerKey;
            f.weight.type = FWP_EMPTY; // engine assigns
            f.numFilterConditions = (uint)conds.Count;
            f.filterCondition = arr;
            f.action.type = actionType;
            ulong id;
            uint r = FwpmFilterAdd0(engine, ref f, IntPtr.Zero, out id);
            if (r != 0) return "FwpmFilterAdd0("+name+") failed: 0x"+r.ToString("x8");
            return null;
        } finally { Marshal.FreeHGlobal(arr); }
    }

    static uint IpToUintBE(string ip) {
        var p = ip.Split('.'); return ((uint)byte.Parse(p[0])<<24)|((uint)byte.Parse(p[1])<<16)|((uint)byte.Parse(p[2])<<8)|(uint)byte.Parse(p[3]);
    }

    public static void Cleanup() {
        if (engine != IntPtr.Zero) { FwpmEngineClose0(engine); engine = IntPtr.Zero; }
    }
}
"@

Add-Type -TypeDefinition $src -Language CSharp -ErrorAction Stop

if ($CleanupOnly) {
  [PrivacyFoxWfp]::Cleanup()
  Write-Host "Cleanup requested. Dynamic WFP session is removed when enforcer exits."
  exit 0
}

Write-Host "Applying WFP app-scoped policy for: $FirefoxPath"
Write-Host "Allowed endpoints: $($Allow -join ', ')"
$res = [PrivacyFoxWfp]::Install($FirefoxPath, $Allow)
if ($res -ne 'OK') { throw $res }

Write-Host "ENFORCING: Firefox traffic is default-blocked (IPv4/IPv6). Only allowlisted IPv4 endpoints permitted. DNS (port 53) blocked by default."
Write-Host "Press Ctrl+C to stop and remove dynamic filters."
try {
  while ($true) { Start-Sleep -Seconds 1 }
} finally {
  [PrivacyFoxWfp]::Cleanup()
  Write-Host "CLEANED: dynamic WFP filters removed."
}
