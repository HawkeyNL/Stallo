# Run once by `stallo ui <vm> --install`, as SYSTEM through the guest agent:
# a fixed script in the Stallo build, never anything an agent sends.
#
# virtio-win's serial driver lets only SYSTEM and Administrators open a
# port, and an Administrator's desktop runs with a limited token. This
# makes the helper's folder and lets interactive users (the person at the
# desktop, nobody over the network or a service) read and write the UI
# port. Windows applies it when the port starts again: at the next boot.
#
# Windows PowerShell 5.1. Keep this file ASCII.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# One plain line for Stallo to show.
trap { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
# Stallo writes the helper to fixed paths: 64-bit Windows on C:.
if ($env:ProgramFiles -ne 'C:\Program Files') {
    throw "Stallo expects 64-bit Windows on C: (Program Files is $env:ProgramFiles)"
}
# Add-Type compiles in TEMP: SYSTEM's own, not the shared Windows\Temp.
$env:TEMP = $env:TMP = "$env:SystemRoot\System32\config\systemprofile\AppData\Local\Temp"
New-Item -ItemType Directory -Force -Path $env:TEMP, "$env:ProgramFiles\Stallo" | Out-Null
# The guest agent cannot stop a command, so the script keeps its own limit
# (Stallo waits 60 s): the work runs in a job; after 45 s the script stops
# waiting, asks the job to stop and fails.
$job = Start-Job -ArgumentList $env:TEMP -ScriptBlock {
param($temp)
$ErrorActionPreference = 'Stop'
$env:TEMP = $env:TMP = $temp
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class StalloGrant {
    [StructLayout(LayoutKind.Sequential)]
    struct DevInfo {
        public uint Size;
        public Guid ClassGuid;
        public uint DevInst;
        public IntPtr Reserved;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint QueryDosDevice(string name, StringBuilder target, uint max);
    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr SetupDiGetClassDevs(IntPtr guid, string enumerator, IntPtr parent, uint flags);
    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiEnumDeviceInfo(IntPtr set, uint index, ref DevInfo info);
    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool SetupDiGetDeviceRegistryProperty(IntPtr set, ref DevInfo info, uint property,
        out uint type, byte[] buffer, uint size, out uint needed);
    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool SetupDiSetDeviceRegistryProperty(IntPtr set, ref DevInfo info, uint property,
        byte[] buffer, uint size);
    [DllImport("setupapi.dll")]
    static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);

    // Sets the security of the device behind the port named `port`.
    public static void Grant(string port, string sddl) {
        StringBuilder target = new StringBuilder(1024);
        if (QueryDosDevice(port, target, 1024) == 0) {
            throw new Exception("no port " + port + " (error " + Marshal.GetLastWin32Error()
                + "); is the VM's UI channel on and virtio-win's serial driver installed?");
        }
        // DIGCF_PRESENT | DIGCF_ALLCLASSES
        IntPtr set = SetupDiGetClassDevs(IntPtr.Zero, null, IntPtr.Zero, 2 | 4);
        if (set == new IntPtr(-1)) {
            throw new Exception("cannot list devices (error " + Marshal.GetLastWin32Error() + ")");
        }
        try {
            DevInfo info = new DevInfo();
            info.Size = (uint)Marshal.SizeOf(typeof(DevInfo));
            byte[] name = new byte[1024];
            for (uint i = 0; SetupDiEnumDeviceInfo(set, i, ref info); i++) {
                uint type, needed;
                // SPDRP_PHYSICAL_DEVICE_OBJECT_NAME
                if (!SetupDiGetDeviceRegistryProperty(set, ref info, 0xE, out type, name,
                        (uint)name.Length, out needed)) {
                    continue;
                }
                string pdo = Encoding.Unicode.GetString(name, 0, (int)needed).TrimEnd('\0');
                if (!string.Equals(pdo, target.ToString(), StringComparison.OrdinalIgnoreCase)) {
                    continue;
                }
                byte[] sd = Encoding.Unicode.GetBytes(sddl + "\0");
                // SPDRP_SECURITY_SDS
                if (!SetupDiSetDeviceRegistryProperty(set, ref info, 0x18, sd, (uint)sd.Length)) {
                    throw new Exception("cannot set the port's security (error "
                        + Marshal.GetLastWin32Error() + ")");
                }
                return;
            }
        } finally {
            SetupDiDestroyDeviceInfoList(set);
        }
        throw new Exception("no device for " + target.ToString());
    }
}
'@
# SYSTEM and Administrators as the driver has it; interactive users may
# read and write. The driver still allows one open handle at a time.
[StalloGrant]::Grant('org.stallo.ui.0', 'D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)')
}
if (-not (Wait-Job $job -Timeout 45)) {
    Stop-Job $job
    throw 'the port permission step did not finish within 45 s'
}
Receive-Job $job
'ok'
