using System.Runtime.InteropServices;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Tests.Platform;

public sealed class Win32StructAndCodecTests
{
    [Fact]
    public void Win32Structs_RestorePointAndStateMgrStatus_MatchExactPack1AbiSizesAndOffsets()
    {
        Assert.Equal(528, Marshal.SizeOf<RESTOREPOINTINFOW>());
        Assert.Equal(528, Win32StructHelpers.SizeOfRestorePointInfo);
        Assert.Equal(0, Marshal.OffsetOf<RESTOREPOINTINFOW>(nameof(RESTOREPOINTINFOW.dwEventType)).ToInt32());
        Assert.Equal(4, Marshal.OffsetOf<RESTOREPOINTINFOW>(nameof(RESTOREPOINTINFOW.dwRestorePtType)).ToInt32());
        Assert.Equal(8, Marshal.OffsetOf<RESTOREPOINTINFOW>(nameof(RESTOREPOINTINFOW.llSequenceNumber)).ToInt32());
        Assert.Equal(16, Marshal.OffsetOf<RESTOREPOINTINFOW>(nameof(RESTOREPOINTINFOW.szDescription)).ToInt32());

        Assert.Equal(12, Marshal.SizeOf<STATEMGRSTATUS>());
        Assert.Equal(12, Win32StructHelpers.SizeOfStateMgrStatus);
        Assert.Equal(0, Marshal.OffsetOf<STATEMGRSTATUS>(nameof(STATEMGRSTATUS.nStatus)).ToInt32());
        Assert.Equal(4, Marshal.OffsetOf<STATEMGRSTATUS>(nameof(STATEMGRSTATUS.llSequenceNumber)).ToInt32());

        var rp = Win32StructHelpers.CreateRestorePointInfo(
            Win32Constants.BEGIN_SYSTEM_CHANGE,
            Win32Constants.MODIFY_SETTINGS,
            42,
            "WinShift Pre-Resale Snapshot");
        Assert.Equal("WinShift Pre-Resale Snapshot", Win32StructHelpers.ReadRestorePointDescription(rp));

        var longDesc = new string('A', 300);
        var truncated = Win32StructHelpers.CreateRestorePointInfo(100, 12, 0, longDesc);
        Assert.Equal(255, Win32StructHelpers.ReadRestorePointDescription(truncated).Length);
    }

    [Fact]
    public void Win32Structs_BluetoothDeviceInfoAndSearchParams_MatchExactWin32Abi()
    {
        Assert.Equal(16, Marshal.SizeOf<SYSTEMTIME>());
        Assert.Equal(16, Win32StructHelpers.SizeOfSystemTime);

        Assert.Equal(560, Marshal.SizeOf<BLUETOOTH_DEVICE_INFO>());
        Assert.Equal(560, Win32StructHelpers.SizeOfBluetoothDeviceInfo);
        Assert.Equal(0, Marshal.OffsetOf<BLUETOOTH_DEVICE_INFO>(nameof(BLUETOOTH_DEVICE_INFO.dwSize)).ToInt32());
        Assert.Equal(8, Marshal.OffsetOf<BLUETOOTH_DEVICE_INFO>(nameof(BLUETOOTH_DEVICE_INFO.Address)).ToInt32());
        Assert.Equal(64, Marshal.OffsetOf<BLUETOOTH_DEVICE_INFO>(nameof(BLUETOOTH_DEVICE_INFO.szName)).ToInt32());

        var search = Win32StructHelpers.CreateBluetoothSearchParams();
        Assert.Equal((uint)Win32StructHelpers.SizeOfBluetoothSearchParams, search.dwSize);
        Assert.Equal(0, search.fIssueInquiry);
        Assert.Equal(1, search.fReturnRemembered);
        Assert.Equal(1, search.fReturnAuthenticated);

        var info = Win32StructHelpers.CreateBluetoothDeviceInfo(0x001122334455UL, "Surface Headphones");
        Assert.Equal((uint)560, info.dwSize);
        Assert.Equal(0x001122334455UL, info.Address);
        Assert.Equal("Surface Headphones", Win32StructHelpers.ReadBluetoothDeviceName(info));
    }

    [Fact]
    public void PredefinedHkeyConstants_AreSignExtendedOn64Bit()
    {
        if (nint.Size == 8)
        {
            Assert.Equal(unchecked((long)0xFFFFFFFF80000000UL), Win32Constants.HKEY_CLASSES_ROOT.ToInt64());
            Assert.Equal(unchecked((long)0xFFFFFFFF80000001UL), Win32Constants.HKEY_CURRENT_USER.ToInt64());
            Assert.Equal(unchecked((long)0xFFFFFFFF80000002UL), Win32Constants.HKEY_LOCAL_MACHINE.ToInt64());
            Assert.Equal(unchecked((long)0xFFFFFFFF80000003UL), Win32Constants.HKEY_USERS.ToInt64());
        }
    }

    [Fact]
    public void RegistryValueBinaryCodec_RoundTripsAllSevenRegistryValueKinds()
    {
        var values = new[]
        {
            new RegistryValueData("Str", RegistryValueKind.String, StringValue: @"C:\ProgramData\Windhawk"),
            new RegistryValueData("Exp", RegistryValueKind.ExpandString, StringValue: @"%USERPROFILE%\Documents"),
            new RegistryValueData("DwPos", RegistryValueKind.DWord, NumericValue: 0x12345678),
            new RegistryValueData("DwHighBit", RegistryValueKind.DWord, NumericValue: uint.MaxValue),
            new RegistryValueData("Qw", RegistryValueKind.QWord, NumericValue: 0x0102030405060708L),
            new RegistryValueData("Multi", RegistryValueKind.MultiString, MultiStringValue: ["alpha", "beta", "gamma"]),
            new RegistryValueData("MultiEmpty", RegistryValueKind.MultiString, MultiStringValue: []),
            new RegistryValueData("Bin", RegistryValueKind.Binary, BinaryValue: new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }),
            new RegistryValueData("Empty", RegistryValueKind.None)
        };

        foreach (var original in values)
        {
            var (regType, rawBytes) = RegistryValueBinaryCodec.Encode(original);
            var decoded = RegistryValueBinaryCodec.Decode(original.Name, regType, rawBytes);

            Assert.Equal(original.Name, decoded.Name);
            Assert.Equal(original.Kind, decoded.Kind);

            switch (original.Kind)
            {
                case RegistryValueKind.String:
                case RegistryValueKind.ExpandString:
                    Assert.Equal(original.StringValue, decoded.StringValue);
                    break;
                case RegistryValueKind.DWord:
                    Assert.Equal(unchecked((int)original.NumericValue!.Value), decoded.NumericValue);
                    break;
                case RegistryValueKind.QWord:
                    Assert.Equal(original.NumericValue, decoded.NumericValue);
                    break;
                case RegistryValueKind.MultiString:
                    Assert.Equal(original.MultiStringValue, decoded.MultiStringValue);
                    break;
                case RegistryValueKind.Binary:
                    Assert.Equal(original.BinaryValue.ToArray(), decoded.BinaryValue.ToArray());
                    break;
                case RegistryValueKind.None:
                    break;
            }
        }
    }

    [Fact]
    public void RegistryValueBinaryCodec_RejectsInvalidValuesAndMapsHivesAndViews()
    {
        Assert.Throws<ArgumentException>(() => RegistryValueBinaryCodec.ValidateAndClone(
            new RegistryValueData("NullMultiElem", RegistryValueKind.MultiString, MultiStringValue: ["ok", null!])));

        Assert.Throws<ArgumentException>(() => RegistryValueBinaryCodec.ValidateAndClone(
            new RegistryValueData("EmbeddedNull", RegistryValueKind.MultiString, MultiStringValue: ["a\0b"])));

        Assert.Throws<ArgumentException>(() => RegistryValueBinaryCodec.ValidateAndClone(
            new RegistryValueData("MissingMulti", RegistryValueKind.MultiString, MultiStringValue: null)));

        Assert.Throws<ArgumentException>(() => RegistryValueBinaryCodec.ValidateAndClone(
            new RegistryValueData("MissingStr", RegistryValueKind.String, StringValue: null)));

        Assert.Throws<ArgumentException>(() => RegistryValueBinaryCodec.ValidateAndClone(
            new RegistryValueData("MissingExp", RegistryValueKind.ExpandString, StringValue: null)));

        Assert.Throws<ArgumentException>(() => RegistryValueBinaryCodec.ValidateAndClone(
            new RegistryValueData("BadDWord", RegistryValueKind.DWord, NumericValue: (long)uint.MaxValue + 1L)));

        Assert.Throws<ArgumentException>(() => RegistryValueBinaryCodec.ValidateAndClone(
            new RegistryValueData("MissingQWord", RegistryValueKind.QWord, NumericValue: null)));

        Assert.Equal(Win32Constants.HKEY_LOCAL_MACHINE, RegistryValueBinaryCodec.MapHiveToPredefinedHandle(RegistryHive.Hklm));
        Assert.Equal(Win32Constants.HKEY_CURRENT_USER, RegistryValueBinaryCodec.MapHiveToPredefinedHandle(RegistryHive.Hkcu));
        Assert.Equal(Win32Constants.HKEY_USERS, RegistryValueBinaryCodec.MapHiveToPredefinedHandle(RegistryHive.Hku));
        Assert.Equal(Win32Constants.HKEY_CLASSES_ROOT, RegistryValueBinaryCodec.MapHiveToPredefinedHandle(RegistryHive.Hkcr));

        Assert.Equal(0u, RegistryValueBinaryCodec.MapViewToWow64Flags(RegistryViewMode.Default));
        Assert.Equal(Win32Constants.KEY_WOW64_64KEY, RegistryValueBinaryCodec.MapViewToWow64Flags(RegistryViewMode.Registry64));
        Assert.Equal(Win32Constants.KEY_WOW64_32KEY, RegistryValueBinaryCodec.MapViewToWow64Flags(RegistryViewMode.Registry32));
    }

    [Fact]
    public void WindowsInputValidators_ValidatesSubKeysGuidsWingetAppxTasksAndEventLogs()
    {
        Assert.Equal(@"SOFTWARE\Microsoft\Windows", WindowsInputValidators.NormalizeRelativeSubKey("/SOFTWARE//Microsoft\\Windows/"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.NormalizeRelativeSubKey("SOFTWARE\0Evil"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.NormalizeRelativeSubKey("SOFTWARE\nEvil"));

        Assert.Equal("381b4222-f694-41f0-9685-ff5bb260df2e",
            WindowsInputValidators.ValidateGuid("{381B4222-F694-41F0-9685-FF5BB260DF2E}", "guid"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateGuid("not-a-guid", "guid"));

        Assert.Equal("RamenSoftware.Windhawk", WindowsInputValidators.ValidateWingetId("RamenSoftware.Windhawk"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateWingetId("bad;whoami"));

        Assert.Equal("1.5.2-beta", WindowsInputValidators.ValidateWingetVersion("1.5.2-beta"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateWingetVersion("1.0 & calc"));

        Assert.Equal("*SignalRgb*", WindowsInputValidators.ValidateAppxPattern("*SignalRgb*"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateAppxPattern("*; Remove-Item C:\\"));

        Assert.Equal(@"\WinShift\Phase2Handover", WindowsInputValidators.ValidateScheduledTaskPath(@"\WinShift\Phase2Handover"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateScheduledTaskPath(@"WinShift\NoLeadingSlash"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateScheduledTaskPath(@"\WinShift\..\Evil"));

        Assert.Equal("Microsoft-Windows-Sysmon/Operational",
            WindowsInputValidators.ValidateEventLogChannel("Microsoft-Windows-Sysmon/Operational"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateEventLogChannel("-bad"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateEventLogChannel("/bad"));
    }

    [Theory]
    [InlineData("SOFTWARE")]
    [InlineData("SYSTEM")]
    [InlineData("SAM")]
    [InlineData("SECURITY")]
    [InlineData("HARDWARE")]
    [InlineData("BCD00000000")]
    [InlineData("COMPONENTS")]
    [InlineData("DRIVERS")]
    [InlineData(".DEFAULT")]
    [InlineData("..")]
    [InlineData(@"a\b")]
    [InlineData(" bad ")]
    public void WindowsInputValidators_ValidateMountKeyName_RejectsReservedAndMalformedNames(string badMountKey)
    {
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateMountKeyName(badMountKey));
    }

    [Theory]
    [InlineData("wmic")]
    [InlineData("wmic.exe")]
    [InlineData(@"C:\Windows\System32\wbem\WMIC.exe")]
    public void WindowsInputValidators_ValidateProcessRequest_RejectsWmicExplicitly(string forbiddenExecutable)
    {
        var ex = Assert.Throws<WinShiftException>(() =>
            WindowsInputValidators.ValidateProcessRequest(new ProcessRequest(forbiddenExecutable, ["os", "get", "name"])));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, ex.ExitCode);
        Assert.Equal("WMIC_FORBIDDEN", ex.ErrorCode);
    }

    [Fact]
    public void WindowsInputValidators_ParseSafeUninstallCommand_AcceptsSafeAndRejectsInjection()
    {
        var (exe, args) = WindowsInputValidators.ParseSafeUninstallCommand(
            "\"C:\\Program Files\\Vendor App\\uninstall.exe\" /S --quiet");
        Assert.Equal(@"C:\Program Files\Vendor App\uninstall.exe", exe);
        Assert.Equal(["/S", "--quiet"], args);

        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ParseSafeUninstallCommand("uninstall.exe & calc.exe"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ParseSafeUninstallCommand("uninstall.exe | findstr x"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ParseSafeUninstallCommand("uninstall.exe; whoami"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ParseSafeUninstallCommand("cmd.exe /c del C:\\foo"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ParseSafeUninstallCommand("wmic.exe product call uninstall"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ParseSafeUninstallCommand("uninstall.exe $(evil)"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ParseSafeUninstallCommand("%COMSPEC% /c dir"));
    }

    [Fact]
    public void WindowsInputValidators_ValidateDefaultAssociationsXml_ProhibitsDtdAndRequiresRoot()
    {
        const string validXml =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><DefaultAssociations><Association Identifier=\".txt\" ProgId=\"txtfile\" /></DefaultAssociations>";
        WindowsInputValidators.ValidateDefaultAssociationsXml(validXml);

        const string xxeXml =
            "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><DefaultAssociations>&xxe;</DefaultAssociations>";
        Assert.Throws<InvalidDataException>(() => WindowsInputValidators.ValidateDefaultAssociationsXml(xxeXml));

        const string wrongRootXml = "<?xml version=\"1.0\"?><OtherRoot />";
        Assert.Throws<InvalidDataException>(() => WindowsInputValidators.ValidateDefaultAssociationsXml(wrongRootXml));
    }

    [Fact]
    public void RegistryValueBinaryCodec_CreateRegistryExceptionAndShortDecodeEdgeCasesWork()
    {
        Assert.IsType<UnauthorizedAccessException>(RegistryValueBinaryCodec.CreateRegistryException(Win32Constants.ERROR_ACCESS_DENIED, "op"));
        Assert.IsType<IOException>(RegistryValueBinaryCodec.CreateRegistryException(Win32Constants.ERROR_ALREADY_EXISTS, "op"));
        Assert.IsType<KeyNotFoundException>(RegistryValueBinaryCodec.CreateRegistryException(Win32Constants.ERROR_FILE_NOT_FOUND, "op"));
        Assert.IsType<KeyNotFoundException>(RegistryValueBinaryCodec.CreateRegistryException(Win32Constants.ERROR_PATH_NOT_FOUND, "op"));
        Assert.IsType<System.ComponentModel.Win32Exception>(RegistryValueBinaryCodec.CreateRegistryException(87, "op"));

        // Short/empty raw bytes decode safely without throwing
        Assert.Equal(string.Empty, RegistryValueBinaryCodec.Decode("S", Win32Constants.REG_SZ, []).StringValue);
        Assert.Equal(0L, RegistryValueBinaryCodec.Decode("D", Win32Constants.REG_DWORD, new byte[] { 1 }).NumericValue);
        Assert.Equal(0L, RegistryValueBinaryCodec.Decode("Q", Win32Constants.REG_QWORD, new byte[] { 1, 2 }).NumericValue);
        Assert.Empty(RegistryValueBinaryCodec.Decode("M", Win32Constants.REG_MULTI_SZ, []).MultiStringValue!);
        Assert.Empty(RegistryValueBinaryCodec.Decode("M2", Win32Constants.REG_MULTI_SZ, new byte[] { 0, 0, 0, 0 }).MultiStringValue!);

        Assert.Throws<ArgumentException>(() => RegistryValueBinaryCodec.ValidateAndClone(new RegistryValueData("Bad\0Name", RegistryValueKind.None)));
        Assert.Throws<ArgumentException>(() => RegistryValueBinaryCodec.ValidateAndClone(new RegistryValueData("S", RegistryValueKind.String, StringValue: "a\0b")));
        Assert.Throws<ArgumentOutOfRangeException>(() => RegistryValueBinaryCodec.ValidateAndClone(new RegistryValueData("X", (RegistryValueKind)99)));
        Assert.Throws<ArgumentOutOfRangeException>(() => RegistryValueBinaryCodec.MapHiveToPredefinedHandle((RegistryHive)99));
        Assert.Throws<ArgumentOutOfRangeException>(() => RegistryValueBinaryCodec.MapViewToWow64Flags((RegistryViewMode)99));
    }

    [Fact]
    public void WindowsInputValidators_SidFormatSplitRegistryAndUsernameEdgeCasesWork()
    {
        Assert.True(WindowsInputValidators.IsSafeSidFormat("S-1-5-21-1000-2000-3000-1001"));
        Assert.False(WindowsInputValidators.IsSafeSidFormat(null));
        Assert.False(WindowsInputValidators.IsSafeSidFormat("S-1-"));
        Assert.False(WindowsInputValidators.IsSafeSidFormat("S-1-5-21-"));
        Assert.False(WindowsInputValidators.IsSafeSidFormat("S-1-5-21' OR '1'='1"));
        Assert.False(WindowsInputValidators.IsSafeSidFormat("NOT-A-SID"));

        var (parent1, leaf1) = WindowsInputValidators.SplitRegistryParentAndLeaf(@"SOFTWARE\Microsoft\Windows");
        Assert.Equal(@"SOFTWARE\Microsoft", parent1);
        Assert.Equal("Windows", leaf1);

        var (parent2, leaf2) = WindowsInputValidators.SplitRegistryParentAndLeaf("SOFTWARE");
        Assert.Null(parent2);
        Assert.Equal("SOFTWARE", leaf2);

        Assert.Equal("Owner", WindowsInputValidators.ValidateUsername("Owner"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateUsername("thisusernameiswaytoolongforwindows"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateUsername("bad."));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateUsername(".."));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateUsername("bad\tuser"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateUsername("bad:user"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateUsername("Default"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateScheduledTaskPath(@" \WinShift\Task"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateScheduledTaskPath(@"\WinShift\"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateScheduledTaskPath(@"\WinShift/Bad"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateEventLogChannel(" Bad "));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ValidateEventLogChannel("Bad\0Chan"));
        Assert.Throws<ArgumentException>(() => WindowsInputValidators.ParseSafeUninstallCommand("\"unterminated"));
    }
}
