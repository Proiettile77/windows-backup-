using System.Buffers.Binary;
using System.Text;
using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Platform.Windows.Native;

/// <summary>
/// Converts <see cref="RegistryValueData"/> to and from Win32 raw registry byte representations
/// while enforcing strict REG_* validation invariants across all seven value kinds.
/// </summary>
internal static class RegistryValueBinaryCodec
{
    public static RegistryValueData ValidateAndClone(RegistryValueData value)
    {
        ArgumentNullException.ThrowIfNull(value);
        ArgumentNullException.ThrowIfNull(value.Name);

        for (var i = 0; i < value.Name.Length; i++)
        {
            if (value.Name[i] == '\0')
            {
                throw new ArgumentException("Registry value name cannot contain embedded null characters.", nameof(value));
            }
        }

        return value.Kind switch
        {
            RegistryValueKind.String => new RegistryValueData(
                value.Name,
                RegistryValueKind.String,
                StringValue: ValidateNoEmbeddedNull(
                    value.StringValue ?? throw new ArgumentException("String registry value requires StringValue.", nameof(value)),
                    nameof(value))),
            RegistryValueKind.ExpandString => new RegistryValueData(
                value.Name,
                RegistryValueKind.ExpandString,
                StringValue: ValidateNoEmbeddedNull(
                    value.StringValue ?? throw new ArgumentException("ExpandString registry value requires StringValue.", nameof(value)),
                    nameof(value))),
            RegistryValueKind.DWord => value.NumericValue.HasValue
                && value.NumericValue.Value >= int.MinValue
                && value.NumericValue.Value <= uint.MaxValue
                ? new RegistryValueData(value.Name, RegistryValueKind.DWord, NumericValue: unchecked((int)value.NumericValue.Value))
                : throw new ArgumentException("DWord registry value requires NumericValue within 32-bit range.", nameof(value)),
            RegistryValueKind.QWord => value.NumericValue.HasValue
                ? new RegistryValueData(value.Name, RegistryValueKind.QWord, NumericValue: value.NumericValue.Value)
                : throw new ArgumentException("QWord registry value requires NumericValue.", nameof(value)),
            RegistryValueKind.MultiString => ValidateAndCloneMultiString(value),
            RegistryValueKind.Binary => new RegistryValueData(
                value.Name,
                RegistryValueKind.Binary,
                BinaryValue: value.BinaryValue.ToArray()),
            RegistryValueKind.None => new RegistryValueData(value.Name, RegistryValueKind.None),
            _ => throw new ArgumentOutOfRangeException(nameof(value), value.Kind, "Unsupported registry value kind.")
        };
    }

    public static (uint RegType, byte[] RawBytes) Encode(RegistryValueData value)
    {
        var validated = ValidateAndClone(value);

        switch (validated.Kind)
        {
            case RegistryValueKind.String:
                return (Win32Constants.REG_SZ, EncodeNullTerminatedUtf16(validated.StringValue!));

            case RegistryValueKind.ExpandString:
                return (Win32Constants.REG_EXPAND_SZ, EncodeNullTerminatedUtf16(validated.StringValue!));

            case RegistryValueKind.DWord:
            {
                var buffer = new byte[4];
                BinaryPrimitives.WriteInt32LittleEndian(buffer, unchecked((int)validated.NumericValue!.Value));
                return (Win32Constants.REG_DWORD, buffer);
            }

            case RegistryValueKind.QWord:
            {
                var buffer = new byte[8];
                BinaryPrimitives.WriteInt64LittleEndian(buffer, validated.NumericValue!.Value);
                return (Win32Constants.REG_QWORD, buffer);
            }

            case RegistryValueKind.MultiString:
                return (Win32Constants.REG_MULTI_SZ, EncodeMultiString(validated.MultiStringValue!));

            case RegistryValueKind.Binary:
                return (Win32Constants.REG_BINARY, validated.BinaryValue.ToArray());

            case RegistryValueKind.None:
                return (Win32Constants.REG_NONE, []);

            default:
                throw new ArgumentOutOfRangeException(nameof(value), validated.Kind, "Unsupported registry value kind.");
        }
    }

    public static RegistryValueData Decode(string valueName, uint regType, ReadOnlySpan<byte> rawBytes)
    {
        ArgumentNullException.ThrowIfNull(valueName);

        switch (regType)
        {
            case Win32Constants.REG_SZ:
                return new RegistryValueData(valueName, RegistryValueKind.String, StringValue: DecodeUtf16String(rawBytes));

            case Win32Constants.REG_EXPAND_SZ:
                return new RegistryValueData(valueName, RegistryValueKind.ExpandString, StringValue: DecodeUtf16String(rawBytes));

            case Win32Constants.REG_DWORD:
            {
                var numeric = rawBytes.Length >= 4
                    ? BinaryPrimitives.ReadInt32LittleEndian(rawBytes)
                    : 0;
                return new RegistryValueData(valueName, RegistryValueKind.DWord, NumericValue: numeric);
            }

            case Win32Constants.REG_QWORD:
            {
                var numeric = rawBytes.Length >= 8
                    ? BinaryPrimitives.ReadInt64LittleEndian(rawBytes)
                    : 0L;
                return new RegistryValueData(valueName, RegistryValueKind.QWord, NumericValue: numeric);
            }

            case Win32Constants.REG_MULTI_SZ:
                return new RegistryValueData(valueName, RegistryValueKind.MultiString, MultiStringValue: DecodeMultiString(rawBytes));

            case Win32Constants.REG_NONE:
                return new RegistryValueData(valueName, RegistryValueKind.None);

            case Win32Constants.REG_BINARY:
            default:
                return new RegistryValueData(valueName, RegistryValueKind.Binary, BinaryValue: rawBytes.ToArray());
        }
    }

    public static nint MapHiveToPredefinedHandle(RegistryHive hive)
    {
        return hive switch
        {
            RegistryHive.Hklm => Win32Constants.HKEY_LOCAL_MACHINE,
            RegistryHive.Hkcu => Win32Constants.HKEY_CURRENT_USER,
            RegistryHive.Hku => Win32Constants.HKEY_USERS,
            RegistryHive.Hkcr => Win32Constants.HKEY_CLASSES_ROOT,
            _ => throw new ArgumentOutOfRangeException(nameof(hive), hive, "Unsupported registry hive.")
        };
    }

    public static uint MapViewToWow64Flags(RegistryViewMode view)
    {
        return view switch
        {
            RegistryViewMode.Default => 0u,
            RegistryViewMode.Registry64 => Win32Constants.KEY_WOW64_64KEY,
            RegistryViewMode.Registry32 => Win32Constants.KEY_WOW64_32KEY,
            _ => throw new ArgumentOutOfRangeException(nameof(view), view, "Unsupported registry view mode.")
        };
    }

    public static Exception CreateRegistryException(int win32Error, string operation)
    {
        return win32Error switch
        {
            Win32Constants.ERROR_ACCESS_DENIED => new UnauthorizedAccessException($"{operation} failed with ERROR_ACCESS_DENIED (5)."),
            Win32Constants.ERROR_ALREADY_EXISTS => new IOException($"{operation} failed with ERROR_ALREADY_EXISTS (183)."),
            Win32Constants.ERROR_FILE_NOT_FOUND or Win32Constants.ERROR_PATH_NOT_FOUND =>
                new KeyNotFoundException($"{operation} target key was not found (Win32 error {win32Error})."),
            _ => new System.ComponentModel.Win32Exception(win32Error, $"{operation} failed with Win32 error {win32Error}.")
        };
    }

    private static RegistryValueData ValidateAndCloneMultiString(RegistryValueData value)
    {
        if (value.MultiStringValue is null)
        {
            throw new ArgumentException("MultiString registry value requires MultiStringValue.", nameof(value));
        }

        var copy = new string[value.MultiStringValue.Count];
        for (var i = 0; i < value.MultiStringValue.Count; i++)
        {
            var element = value.MultiStringValue[i];
            if (element is null)
            {
                throw new ArgumentException(
                    "MultiString registry value cannot contain null elements (REG_MULTI_SZ).",
                    nameof(value));
            }

            if (element.Contains('\0', StringComparison.Ordinal))
            {
                throw new ArgumentException(
                    "MultiString registry value elements cannot contain embedded null characters (REG_MULTI_SZ).",
                    nameof(value));
            }

            copy[i] = element;
        }

        return new RegistryValueData(value.Name, RegistryValueKind.MultiString, MultiStringValue: copy);
    }

    private static string ValidateNoEmbeddedNull(string text, string paramName)
    {
        if (text.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("String registry value cannot contain embedded null characters.", paramName);
        }

        return text;
    }

    private static byte[] EncodeNullTerminatedUtf16(string text)
    {
        var byteCount = Encoding.Unicode.GetByteCount(text) + 2;
        var bytes = new byte[byteCount];
        Encoding.Unicode.GetBytes(text, 0, text.Length, bytes, 0);
        return bytes;
    }

    private static byte[] EncodeMultiString(IReadOnlyList<string> items)
    {
        if (items.Count == 0)
        {
            return [0x00, 0x00, 0x00, 0x00];
        }

        var sb = new StringBuilder();
        for (var i = 0; i < items.Count; i++)
        {
            sb.Append(items[i]);
            sb.Append('\0');
        }

        sb.Append('\0');
        return Encoding.Unicode.GetBytes(sb.ToString());
    }

    private static string DecodeUtf16String(ReadOnlySpan<byte> rawBytes)
    {
        if (rawBytes.Length < 2)
        {
            return string.Empty;
        }

        var evenLength = rawBytes.Length & ~1;
        var decoded = Encoding.Unicode.GetString(rawBytes[..evenLength]);
        var nullIndex = decoded.IndexOf('\0', StringComparison.Ordinal);
        return nullIndex >= 0 ? decoded[..nullIndex] : decoded;
    }

    private static string[] DecodeMultiString(ReadOnlySpan<byte> rawBytes)
    {
        if (rawBytes.Length < 2)
        {
            return [];
        }

        var evenLength = rawBytes.Length & ~1;
        var decoded = Encoding.Unicode.GetString(rawBytes[..evenLength]);
        var trimmed = decoded.TrimEnd('\0');
        if (trimmed.Length == 0)
        {
            return [];
        }

        return trimmed.Split('\0');
    }
}
