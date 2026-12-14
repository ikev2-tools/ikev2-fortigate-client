using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace FortiVpnClient.Core.Security;

// Conversion d'un SecureString (PasswordBox.SecurePassword) en octets, sans passer par un string managé.
// Les tableaux renvoyés doivent être effacés (CryptographicOperations.ZeroMemory) après usage.
public static class SecretBytes
{
    // UTF-16LE : format du mot de passe EAP (MSCHAPv2 travaille sur l'UTF-16)
    public static byte[] Utf16(SecureString s)
    {
        IntPtr p = Marshal.SecureStringToGlobalAllocUnicode(s);
        try
        {
            var bytes = new byte[s.Length * 2];
            Marshal.Copy(p, bytes, 0, bytes.Length);
            return bytes;
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(p);
        }
    }

    // UTF-8 : format de la PSK
    public static byte[] Utf8(SecureString s)
    {
        byte[] utf16 = Utf16(s);
        try
        {
            ReadOnlySpan<char> chars = MemoryMarshal.Cast<byte, char>(utf16);
            var utf8 = new byte[Encoding.UTF8.GetByteCount(chars)];
            Encoding.UTF8.GetBytes(chars, utf8);
            return utf8;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf16);
        }
    }
}
