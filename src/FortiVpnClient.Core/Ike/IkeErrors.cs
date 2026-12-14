using System;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Ike;

// Erreur renvoyée par le FortiGate sous forme de Notify (RFC 7296, section 3.10.1)
public sealed class IkeNotifyException : Exception
{
    public ushort Code { get; }
    public string NotifyName { get; }

    public IkeNotifyException(ushort code)
        : base(Loc.T($"le FortiGate a renvoyé l'erreur {NameOf(code)} ({code})", $"the FortiGate returned error {NameOf(code)} ({code})"))
    {
        Code = code;
        NotifyName = NameOf(code);
    }

    public static string NameOf(ushort code) => code switch
    {
        1 => "UNSUPPORTED_CRITICAL_PAYLOAD",
        4 => "INVALID_IKE_SPI",
        5 => "INVALID_MAJOR_VERSION",
        7 => "INVALID_SYNTAX",
        9 => "INVALID_MESSAGE_ID",
        11 => "INVALID_SPI",
        14 => "NO_PROPOSAL_CHOSEN",
        17 => "INVALID_KE_PAYLOAD",
        24 => "AUTHENTICATION_FAILED",
        34 => "SINGLE_PAIR_REQUIRED",
        35 => "NO_ADDITIONAL_SAS",
        36 => "INTERNAL_ADDRESS_FAILURE",
        37 => "FAILED_CP_REQUIRED",
        38 => "TS_UNACCEPTABLE",
        _ => Loc.T("inconnue", "unknown")
    };
}

// Le FortiGate refuse l'identifiant ou le mot de passe (EAP-Failure, MSCHAPv2 Failure)
public sealed class IkeCredentialsRejectedException : Exception
{
    public IkeCredentialsRejectedException(string message) : base(message) { }
}

// Le FortiGate n'a pas prouvé son identité (AUTH ou preuve MSCHAPv2 invalide) :
// mauvaise PSK, ou serveur qui n'est pas le bon FortiGate
public sealed class IkeServerAuthenticationException : Exception
{
    public IkeServerAuthenticationException(string message) : base(message) { }
}
