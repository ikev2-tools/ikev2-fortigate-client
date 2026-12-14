using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Ike;

public sealed record IkeLoginResult(
    string Status,
    bool ChildSaAccepted,
    string? AssignedIp,
    byte[]? ChildSaBody,
    string? AcceptedTsR = null,
    uint ChildSpi = 0,
    uint NextMsgId = 0,
    IReadOnlyList<Ipv4Subnet>? AcceptedSubnets = null,    // réseaux accordés par le FortiGate (TSr)
    IReadOnlyList<Ipv4Subnet>? SplitSubnets = null,       // liste split tunnel (Config Mode, INTERNAL_IP4_SUBNET)
    IReadOnlyList<IPAddress>? DnsServers = null,          // serveurs DNS (Config Mode, INTERNAL_IP4_DNS)
    string? DnsDomain = null);                            // domaine de recherche (INTERNAL_DNS_DOMAIN), rarement envoyé
// Après IKE_AUTH PSK : EAP-Identity, MSCHAPv2 complet, puis IKE_AUTH final avec AUTH basé sur le MSK
public static class IkeLogin
{
    private const byte EapRequest = 1;
    private const byte EapResponse = 2;
    private const byte EapSuccess = 3;
    private const byte EapFailure = 4;
    private const byte EapTypeIdentity = 1;
    private const byte EapTypeMschapv2 = 26;
    private const int IvLength = 16;
    private const int BlockLength = 16;
    private const int IcvLength = 16;

    public static async Task<IkeLoginResult> RunAsync(
        IkeChannel channel,
        IkeSaInitResponse saInit,
        IkeKeyMaterial keys,
        byte[] firstAuthResponse,
        byte[] nonceI,
        byte[] nonceR,
        string identity,
        byte[] passwordUtf16Le,
        IReadOnlyList<Ipv4Subnet> remoteSubnets,   // réseaux distants demandés (TSr). Vide = automatique
        int timeoutMs = 5000,
        byte[]? childSpi = null)   // même SPI que le IKE_AUTH précédent (sinon nouveau)
    {
        // Valeurs intermédiaires dérivées du mot de passe (défi pair, réponse NT et messages qui la portent) :
        // effacées quoi qu'il arrive. SK_pi / SK_pr ne servent plus après l'authentification : effacées aussi.
        var scratch = new List<byte[]>();
        try
        {
            return await RunCoreAsync(channel, saInit, keys, firstAuthResponse, nonceI, nonceR, identity,
                passwordUtf16Le, remoteSubnets, timeoutMs, childSpi, scratch);
        }
        finally
        {
            foreach (var b in scratch) CryptographicOperations.ZeroMemory(b);
            IkeKeyDerivation.WipeAuthKeys(keys);
        }
    }

    private static async Task<IkeLoginResult> RunCoreAsync(
        IkeChannel channel, IkeSaInitResponse saInit, IkeKeyMaterial keys, byte[] firstAuthResponse,
        byte[] nonceI, byte[] nonceR, string identity, byte[] passwordUtf16Le,
        IReadOnlyList<Ipv4Subnet> remoteSubnets, int timeoutMs, byte[]? childSpi, List<byte[]> scratch)
    {
        // Automatique : on demande tout (0.0.0.0/0), le FortiGate réduit à son split tunnel
        if (remoteSubnets.Count == 0)
            remoteSubnets = new[] { Ipv4Subnet.Everything };

        ulong spiI = BinaryPrimitives.ReadUInt64BigEndian(saInit.RequestRaw.AsSpan(0));
        uint msgId = 2;
        byte[] name = Encoding.ASCII.GetBytes(identity);

        // Message 2 : réponse à EAP-Request/Identity
        byte[] idReq = EapBytes(DecryptInner(firstAuthResponse, keys));
        if (idReq.Length < 5 || idReq[0] != EapRequest || idReq[4] != EapTypeIdentity)
            return Fail(Loc.T("première demande EAP inattendue", "unexpected first EAP request"));

        byte[] idRep = BuildEap(EapResponse, idReq[1], EapTypeIdentity, name);
        byte[] raw2 = await SendSkAsync(channel, spiI, saInit, keys, msgId++, PayloadType.EAP,
            IkePayloads.Chain((PayloadType.EAP, idRep)), timeoutMs);
        byte[] ch = EapBytes(DecryptInner(raw2, keys));

        // Défi MSCHAPv2 : code, id, len(2), type 26, OpCode 1, MS-CHAP-ID, MS-Length(2), Value-Size 16, Value
        if (ch.Length < 5 || ch[0] != EapRequest || ch[4] != EapTypeMschapv2)
            return Fail(Loc.T("défi MSCHAPv2 absent ou inattendu", "MSCHAPv2 challenge missing or unexpected"));
        if (ch.Length < 26)
            throw new InvalidDataException(Loc.T("Défi MSCHAPv2 tronqué.", "Truncated MSCHAPv2 challenge."));
        if (ch[5] != 1 || ch[9] != 16)
            return Fail(Loc.T("défi MSCHAPv2 absent ou inattendu", "MSCHAPv2 challenge missing or unexpected"));

        byte msChapId = ch[6];
        byte[] authChallenge = ch[10..26];

        // Message 3 : réponse au défi
        byte[] peerChallenge = RandomNumberGenerator.GetBytes(16);
        scratch.Add(peerChallenge);
        byte[] ntResp = IkeMschapv2.NtResponse(authChallenge, peerChallenge, identity, passwordUtf16Le);
        scratch.Add(ntResp);
        byte[] value = Concat(peerChallenge, new byte[8], ntResp, new byte[1]);
        scratch.Add(value);

        byte[] resp = new byte[10 + value.Length + name.Length];
        scratch.Add(resp);
        resp[0] = EapResponse;
        resp[1] = ch[1];
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2), (ushort)resp.Length);
        resp[4] = EapTypeMschapv2;
        resp[5] = 2;                                   // OpCode : Response
        resp[6] = msChapId;
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(7), (ushort)(resp.Length - 5));
        resp[9] = (byte)value.Length;
        value.CopyTo(resp, 10);
        name.CopyTo(resp, 10 + value.Length);

        byte[] raw3 = await SendSkAsync(channel, spiI, saInit, keys, msgId++, PayloadType.EAP,
            IkePayloads.Chain((PayloadType.EAP, resp)), timeoutMs);
        byte[] s = EapBytes(DecryptInner(raw3, keys));

        if (s[0] != EapFailure && s.Length < 9)
            throw new InvalidDataException(Loc.T("Réponse MSCHAPv2 tronquée.", "Truncated MSCHAPv2 response."));
        if (s[0] == EapFailure)
            throw new IkeCredentialsRejectedException(Loc.T("le FortiGate refuse l'identifiant ou le mot de passe (EAP-Failure)",
                                                            "the FortiGate rejects the username or password (EAP-Failure)"));
        if (s[0] == EapRequest && s[4] == EapTypeMschapv2 && s[5] == 4)
            throw new IkeCredentialsRejectedException(Loc.T("le FortiGate refuse l'identifiant ou le mot de passe (MSCHAPv2 Failure)",
                                                            "the FortiGate rejects the username or password (MSCHAPv2 Failure)"));
        if (s[0] != EapRequest || s[4] != EapTypeMschapv2 || s[5] != 3)
            return Fail(Loc.T("réponse MSCHAPv2 inattendue après la réponse au défi", "unexpected MSCHAPv2 response after the challenge response"));

        // Vérifie la preuve du serveur (S=...) : sans elle, on ne sait pas si le serveur connaît le mot de passe
        string serverMessage = Encoding.ASCII.GetString(s[9..]);
        if (!IkeMschapv2.VerifySuccess(serverMessage, passwordUtf16Le, authChallenge, peerChallenge, identity, ntResp))
            throw new IkeServerAuthenticationException(Loc.T("la preuve MSCHAPv2 du FortiGate (S=) est invalide",
                                                             "the FortiGate's MSCHAPv2 proof (S=) is invalid"));

        // Message 4 : acquittement MSCHAPv2 Success (OpCode 3)
        byte[] ack = new byte[9];
        ack[0] = EapResponse;
        ack[1] = s[1];
        BinaryPrimitives.WriteUInt16BigEndian(ack.AsSpan(2), 9);
        ack[4] = EapTypeMschapv2;
        ack[5] = 3;
        ack[6] = s[6];
        BinaryPrimitives.WriteUInt16BigEndian(ack.AsSpan(7), 4);

        var r4 = DecryptInner(await SendSkAsync(channel, spiI, saInit, keys, msgId++, PayloadType.EAP,
            IkePayloads.Chain((PayloadType.EAP, ack)), timeoutMs), keys);
        var eapR4 = r4.FirstOrDefault(p => p.Type == PayloadType.EAP);
        if (eapR4.Body is null || eapR4.Body.Length < 4 || eapR4.Body[0] != EapSuccess)
            return Fail(Loc.T("EAP-Success attendu après l'acquittement", "EAP-Success expected after the acknowledgement"));

        // Message 5 : IKE_AUTH final, AUTH calculé avec le MSK au lieu de la PSK
        byte[] msk = IkeMschapv2.Msk(passwordUtf16Le, ntResp);
        List<(byte Type, byte[] Body)> r5;
        try   // le MSK est effacé quoi qu'il arrive (erreur réseau comprise)
        {
            byte[] idBody = new byte[4 + name.Length];
            idBody[0] = 11;                                // ID_KEY_ID
            name.CopyTo(idBody, 4);

            byte[] signed = Concat(saInit.RequestRaw, nonceR, HMACSHA256.HashData(keys.SkPi, idBody));
            byte[] auth = IkeKeyDerivation.AuthMac(msk, signed);

            childSpi ??= RandomNumberGenerator.GetBytes(4);
            byte[] inner = IkePayloads.Chain(
                (PayloadType.IDi, idBody),
                (PayloadType.AUTH, Concat(new byte[] { 2, 0, 0, 0 }, auth)),
                (PayloadType.CP, ConfigRequestBody()),
                (PayloadType.SA, ChildSaBody(childSpi)),
                (PayloadType.TSi, TrafficSelectorsBody(new[] { (IPAddress.Any, IPAddress.Broadcast) })),
                (PayloadType.TSr, TrafficSelectorsBody(remoteSubnets.Select(s => (s.Start, s.End)).ToList())));

            r5 = DecryptInner(await SendSkAsync(channel, spiI, saInit, keys, msgId, PayloadType.IDi,
                inner, timeoutMs), keys);

            // Notify d'erreur (< 16384) : les Notify de statut sont normaux et ignorés
            foreach (var n in r5.Where(p => p.Type == PayloadType.Notify && p.Body.Length >= 4))
            {
                ushort code = BinaryPrimitives.ReadUInt16BigEndian(n.Body.AsSpan(2));
                if (code >= 16384) continue;
                throw new IkeNotifyException(code);
            }

                    // AUTH final du FortiGate (RFC 7296, 2.15) : prf(prf(MSK, pad), RealMessage2 | Ni | prf(SK_pr, IDr))
            var authR = r5.FirstOrDefault(p => p.Type == PayloadType.AUTH);
            var idR = r5.FirstOrDefault(p => p.Type == PayloadType.IDr);
            if (authR.Body is null || idR.Body is null)
                return Fail(Loc.T("AUTH ou IDr absent de la réponse finale", "AUTH or IDr missing from the final response"));

            byte[] expectedR = IkeKeyDerivation.AuthMac(msk, Concat(saInit.Raw, nonceI, HMACSHA256.HashData(keys.SkPr, idR.Body)));

            if (authR.Body.Length != 4 + 32 ||
                !CryptographicOperations.FixedTimeEquals(expectedR, authR.Body.AsSpan(4)))
                throw new IkeServerAuthenticationException(Loc.T("l'AUTH final du FortiGate est invalide", "the FortiGate's final AUTH is invalid"));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(msk);
        }

        bool childAccepted = r5.Any(p => p.Type == PayloadType.SA);
        var cp = r5.FirstOrDefault(p => p.Type == PayloadType.CP);
        string? ip = cp.Body is not null ? ParseAssignedIp(cp.Body) : null;
        var sa = r5.FirstOrDefault(p => p.Type == PayloadType.SA);
        var tsr = ParseTsR(r5);
        var (dnsServers, dnsDomain) = cp.Body is not null ? ParseDns(cp.Body) : (new List<IPAddress>(), null);

        return new IkeLoginResult(
            Loc.T("EAP-MSCHAPv2 réussi, AUTH final vérifié. Payloads finaux : ",
                  "EAP-MSCHAPv2 succeeded, final AUTH verified. Final payloads: ") +
            string.Join(",", r5.Select(p => p.Type)),
            childAccepted, ip, sa.Body,
            tsr.Count > 0 ? string.Join(" ; ", tsr.Select(r => $"{r.Start}-{r.End}")) : Loc.T("absent", "none"),
            BinaryPrimitives.ReadUInt32BigEndian(childSpi),
            msgId + 1,
            tsr.SelectMany(r => Ipv4Subnet.FromRange(r.Start, r.End)).ToList(),
            cp.Body is not null ? ParseSplitSubnets(cp.Body) : new List<Ipv4Subnet>(),
            dnsServers, dnsDomain);
    }

    // Ferme proprement le tunnel : Delete ESP (notre SPI entrant), puis Delete de l'IKE SA.
    // Sans cela, le FortiGate garde la Child SA et continue d'envoyer vers l'ancien SPI.
    public static async Task<string> SendDeleteAsync(
        IkeChannel channel, IkeLoginResult login, IkeSaInitResponse saInit,
        IkeKeyMaterial keys, int timeoutMs = 3000, uint? firstMsgId = null)
    {
        ulong spiI = BinaryPrimitives.ReadUInt64BigEndian(saInit.RequestRaw.AsSpan(0));
        uint msgId = firstMsgId ?? login.NextMsgId;   // à jour si des vérifications de présence ont été envoyées

        // Delete ESP : protocole 3, taille SPI 4, 1 SPI (notre SPI entrant, en big-endian)
        byte[] espSpi = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(espSpi, login.ChildSpi);
        byte[] espDelete = Concat(new byte[] { 3, 4, 0, 1 }, espSpi);

        // Delete IKE : protocole 1, aucun SPI (supprime l'IKE SA et ses Child SA)
        byte[] ikeDelete = new byte[] { 1, 0, 0, 0 };

        var results = new List<string>();
        try
        {
            var raw1 = await SendSkAsync(channel, spiI, saInit, keys, msgId++, PayloadType.Delete,
                IkePayloads.Chain((PayloadType.Delete, espDelete)), timeoutMs, IkeConstants.ExchangeInformational);
            DecryptInner(raw1, keys);
            results.Add(Loc.T("Delete ESP acquitté", "ESP Delete acknowledged"));
        }
        catch (Exception ex)
        {
            results.Add(Loc.T($"Delete ESP sans réponse : {ex.Message}", $"ESP Delete without response: {ex.Message}"));
        }

        try
        {
            var raw2 = await SendSkAsync(channel, spiI, saInit, keys, msgId++, PayloadType.Delete,
                IkePayloads.Chain((PayloadType.Delete, ikeDelete)), timeoutMs, IkeConstants.ExchangeInformational);
            DecryptInner(raw2, keys);
            results.Add(Loc.T("Delete IKE acquitté", "IKE Delete acknowledged"));
        }
        catch (Exception ex)
        {
            results.Add(Loc.T($"Delete IKE sans réponse : {ex.Message}", $"IKE Delete without response: {ex.Message}"));
        }

        return string.Join(" ; ", results);
    }
    // Lit le TSr accepté par le FortiGate : plages IPv4 (les autres types de TS sont ignorés)
    internal static List<(IPAddress Start, IPAddress End)> ParseTsR(List<(byte Type, byte[] Body)> inner)
    {
        var ranges = new List<(IPAddress Start, IPAddress End)>();
        var tsr = inner.FirstOrDefault(p => p.Type == PayloadType.TSr);
        if (tsr.Body is null || tsr.Body.Length < 4)
            return ranges;

        byte[] b = tsr.Body;
        int count = b[0];
        int off = 4;
        for (int i = 0; i < count && off + 8 <= b.Length; i++)
        {
            int len = BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(off + 2));
            if (len < 8 || off + len > b.Length)
                break;
            if (b[off] == 7 && len >= 16)
                ranges.Add((new IPAddress(b[(off + 8)..(off + 12)]), new IPAddress(b[(off + 12)..(off + 16)])));
            off += len;
        }
        return ranges;
    }
        private static IkeLoginResult Fail(string status) => new(status, false, null, null);

    private static byte[] EapBytes(List<(byte Type, byte[] Body)> inner)
    {
        // Le FortiGate peut répondre par un Notify d'erreur au lieu d'un paquet EAP
        foreach (var n in inner.Where(x => x.Type == PayloadType.Notify && x.Body.Length >= 4))
        {
            ushort code = BinaryPrimitives.ReadUInt16BigEndian(n.Body.AsSpan(2));
            if (code < 16384) throw new IkeNotifyException(code);
        }
        var p = inner.FirstOrDefault(x => x.Type == PayloadType.EAP);
        if (p.Body is null || p.Body.Length < 4)
            throw new InvalidDataException(Loc.T("Payload EAP absent ou trop court.", "EAP payload missing or too short."));
        return p.Body;
    }

    private static byte[] BuildEap(byte code, byte identifier, byte type, byte[] data)
    {
        var r = new byte[5 + data.Length];
        r[0] = code;
        r[1] = identifier;
        BinaryPrimitives.WriteUInt16BigEndian(r.AsSpan(2), (ushort)r.Length);
        r[4] = type;
        data.CopyTo(r, 5);
        return r;
    }

    // Construit un message IKE chiffré (SK) émis par nous, initiateur d'origine : clés SK_ei / SK_ai.
    // flags : FlagInitiator pour une requête, FlagInitiator | FlagResponse pour répondre au FortiGate.
    internal static byte[] BuildSkMessage(
        ulong spiI, ulong spiR, IkeKeyMaterial keys, byte exchange, byte flags,
        uint msgId, byte firstType, byte[] inner)
    {
        byte[] iv = RandomNumberGenerator.GetBytes(IvLength);
        byte[] cipher = AesCbc(keys.SkEi, iv, PadIke(inner), encrypt: true);
        byte[] skPayload = Wrap(firstType, Concat(iv, cipher, new byte[IcvLength]));

        byte[] message = IkeHeader.Build(spiI, spiR, PayloadType.SK, exchange, flags, msgId, skPayload);

        int icvOffset = message.Length - IcvLength;
        byte[] icv = HMACSHA256.HashData(keys.SkAi, message[..icvOffset]).AsSpan(0, IcvLength).ToArray();
        icv.CopyTo(message, icvOffset);
        return message;
    }

    // Envoie un IKE_AUTH chiffré. firstType = type du premier payload interne (champ next du SK)
    private static async Task<byte[]> SendSkAsync(
        IkeChannel channel, ulong spiI, IkeSaInitResponse saInit, IkeKeyMaterial keys,
        uint msgId, byte firstType, byte[] inner, int timeoutMs, byte exchange = IkeConstants.ExchangeIkeAuth)
    {
        byte[] message = BuildSkMessage(spiI, saInit.ResponderSpi, keys, exchange,
            IkeConstants.FlagInitiator, msgId, firstType, inner);

        await channel.SendIkeAsync(message);
        // Seule une réponse à l'ICV valide est retenue : un paquet usurpé (même en-tête, ICV faux) est ignoré
        // et l'attente continue (RFC 7296 §2.21), au lieu de faire échouer l'échange
        return await IkeTransport.ReceiveResponseAsync(channel, timeoutMs, spiI, msgId, raw => IsAuthentic(raw, keys));
    }

    // Vrai si le message chiffré du FortiGate est bien formé et porte un ICV (SK_ar) valide
    internal static bool IsAuthentic(byte[] raw, IkeKeyMaterial keys)
    {
        try
        {
            CheckIntegrity(raw, keys);
            return true;
        }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicException) { return false; }
    }

    // Format du payload SK (seul et dernier payload, IV | chiffré | ICV) puis ICV ; renvoie le corps du SK
    private static byte[] CheckIntegrity(byte[] raw, IkeKeyMaterial keys)
    {
        var top = IkeParser.ParsePayloads(raw);
        if (top.Count == 0 || top[0].Type != PayloadType.SK)
            throw new InvalidDataException(Loc.T("Réponse IKE_AUTH sans payload SK.", "IKE_AUTH response without SK payload."));

        byte[] sk = top[0].Body;
        if (IkeHeader.Size + 4 + sk.Length != raw.Length
            || sk.Length < IvLength + BlockLength + IcvLength
            || (sk.Length - IvLength - IcvLength) % BlockLength != 0)
            throw new InvalidDataException(Loc.T($"Payload SK de taille invalide ({sk.Length} octets).", $"SK payload has an invalid size ({sk.Length} bytes)."));

        int icvOffset = raw.Length - IcvLength;
        byte[] expected = HMACSHA256.HashData(keys.SkAr, raw.AsSpan(0, icvOffset)).AsSpan(0, IcvLength).ToArray();
        if (!CryptographicOperations.FixedTimeEquals(expected, raw.AsSpan(icvOffset)))
            throw new CryptographicException(Loc.T("ICV de la réponse invalide.", "Invalid response ICV."));
        return sk;
    }

    // Vérifie l'ICV (SK_ar), déchiffre (SK_er) et renvoie les payloads internes
    internal static List<(byte Type, byte[] Body)> DecryptInner(byte[] raw, IkeKeyMaterial keys)
    {
        byte[] sk = CheckIntegrity(raw, keys);
        byte[] plain = AesCbc(keys.SkEr, sk[..IvLength], sk[IvLength..^IcvLength], encrypt: false);

        int padLen = plain[^1];
        if (padLen + 1 > plain.Length)
            throw new InvalidDataException(Loc.T("Padding IKE invalide.", "Invalid IKE padding."));

        return ParseInner(raw[IkeHeader.Size], plain[..^(padLen + 1)]);
    }

    private static List<(byte Type, byte[] Body)> ParseInner(byte first, byte[] data)
    {
        var list = new List<(byte Type, byte[] Body)>();
        byte next = first;
        int off = 0;
        while (next != PayloadType.None)
        {
            if (off + 4 > data.Length)
                throw new InvalidDataException(Loc.T("Payload interne tronqué.", "Truncated inner payload."));
            byte nextNext = data[off];
            int len = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(off + 2));
            if (len < 4 || off + len > data.Length)
                throw new InvalidDataException(Loc.T($"Longueur de payload interne invalide : {len}.", $"Invalid inner payload length: {len}."));
            list.Add((next, data[(off + 4)..(off + len)]));
            next = nextNext;
            off += len;
        }
        return list;
    }

    private static byte[] ConfigRequestBody() => new byte[]
    {
        1, 0, 0, 0,   // CFG_REQUEST
        0, 1, 0, 0,   // INTERNAL_IP4_ADDRESS
        0, 3, 0, 0,   // INTERNAL_IP4_DNS
        0, 13, 0, 0   // INTERNAL_IP4_SUBNET : liste split tunnel du FortiGate
    };

    // INTERNAL_IP4_SUBNET (13) : adresse (4) + masque (4) par attribut. Masques non contigus ignorés.
    internal static List<Ipv4Subnet> ParseSplitSubnets(byte[] cp)
    {
        var result = new List<Ipv4Subnet>();
        int off = 4;
        while (off + 4 <= cp.Length)
        {
            ushort type = (ushort)(BinaryPrimitives.ReadUInt16BigEndian(cp.AsSpan(off)) & 0x7FFF);
            int len = BinaryPrimitives.ReadUInt16BigEndian(cp.AsSpan(off + 2));
            if (off + 4 + len > cp.Length)
                break;
            if (type == 13 && len >= 8)
            {
                uint addr = BinaryPrimitives.ReadUInt32BigEndian(cp.AsSpan(off + 4));
                uint mask = BinaryPrimitives.ReadUInt32BigEndian(cp.AsSpan(off + 8));
                int prefix = System.Numerics.BitOperations.PopCount(mask);
                bool contiguous = prefix == 0 ? mask == 0 : mask == uint.MaxValue << (32 - prefix);
                if (contiguous)
                    result.Add(new Ipv4Subnet(addr & mask, prefix));
            }
            off += 4 + len;
        }
        return result.Distinct().ToList();
    }


    // INTERNAL_IP4_DNS (3) : une adresse par attribut. INTERNAL_DNS_DOMAIN (25, RFC 8598) : domaine de recherche,
    // pris seulement s'il est envoyé et s'il a la forme d'un nom DNS (il sert ensuite dans des commandes système).
    internal static (List<IPAddress> Servers, string? Domain) ParseDns(byte[] cp)
    {
        var servers = new List<IPAddress>();
        string? domain = null;
        int off = 4;
        while (off + 4 <= cp.Length)
        {
            ushort type = (ushort)(BinaryPrimitives.ReadUInt16BigEndian(cp.AsSpan(off)) & 0x7FFF);
            int len = BinaryPrimitives.ReadUInt16BigEndian(cp.AsSpan(off + 2));
            if (off + 4 + len > cp.Length)
                break;
            if (type == 3 && len == 4)
            {
                var ip = new IPAddress(cp[(off + 4)..(off + 8)]);
                byte first = cp[off + 4];
                bool usable = first != 0 && first != 127 && first < 224 && !ip.Equals(IPAddress.Broadcast);
                if (usable && !servers.Contains(ip) && servers.Count < 3)
                    servers.Add(ip);
            }
            else if (type == 25 && len > 0 && domain is null)
            {
                string d = Encoding.ASCII.GetString(cp, off + 4, len).TrimEnd('.', '\0');
                if (IsDnsName(d)) domain = d.ToLowerInvariant();
            }
            off += 4 + len;
        }
        return (servers, domain);
    }

    // Lettres, chiffres, tirets et points uniquement ; 253 caractères au plus, étiquettes de 1 à 63
    internal static bool IsDnsName(string s) =>
        s.Length is > 0 and <= 253
        && s.Split('.').All(l => l.Length is > 0 and <= 63 && !l.StartsWith('-') && !l.EndsWith('-')
                                 && l.All(c => c is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '-'));
    private static string? ParseAssignedIp(byte[] cp)
    {
        int off = 4;
        while (off + 4 <= cp.Length)
        {
            ushort type = (ushort)(BinaryPrimitives.ReadUInt16BigEndian(cp.AsSpan(off)) & 0x7FFF);
            int len = BinaryPrimitives.ReadUInt16BigEndian(cp.AsSpan(off + 2));
            if (type == 1 && len == 4 && off + 4 + len <= cp.Length)
                return new IPAddress(cp[(off + 4)..(off + 8)]).ToString();
            off += 4 + len;
        }
        return null;
    }

    private static byte[] ChildSaBody(byte[] spi)
    {
        byte[] transforms = Concat(
            Transform(1, 12, 256, last: false),   // ENCR_AES_CBC 256
            Transform(3, 12, null, last: false),  // AUTH_HMAC_SHA2_256_128
            Transform(5, 0, null, last: true));   // ESN : aucun

        byte[] proposal = new byte[8 + spi.Length + transforms.Length];
        proposal[0] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(proposal.AsSpan(2), (ushort)proposal.Length);
        proposal[4] = 1;
        proposal[5] = 3;                 // ESP
        proposal[6] = 4;                 // taille du SPI
        proposal[7] = 3;
        spi.CopyTo(proposal, 8);
        transforms.CopyTo(proposal, 8 + spi.Length);
        return proposal;
    }

    private static byte[] Transform(byte type, ushort id, int? keyBits, bool last)
    {
        int attrLen = keyBits.HasValue ? 4 : 0;
        var t = new byte[8 + attrLen];
        t[0] = (byte)(last ? 0 : 3);
        BinaryPrimitives.WriteUInt16BigEndian(t.AsSpan(2), (ushort)t.Length);
        t[4] = type;
        BinaryPrimitives.WriteUInt16BigEndian(t.AsSpan(6), id);
        if (keyBits.HasValue)
        {
            BinaryPrimitives.WriteUInt16BigEndian(t.AsSpan(8), 0x800E);
            BinaryPrimitives.WriteUInt16BigEndian(t.AsSpan(10), (ushort)keyBits.Value);
        }
        return t;
    }

    // Payload TS : un TS_IPV4_ADDR_RANGE (16 octets) par plage, tous protocoles et tous ports
    private static byte[] TrafficSelectorsBody(IReadOnlyList<(IPAddress Start, IPAddress End)> ranges)
    {
        var b = new byte[4 + 16 * ranges.Count];
        b[0] = (byte)ranges.Count;                                    // nombre de TS
        for (int i = 0; i < ranges.Count; i++)
        {
            int o = 4 + 16 * i;
            b[o] = 7;                                                 // TS_IPV4_ADDR_RANGE
            b[o + 1] = 0;                                             // tous protocoles
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(o + 2), 16);       // longueur du TS
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(o + 4), 0);        // port début
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(o + 6), 0xFFFF);   // port fin
            ranges[i].Start.GetAddressBytes().CopyTo(b, o + 8);              // adresse début
            ranges[i].End.GetAddressBytes().CopyTo(b, o + 12);               // adresse fin
        }
        return b;
    }

    private static byte[] PadIke(byte[] plain)
    {
        int padLen = (BlockLength - (plain.Length + 1) % BlockLength) % BlockLength;
        var padded = new byte[plain.Length + padLen + 1];
        plain.CopyTo(padded, 0);
        for (int i = 0; i < padLen; i++)
            padded[plain.Length + i] = (byte)(i + 1);
        padded[^1] = (byte)padLen;
        return padded;
    }

    private static byte[] AesCbc(byte[] key, byte[] iv, byte[] data, bool encrypt)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.IV = iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        using var transform = encrypt ? aes.CreateEncryptor() : aes.CreateDecryptor();
        return transform.TransformFinalBlock(data, 0, data.Length);
    }

    private static byte[] Wrap(byte next, byte[] body)
    {
        var r = new byte[4 + body.Length];
        r[0] = next;
        BinaryPrimitives.WriteUInt16BigEndian(r.AsSpan(2), (ushort)r.Length);
        body.CopyTo(r, 4);
        return r;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var result = new byte[parts.Sum(p => p.Length)];
        int offset = 0;
        foreach (var p in parts)
        {
            p.CopyTo(result, offset);
            offset += p.Length;
        }
        return result;
    }
}
