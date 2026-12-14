using FortiVpnClient.Core.Session;
using V = FortiVpnClient.Core.Session.PeerMessageWindow.Verdict;

namespace FortiVpnClient.Tests.Session;

public class PeerMessageWindowTests
{
    [Fact]
    public void Requests_In_Order_Are_Processed()
    {
        var w = new PeerMessageWindow();
        for (uint id = 0; id < 5; id++)
        {
            Assert.Equal(V.New, w.Classify(id));
            w.Completed(new[] { (byte)id });
        }
        Assert.Equal(5u, w.Expected);
    }

    [Fact]
    public void Retransmission_Gets_The_Cached_Reply_Without_Reprocessing()
    {
        var w = new PeerMessageWindow();
        Assert.Equal(V.New, w.Classify(0));
        w.Completed(new byte[] { 42 });
        Assert.Equal(V.Retransmit, w.Classify(0));       // notre réponse s'est perdue
        Assert.Equal(new byte[] { 42 }, w.LastReply);
        Assert.Equal(1u, w.Expected);                     // rien n'a avancé
    }

    [Theory]
    [InlineData(0u)]   // rejeu d'un ancien message
    [InlineData(5u)]   // saut en avant
    public void Other_Message_Ids_Are_Dropped(uint msgId)
    {
        var w = new PeerMessageWindow();
        for (uint id = 0; id < 3; id++) { w.Classify(id); w.Completed(null); }
        Assert.Equal(V.Drop, w.Classify(msgId));
        Assert.Equal(3u, w.Expected);
    }

    [Fact]
    public void First_Authenticated_Request_Sets_The_Start()
    {
        var w = new PeerMessageWindow();
        Assert.Equal(V.New, w.Classify(7));
        w.Completed(null);
        Assert.Equal(V.New, w.Classify(8));
        Assert.Equal(V.Drop, w.Classify(6));
    }

    [Fact]
    public void No_Retransmit_Before_Any_Request()
    {
        var w = new PeerMessageWindow();
        Assert.Equal(V.New, w.Classify(0));
        Assert.Equal(V.New, w.Classify(0));   // pas encore traitée : toujours la requête attendue
    }
}
