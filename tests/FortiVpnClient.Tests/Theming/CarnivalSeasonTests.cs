using System;
using FortiVpnClient.Core.Theming;
using Xunit;

namespace FortiVpnClient.Tests.Theming;

public class CarnivalSeasonTests
{
    [Theory]
    [InlineData(2023, 4, 9)]
    [InlineData(2024, 3, 31)]
    [InlineData(2025, 4, 20)]
    [InlineData(2026, 4, 5)]
    [InlineData(2027, 3, 28)]
    public void EasterSunday_Matches_Known_Dates(int year, int month, int day) =>
        Assert.Equal(new DateTime(year, month, day), CarnivalSeason.EasterSunday(year));

    [Fact]
    public void AshWednesday_Is_46_Days_Before_Easter()
    {
        // 2027 : Pâques le 28 mars, mercredi des Cendres le 10 février.
        Assert.Equal(new DateTime(2027, 2, 10), CarnivalSeason.AshWednesday(2027));
    }

    [Theory]
    [InlineData(2027, 1, 6, true)]    // Épiphanie : premier jour
    [InlineData(2027, 1, 20, true)]   // pleine saison
    [InlineData(2027, 2, 10, true)]   // mercredi des Cendres : dernier jour (inclus)
    [InlineData(2027, 1, 5, false)]   // veille de l'Épiphanie
    [InlineData(2027, 2, 11, false)]  // lendemain des Cendres
    [InlineData(2027, 7, 14, false)]  // plein été
    [InlineData(2026, 12, 28, false)] // décembre (saison des flocons)
    public void IsActive_Covers_Epiphany_To_AshWednesday(int y, int m, int d, bool expected) =>
        Assert.Equal(expected, CarnivalSeason.IsActive(new DateTime(y, m, d)));
}
