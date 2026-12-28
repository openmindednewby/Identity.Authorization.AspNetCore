using System.Security.Claims;
using Microsoft.Extensions.Options;
using Shouldly;

namespace Identity.Authorization.AspNetCore.Tests;

public class DemoCallerCheckTests
{
    private static readonly Guid Tenant = new("0b6f6f0e-7a0e-4f57-9c43-6d1f3d2a0002");

    [Fact]
    public async Task MayActOnTenantAsync_WhenDemoCallerAndDemoTenant_ReturnsTrue()
    {
        var lookup = new FixedDemoTenantLookup(answer: true);
        var check = CheckFor("demo", lookup);

        var allowed = await check.MayActOnTenantAsync(TestPrincipals.SignedIn("demo"), Tenant, CancellationToken.None);

        allowed.ShouldBeTrue();
        lookup.AskedTenants.ShouldBe([Tenant]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(null)]
    public async Task MayActOnTenantAsync_WhenDemoCallerAndTenantNotKnownDemo_ReturnsFalse(bool? answer)
    {
        var check = CheckFor("demo", new FixedDemoTenantLookup(answer));

        var allowed = await check.MayActOnTenantAsync(TestPrincipals.SignedIn("demo"), Tenant, CancellationToken.None);

        allowed.ShouldBeFalse();
    }

    [Fact]
    public async Task MayActOnTenantAsync_WhenDemoCallerWithoutTenant_ReturnsFalse()
    {
        var check = CheckFor("demo", new FixedDemoTenantLookup(answer: true));

        var allowed = await check.MayActOnTenantAsync(TestPrincipals.SignedIn("demo"), tenantId: null, CancellationToken.None);

        allowed.ShouldBeFalse();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [InlineData(null)]
    public async Task MayActOnTenantAsync_WhenCallerIsNotDemo_ReturnsTrueWithoutLookup(bool? answer)
    {
        var lookup = new FixedDemoTenantLookup(answer);
        var check = CheckFor("demo", lookup);

        var allowed = await check.MayActOnTenantAsync(TestPrincipals.SignedIn("admin"), Tenant, CancellationToken.None);

        allowed.ShouldBeTrue();
        lookup.AskedTenants.ShouldBeEmpty();
    }

    [Fact]
    public async Task MayActOnTenantAsync_WhenCallerIsNotSignedIn_ReturnsFalse()
    {
        var check = CheckFor("demo", new FixedDemoTenantLookup(answer: true));
        var anonymous = new ClaimsPrincipal(new ClaimsIdentity());

        var allowed = await check.MayActOnTenantAsync(anonymous, Tenant, CancellationToken.None);

        allowed.ShouldBeFalse();
    }

    [Fact]
    public async Task MayActOnTenantAsync_WhenDemoCaller_PassesCancellationTokenToLookup()
    {
        using var source = new CancellationTokenSource();
        var lookup = new FixedDemoTenantLookup(answer: true);
        var check = CheckFor("demo", lookup);

        await check.MayActOnTenantAsync(TestPrincipals.SignedIn("demo"), Tenant, source.Token);

        lookup.ReceivedToken.ShouldBe(source.Token);
    }

    [Theory]
    [InlineData("trial", "trial", true)]
    [InlineData("trial", "TRIAL", true)]
    [InlineData("trial", "demo", false)]
    [InlineData("trial", "trial-admin", false)]
    public void IsDemoOrUnknown_WithConfiguredRoleName_MatchesThatRoleOnly(string roleName, string heldRole, bool expected)
    {
        var check = CheckFor(roleName, new FixedDemoTenantLookup(answer: null));

        var isDemo = check.IsDemoOrUnknown(TestPrincipals.SignedIn(heldRole));

        isDemo.ShouldBe(expected);
    }

    [Fact]
    public void IsDemoOrUnknown_WhenDemoRoleIsOnSecondIdentity_ReturnsTrue()
    {
        var check = CheckFor("demo", new FixedDemoTenantLookup(answer: null));
        var user = TestPrincipals.SignedIn("admin");
        user.AddIdentity(new ClaimsIdentity([new Claim("roles", "demo")], "test", "name", "roles"));

        var isDemo = check.IsDemoOrUnknown(user);

        isDemo.ShouldBeTrue();
    }

    [Fact]
    public void IsDemoOrUnknown_WhenCallerIsNotSignedIn_ReturnsTrue()
    {
        var check = CheckFor("demo", new FixedDemoTenantLookup(answer: null));

        var isDemo = check.IsDemoOrUnknown(new ClaimsPrincipal());

        isDemo.ShouldBeTrue();
    }

    [Theory]
    [InlineData(ClaimTypes.Role)]
    [InlineData("role")]
    [InlineData("roles")]
    [InlineData("custom-role")]
    public async Task MayActOnTenantAsync_WhenDemoRoleIsUnderAnyRoleClaimType_RefusesRealTenant(string claimType)
    {
        var check = CheckFor("demo", new FixedDemoTenantLookup(answer: false));
        var user = SignedInWith(new Claim("custom-role", "admin"), new Claim(claimType, "demo"));

        var allowed = await check.MayActOnTenantAsync(user, Tenant, CancellationToken.None);

        allowed.ShouldBeFalse();
    }

    [Fact]
    public async Task MayActOnTenantAsync_WithoutReadableRoleClaim_RefusesEvenDemoTenant()
    {
        var check = CheckFor("demo", new FixedDemoTenantLookup(answer: true));
        var user = SignedInWith(new Claim("realm_access", "demo"), new Claim("roles", " "));

        var allowed = await check.MayActOnTenantAsync(user, Tenant, CancellationToken.None);

        allowed.ShouldBeFalse();
    }

    [Fact]
    public void IsDemoOrUnknown_WithoutReadableRoleClaim_ReturnsTrue()
    {
        var check = CheckFor("demo", new FixedDemoTenantLookup(answer: null));
        var user = SignedInWith(new Claim("realm_access", "admin"));

        var isDemo = check.IsDemoOrUnknown(user);

        isDemo.ShouldBeTrue();
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData(" demo")]
    [InlineData("demo ")]
    public void Constructor_WithBlankOrPaddedRoleName_Throws(string roleName)
    {
        var failure = Should.Throw<ArgumentException>(() => CheckFor(roleName, new FixedDemoTenantLookup(answer: null)));

        failure.Message.ShouldContain(nameof(DemoCallerOptions.RoleName));
    }

    private static ClaimsPrincipal SignedInWith(params Claim[] claims) =>
        new(new ClaimsIdentity(claims, "test", "name", "custom-role"));

    private static DemoCallerCheck CheckFor(string roleName, FixedDemoTenantLookup lookup) =>
        new(lookup, Options.Create(new DemoCallerOptions { RoleName = roleName }));
}
