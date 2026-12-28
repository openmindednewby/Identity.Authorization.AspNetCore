using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Shouldly;

namespace Identity.Authorization.AspNetCore.Tests;

public class AddDemoCallerCheckTests
{
    [Theory]
    [InlineData("demo", false)]
    [InlineData("admin", true)]
    public async Task RequireNotDemoCaller_WithSignedInRole_RefusesOnlyDemo(string role, bool expected)
    {
        using var provider = BuildServices("demo");

        var result = await Authorize(provider, TestPrincipals.SignedIn(role));

        result.Succeeded.ShouldBe(expected);
    }

    [Fact]
    public async Task RequireNotDemoCaller_WhenCallerIsNotSignedIn_Refuses()
    {
        using var provider = BuildServices("demo");

        var result = await Authorize(provider, new ClaimsPrincipal(new ClaimsIdentity()));

        result.Succeeded.ShouldBeFalse();
    }

    [Fact]
    public async Task RequireNotDemoCaller_WithoutCheckRegistered_Refuses()
    {
        using var provider = new ServiceCollection().AddLogging().AddAuthorizationCore().BuildServiceProvider();

        var result = await Authorize(provider, TestPrincipals.SignedIn("admin"));

        result.Succeeded.ShouldBeFalse();
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData(" demo")]
    [InlineData("demo ")]
    public async Task StartAsync_WithBlankOrPaddedRoleName_Throws(string roleName)
    {
        var builder = Host.CreateEmptyApplicationBuilder(settings: null);
        builder.Services.AddDemoCallerCheck<UnknownTenantLookup>(options => options.RoleName = roleName);
        using var host = builder.Build();

        var failure = await Should.ThrowAsync<OptionsValidationException>(() => host.StartAsync());

        failure.Message.ShouldContain(nameof(DemoCallerOptions.RoleName));
    }

    [Fact]
    public async Task AddDemoCallerCheck_WhenProductLookupAnswersUnknown_RefusesDemoCaller()
    {
        using var provider = BuildServices("demo");
        using var scope = provider.CreateScope();
        var check = scope.ServiceProvider.GetRequiredService<IDemoCallerCheck>();

        var allowed = await check.MayActOnTenantAsync(TestPrincipals.SignedIn("demo"), Guid.NewGuid(), CancellationToken.None);

        allowed.ShouldBeFalse();
    }

    [Fact]
    public void AddDemoCallerCheck_WhenRegisteredAgainWithAnotherLookup_Throws()
    {
        var services = new ServiceCollection().AddDemoCallerCheck<UnknownTenantLookup>(options => options.RoleName = "demo");

        var failure = Should.Throw<InvalidOperationException>(
            () => services.AddDemoCallerCheck<OtherTenantLookup>(options => options.RoleName = "demo"));

        failure.Message.ShouldContain(nameof(UnknownTenantLookup));
    }

    [Fact]
    public void AddDemoCallerCheck_WhenRegisteredAgainWithAnotherRoleName_Throws()
    {
        var services = new ServiceCollection().AddDemoCallerCheck<UnknownTenantLookup>(options => options.RoleName = "demo");

        var failure = Should.Throw<InvalidOperationException>(
            () => services.AddDemoCallerCheck<UnknownTenantLookup>(options => options.RoleName = "trial"));

        failure.Message.ShouldContain("demo");
    }

    [Fact]
    public void AddDemoCallerCheck_WhenAnotherLookupIsAlreadyRegistered_Throws()
    {
        var services = new ServiceCollection().AddScoped<IDemoTenantLookup, OtherTenantLookup>();

        var failure = Should.Throw<InvalidOperationException>(
            () => services.AddDemoCallerCheck<UnknownTenantLookup>(options => options.RoleName = "demo"));

        failure.Message.ShouldContain(nameof(OtherTenantLookup));
    }

    [Fact]
    public void AddDemoCallerCheck_WhenRegisteredAgainWithSameValues_AddsNothing()
    {
        var services = new ServiceCollection().AddDemoCallerCheck<UnknownTenantLookup>(options => options.RoleName = "demo");
        var countAfterFirst = services.Count;

        services.AddDemoCallerCheck<UnknownTenantLookup>(options => options.RoleName = "demo");

        services.Count.ShouldBe(countAfterFirst);
    }

    private static ServiceProvider BuildServices(string roleName) =>
        new ServiceCollection()
            .AddLogging()
            .AddDemoCallerCheck<UnknownTenantLookup>(options => options.RoleName = roleName)
            .BuildServiceProvider();

    private static async Task<AuthorizationResult> Authorize(IServiceProvider provider, ClaimsPrincipal user)
    {
        using var scope = provider.CreateScope();
        var authorization = scope.ServiceProvider.GetRequiredService<IAuthorizationService>();
        var policy = new AuthorizationPolicyBuilder().RequireNotDemoCaller().Build();
        return await authorization.AuthorizeAsync(user, resource: null, policy);
    }

    private sealed class OtherTenantLookup : IDemoTenantLookup
    {
        public Task<bool?> IsDemoAsync(Guid tenantId, CancellationToken cancellationToken) =>
            Task.FromResult<bool?>(true);
    }

    private sealed class UnknownTenantLookup : IDemoTenantLookup
    {
        public Task<bool?> IsDemoAsync(Guid tenantId, CancellationToken cancellationToken) =>
            Task.FromResult<bool?>(null);
    }
}
