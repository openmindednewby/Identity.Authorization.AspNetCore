using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Identity.Authorization.AspNetCore;

public static class DemoCallerServiceCollectionExtensions
{
    /// <summary>Registers the demo-caller check and the product's tenant lookup; a role name is required.</summary>
    public static IServiceCollection AddDemoCallerCheck<TLookup>(
        this IServiceCollection services,
        Action<DemoCallerOptions> configure)
        where TLookup : class, IDemoTenantLookup
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        services.AddAuthorizationCore();
        services.AddOptions<DemoCallerOptions>()
            .Configure(configure)
            .Validate(
                options => !string.IsNullOrWhiteSpace(options.RoleName),
                $"{nameof(DemoCallerOptions)}.{nameof(DemoCallerOptions.RoleName)} is required.")
            .ValidateOnStart();
        services.TryAddScoped<IDemoTenantLookup, TLookup>();
        services.TryAddScoped<IDemoCallerCheck, DemoCallerCheck>();
        services.TryAddEnumerable(ServiceDescriptor.Scoped<IAuthorizationHandler, NotDemoCallerAuthorizationHandler>());
        return services;
    }
}
