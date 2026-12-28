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

        var options = new DemoCallerOptions();
        configure(options);
        var requested = new DemoCallerRegistration(typeof(TLookup), options.RoleName);

        if (IsAlreadyRegistered(services, requested))
        {
            return services;
        }

        services.AddSingleton(requested);
        services.AddAuthorizationCore();
        services.AddOptions<DemoCallerOptions>()
            .Configure(configure)
            .Validate(
                candidate => candidate.HasUsableRoleName,
                DemoCallerOptions.RoleNameRule)
            .ValidateOnStart();
        services.TryAddScoped<IDemoTenantLookup, TLookup>();
        services.TryAddScoped<IDemoCallerCheck, DemoCallerCheck>();
        services.TryAddEnumerable(ServiceDescriptor.Scoped<IAuthorizationHandler, NotDemoCallerAuthorizationHandler>());
        return services;
    }

    private static bool IsAlreadyRegistered(IServiceCollection services, DemoCallerRegistration requested)
    {
        var existing = services
            .Select(descriptor => descriptor.IsKeyedService ? null : descriptor.ImplementationInstance)
            .OfType<DemoCallerRegistration>()
            .FirstOrDefault();

        if (existing is not null)
        {
            return existing == requested
                ? true
                : throw new InvalidOperationException(
                    $"The demo-caller check is already registered with {existing.Lookup.FullName} and role '{existing.RoleName}'; AddDemoCallerCheck cannot change it.");
        }

        var otherLookup = services.LastOrDefault(descriptor =>
            descriptor.ServiceType == typeof(IDemoTenantLookup) && descriptor.ImplementationType != requested.Lookup);

        if (otherLookup is not null)
        {
            var registered = otherLookup.ImplementationType?.FullName ?? "a factory or instance";
            throw new InvalidOperationException(
                $"An IDemoTenantLookup ({registered}) is already registered; AddDemoCallerCheck cannot replace it.");
        }

        return false;
    }
}
